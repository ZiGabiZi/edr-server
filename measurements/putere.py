"""
Testul de putere, prima parte: ce ar vedea serverul la T2, pe fișierele corpusului.
==================================================================================

Testul întreabă dacă T1 și T2 merită să stea pe scară (contracts/PROTOCOL.md
§2.4). Pentru T1 tabelul oracolului ajunge: are vectorul fiecărui conținut.
Pentru T2 trebuie citite fișierele: scriptul taie regiunile (regiuni.py), rulează
pe ele regulile YARA timpurii și scrie ce a ieșit, câte un rând pe conținut.

Aici nu se hotărăște nimic și nu se numără nimic. Bilanțul îl face
putere_bilant.py, doar din tabele publice, deci se poate reface fără fișiere.

Folosire, din edr-server, cu requirements-dev.txt instalat:

    python -m measurements.putere
        --preregistration measurements/putere-1.md
        --manifest <manifest.csv>
        --extensions measurements/oracol-1-extensii.csv
        --sources <tabelul căilor de pe gazdă>
        --events <evenimentele rulării cu tot corpusul>
        --output measurements/putere-1-regiuni.csv

Manifestul, extensiile, sursele și parola arhivelor sunt cele de la oracol.py,
verificate la fel. În plus:

    events      exportul evenimentelor unei rulări, de unde vine dispoziția
                fiecărui conținut la T0; are căi de pe endpoint, deci nu se
                publică, doar amprenta lui

Cine intră în tabel
-------------------
Conținuturile care trec de T0 în brațul rece. Cele găsite în RDS se închid la T0
în amândouă brațele, deci nicio treaptă de deasupra nu le vede.

La fiecare plafon din BUDGETS, un fișier care încape în el sare peste T2, iar
coloanele lui rămân goale. Plafonul contractului e 64 KiB. Cel de 16 KiB e doar
context: arată dacă rezultatul lui T2 depinde de mărimea aleasă.

O scanare nereușită nu oprește rularea: la T2 înseamnă „nu știu”, deci fișierul
urcă la T3, iar motivul rămâne pe rândul lui.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

import yara

from app.analysis.early_rules import Classification, classify_ruleset
from app.analysis.reconstruction import reconstruct
from app.analysis.version import current_version
from app.analysis.yara_scan import scan_regions
from measurements import regiuni
from measurements.oracol import (
    PASSWORD_VARIABLE,
    Entry,
    OracleError,
    check_preregistration,
    load_entries,
    read_content,
    table_fingerprint,
)
from rules.ruleset import OUTPUT as RULESET_FILE
from rules.ruleset import RULESET_SHA256, RulesetError, load

BUDGETS: Tuple[int, ...] = (regiuni.BUDGET_BYTES, 16 * 1024)

# Ce dispoziție de la T0 lasă conținutul să urce, pe fiecare braț (METRICS §3.7).
# Brațul rece nu are axa de amenințare: acolo o mostră cunoscută e necunoscută.
ARMS: Mapping[str, Tuple[str, ...]] = {
    "rece": ("unknown", "known_malicious"),
    "semiînzestrat": ("unknown",),
}
CLOSED_AT_T0: Tuple[str, ...] = ("known_software", "both_axes")

COLUMNS: Tuple[str, ...] = (
    "sha256", "versiune_motor", "amprenta_rulesetului", "dispozitie", "dimensiune",
    *(
        f"{name}_{budget}" for budget in BUDGETS
        for name in ("octeti", "reguli", "reguli_nedovedite", "scanare_nereusita")
    ),
)


class PowerTestError(OracleError):
    """Intrările nu sunt cele declarate, deci testul n-ar spune nimic."""


def read_dispositions(path: Path) -> Dict[str, str]:
    """Dispoziția de la T0 a fiecărui conținut, din evenimentele unei rulări."""
    try:
        export = json.loads(path.read_text(encoding="utf-8-sig"))
        events = [
            (event["run_id"], event["sha256"], event["reputation"]["disposition"])
            for event in export["events"]
            if event["sha256"] is not None      # fișierul a dispărut înaintea hash-ului
        ]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise PowerTestError(f"{path} nu e un export de evenimente: {error!r}") from error

    runs = {run for run, _, _ in events}
    if len(runs) != 1:
        raise PowerTestError(f"{path} trebuie să aibă evenimentele unei singure rulări, nu {len(runs)}.")

    dispositions: Dict[str, str] = {}
    for _, sha256, disposition in events:
        # O pană a depozitului de reputație nu e o dispoziție: conținutul ar
        # ajunge într-un braț la întâmplare.
        if disposition not in (*ARMS["rece"], *CLOSED_AT_T0):
            raise PowerTestError(f"{path}: {sha256} are dispoziția {disposition!r}.")
        if dispositions.setdefault(sha256, disposition) != disposition:
            raise PowerTestError(f"{path}: {sha256} are două dispoziții diferite.")

    return dispositions


def measure(
    data: bytes, extension: str, rules: yara.Rules, classified: Mapping[str, Classification],
) -> Dict[str, str]:
    """Coloanele unui conținut, la fiecare plafon."""
    row = {"dimensiune": str(len(data))}

    for budget in BUDGETS:
        if len(data) <= budget:
            row.update({
                f"{name}_{budget}": ""
                for name in ("octeti", "reguli", "reguli_nedovedite", "scanare_nereusita")
            })
            continue

        regions = regiuni.resolve(data, extension, budget)
        partial = reconstruct(len(data), [(region.offset, region.content) for region in regions])
        scan = scan_regions(rules, classified, partial)

        row.update({
            f"octeti_{budget}": str(sum(len(region.content) for region in regions)),
            f"reguli_{budget}": ";".join(scan.matched),
            f"reguli_nedovedite_{budget}": ";".join(scan.unproven),
            f"scanare_nereusita_{budget}": f"{scan.failure.value}: {scan.detail}" if scan.failure else "",
        })

    return row


def run(
    entries: Sequence[Entry], dispositions: Mapping[str, str], rules: yara.Rules,
    classified: Mapping[str, Classification], ruleset_sha256: str, password: Optional[bytes],
) -> List[Dict[str, str]]:
    """Rândurile, în ordinea intrărilor. Pe stderr apare mersul, fără rezultate."""
    escalated = [entry for entry in entries if dispositions[entry.sha256] not in CLOSED_AT_T0]
    rows = []

    for number, entry in enumerate(escalated, start=1):
        started = time.monotonic()
        data = read_content(entry, password)
        try:
            measured = measure(data, entry.extension, rules, classified)
        except Exception as error:
            # Un defect al codului, nu al fișierului: se vede întreg, cu locul lui.
            error.add_note(f"la conținutul {entry.sha256}")
            raise

        rows.append({
            "sha256": entry.sha256,
            "versiune_motor": str(current_version()),
            "amprenta_rulesetului": ruleset_sha256,
            "dispozitie": dispositions[entry.sha256],
            **measured,
        })
        print(
            f"{number}/{len(escalated)} {entry.sha256[:12]} {len(data)} B {time.monotonic() - started:.1f} s",
            file=sys.stderr,
        )

    return rows


def to_csv(columns: Sequence[str], rows: Sequence[Mapping[str, str]]) -> bytes:
    """Tabelul ca octeți: UTF-8 și LF, același pe orice sistem."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def check_output(path: Path) -> None:
    """Verificat la început: altfel s-ar afla abia la scriere, după toată rularea."""
    if path.exists():
        raise PowerTestError(f"{path} există deja; un tabel măsurat nu se rescrie.")
    if not path.parent.is_dir():
        raise PowerTestError(f"Nu există directorul {path.parent}.")


def code_fingerprints() -> Dict[str, str]:
    """Codul testului nu intră în amprenta motorului, deci se numește separat."""
    folder = Path(__file__).resolve().parent
    return {
        f"amprenta lui {name}": table_fingerprint(folder / name)
        for name in ("regiuni.py", "putere.py", "putere_bilant.py")
    }


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ruleaza regulile timpurii pe regiunile T2 ale corpusului.")
    parser.add_argument("--preregistration", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--extensions", type=Path, required=True, help="sha256, extensie, clasa")
    parser.add_argument("--sources", type=Path, required=True, help="sha256, cale, ambalaj")
    parser.add_argument("--events", type=Path, required=True, help="exportul evenimentelor, JSON")
    parser.add_argument("--ruleset", type=Path, default=RULESET_FILE)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(arguments)

    try:
        check_output(options.output)
        entries = load_entries(options.manifest, options.extensions, options.sources)
        dispositions = read_dispositions(options.events)

        different = dispositions.keys() ^ {entry.sha256 for entry in entries}
        if different:
            raise PowerTestError(
                f"{options.events} nu are aceleași conținuturi ca manifestul: "
                f"{len(different)} diferă, de exemplu {min(different)}."
            )

        check_preregistration(options.preregistration, {
            "amprenta motorului": current_version().fingerprint,
            "amprenta rulesetului": RULESET_SHA256,
            "amprenta tabelului de extensii": table_fingerprint(options.extensions),
            "amprenta evenimentelor": table_fingerprint(options.events),
            **code_fingerprints(),
        })

        password = os.environ.get(PASSWORD_VARIABLE, "").encode("utf-8") or None
        if password is None and any(entry.archived for entry in entries):
            raise PowerTestError(f"Lipsește parola arhivelor: variabila de mediu {PASSWORD_VARIABLE}.")

        rules = load(options.ruleset, RULESET_SHA256)
        classified = classify_ruleset(options.ruleset.read_bytes().decode("utf-8"))

        table = to_csv(COLUMNS, run(entries, dispositions, rules, classified, RULESET_SHA256, password))
        with open(options.output, "xb") as opened:
            opened.write(table)
    except (OracleError, RulesetError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    # Fără diacritice: consola Windows poate să nu le aibă.
    print(f"motor {current_version()}, yara-python {yara.__version__}, Python {sys.version.split()[0]}")
    print(f"amprenta tabelului: {hashlib.sha256(table).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
