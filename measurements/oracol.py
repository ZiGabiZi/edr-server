"""
Oracolul: verdictul motorului pe fișierul întreg, pentru fiecare conținut din corpus.
====================================================================================

Protocolul se măsoară față de verdictul aceluiași motor care vede tot fișierul
(contracts/METRICS.md §4.1). Scriptul îl calculează o dată pe amprentă, pe
gazda unde stau fișierele, și scrie un tabel care se publică în measurements/.

Aici nu se hotărăște nimic: judecata e toată în app/analysis/whole_file.py, pe
care o va folosi și serverul la T3. Scriptul citește conținuturile, verifică ale
cui sunt și scrie ce spune motorul.

Folosire, din edr-server, cu requirements-dev.txt instalat:

    python -m measurements.oracol
        --preregistration measurements/oracol-1.md
        --manifest <manifest.csv>
        --extensions measurements/oracol-1-extensii.csv
        --sources <tabelul căilor de pe gazdă>
        --output measurements/oracol-1-verdicte.csv

Intrările
---------
    manifest     coloana sha256: ce conținuturi trebuie să aibă verdict
    extensii     sha256, extensie, clasa: extensia de pe endpoint, parte din
                 cheia verdictului (PROTOCOL §3.7); tabelul e public
    surse        sha256, cale, ambalaj (fisier sau arhiva_aes): unde stă
                 conținutul pe gazdă; căile sunt locale, deci tabelul nu se
                 publică

Cele trei trebuie să numească exact aceleași amprente. Din manifest nu se
citește altceva: oracolul judecă doar conținutul, iar eticheta fișierului nu are
voie să ajungă la el.

Mostrele malițioase
-------------------
Stau în arhive criptate AES și se despachetează numai în memorie. Parola vine
din variabila de mediu EDR_SAMPLES_PASSWORD, ca să nu rămână în istoricul
consolei și nici în repo.

Ce oprește rularea
------------------
Un tabel cu un verdict greșit sau lipsă arată la fel ca unul bun, deci orice
neregulă oprește totul, iar tabelul se scrie abia la sfârșit, întreg. Se refuză
și:

- o pre-înregistrare care nu conține amprentele motorului, rulesetului și
  tabelului de extensii cu care ar porni rularea: oracolul nu se calculează
  înainte ca ele să fie fixate. Că fișierul a fost și comis înainte nu se poate
  verifica de aici, ci din istoria git;
- un tabel de verdicte care există deja: o a doua rulare nu îl rescrie pe primul.

Un fișier pe care YARA nu-l poate scana nu oprește rularea: primește
analysis_failed, cu motivul pe rândul lui.
"""

import argparse
import csv
import hashlib
import io
import os
import re
import sys
import time
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

import pyzipper
import yara

from app.analysis.extension_class import extension_class
from app.analysis.params import ORACLE, PARAMETER_SETS
from app.analysis.version import current_version
from app.analysis.whole_file import FileResult, judge_file
from pdp.family import normalize_extension
from rules.ruleset import OUTPUT as RULESET_FILE
from rules.ruleset import RULESET_SHA256, RulesetError, load

PASSWORD_VARIABLE = "EDR_SAMPLES_PASSWORD"

PLAIN = "fisier"
AES_ARCHIVE = "arhiva_aes"

# Dovada cu care s-a judecat: oracolul vede mereu fișierul întreg.
EVIDENCE = "T3"

COLUMNS: Tuple[str, ...] = (
    # Cheia verdictului (PROTOCOL §3.6), pe fiecare rând: un rând copiat în altă
    # parte spune singur ce motor și ce reguli l-au dat.
    "sha256", "clasa_extensiei", "versiune_motor", "amprenta_rulesetului", "treapta",
    *(f"{name}_theta_{params.theta}" for params in PARAMETER_SETS for name in ("verdict", "scor")),
    "indicatori", "reguli_yara", "scanare_nereusita",
    # Contextul rapoartelor, ca mostrele să nu mai fie deschise pentru el.
    "familie", "note_antet", "vector_t1",
)

_SHA256 = re.compile(r"[0-9a-f]{64}")


class OracleError(ValueError):
    """Intrările nu sunt cele declarate, deci verdictele n-ar spune nimic."""


@dataclass(frozen=True)
class Entry:
    sha256: str
    extension: str      # cea de pe endpoint, nu a fișierului de pe gazdă
    path: Path
    archived: bool


# --- Tabelele de intrare ------------------------------------------------------

def read_table(path: Path, columns: Sequence[str]) -> Dict[str, Dict[str, str]]:
    """Coloanele cerute dintr-un CSV, după amprentă. Alte coloane se ignoră."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as opened:
            rows = list(csv.reader(opened, strict=True))
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise OracleError(f"{path} nu se poate citi: {error}") from error

    header = rows[0] if rows else []
    for column in ("sha256", *columns):
        if header.count(column) != 1:
            raise OracleError(f"{path}: coloana {column} apare de {header.count(column)} ori, nu o dată.")

    table: Dict[str, Dict[str, str]] = {}
    for number, values in enumerate(rows[1:], start=2):
        # Un rând scurt și-ar muta valorile în alte coloane fără nicio eroare.
        if len(values) != len(header):
            raise OracleError(f"{path}, rândul {number}: {len(values)} valori, nu {len(header)}.")

        row = dict(zip(header, values))
        sha256 = row["sha256"]
        if not _SHA256.fullmatch(sha256):
            raise OracleError(f"{path}, rândul {number}: {sha256!r} nu e un SHA-256 scris cu litere mici.")
        if sha256 in table:
            raise OracleError(f"{path}, rândul {number}: {sha256} apare a doua oară.")

        table[sha256] = {column: row[column] for column in columns}

    if not table:
        raise OracleError(f"{path} nu are niciun rând.")

    return table


def table_fingerprint(path: Path) -> str:
    """SHA-256 al unui tabel din repo, cu LF: git îl poate scrie cu CRLF pe Windows."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_entries(manifest: Path, extensions: Path, sources: Path) -> List[Entry]:
    """Ce se judecă, în ordinea amprentelor, după ce tabelele se potrivesc."""
    expected = read_table(manifest, ())
    declared = read_table(extensions, ("extensie", "clasa"))
    located = read_table(sources, ("cale", "ambalaj"))

    for path, table in ((extensions, declared), (sources, located)):
        missing, extra = sorted(expected.keys() - table.keys()), sorted(table.keys() - expected.keys())
        if missing or extra:
            raise OracleError(
                f"{path} nu are aceleași amprente ca manifestul: {len(missing)} lipsesc, "
                f"{len(extra)} sunt în plus, de exemplu {(missing + extra)[0]}."
            )

    entries = []
    for sha256 in sorted(expected):
        extension, declared_class = declared[sha256]["extensie"], declared[sha256]["clasa"]
        # „.PS1” și „ps1” dau același verdict, dar tabelul e public: o singură
        # formă, ca amprenta lui să nu depindă de cine l-a scris.
        if extension != normalize_extension(extension):
            raise OracleError(f"{extensions}: {extension!r} trebuie scrisă cu litere mici, fără punct.")

        # Clasa scrisă în tabel e doar pentru cititor; cea din verdict o dă
        # motorul. Dacă diferă, tabelul public ar minți.
        try:
            actual_class = extension_class(extension)
        except ValueError as error:
            raise OracleError(f"{extensions}: {sha256}: {error}") from error
        if actual_class != declared_class:
            raise OracleError(
                f"{extensions}: {sha256}: clasa lui {extension!r} e {actual_class}, nu {declared_class!r}."
            )

        packaging = located[sha256]["ambalaj"]
        if packaging not in (PLAIN, AES_ARCHIVE):
            raise OracleError(f"{sources}: {sha256}: ambalaj necunoscut: {packaging!r}.")

        path = Path(located[sha256]["cale"])
        # Verificat pentru toate înainte de prima scanare: rularea ține mult.
        if not path.is_file():
            raise OracleError(f"{sources}: {sha256}: nu există fișierul {str(path)!r}.")

        entries.append(Entry(sha256, extension, path, archived=packaging == AES_ARCHIVE))

    return entries


def check_preregistration(path: Path, fingerprints: Mapping[str, str]) -> None:
    """Pre-înregistrarea numește exact ce urmează să ruleze."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise OracleError(f"Pre-înregistrarea nu se poate citi: {error}") from error

    missing = [f"{name} ({value})" for name, value in fingerprints.items() if value not in text]
    if missing:
        raise OracleError(f"{path} nu conține {', '.join(missing)}; oracolul rulează doar pe ce e pre-înregistrat.")


# --- Conținutul ---------------------------------------------------------------

def _unpack(path: Path, sha256: str, password: Optional[bytes]) -> bytes:
    """Mostra din arhivă, fără să atingă discul."""
    try:
        with pyzipper.AESZipFile(path) as archive:
            archive.setpassword(password)
            for member in archive.infolist():
                data = archive.read(member)
                if hashlib.sha256(data).hexdigest() == sha256:
                    return data
    # pyzipper spune prin RuntimeError și „parolă greșită”, și „lipsește parola”.
    except (RuntimeError, pyzipper.BadZipFile, zlib.error, EOFError, OSError) as error:
        raise OracleError(f"{sha256}: arhiva nu se poate deschide: {error}") from error

    raise OracleError(f"{sha256}: arhiva {path.name} nu conține mostra cu amprenta asta.")


def read_content(entry: Entry, password: Optional[bytes]) -> bytes:
    """Conținutul unei intrări, după ce amprenta lui e verificată."""
    if entry.archived:
        return _unpack(entry.path, entry.sha256, password)

    try:
        data = entry.path.read_bytes()
    except OSError as error:
        raise OracleError(f"{entry.sha256}: fișierul nu se poate citi: {error}") from error

    actual = hashlib.sha256(data).hexdigest()
    if actual != entry.sha256:
        raise OracleError(f"{entry.sha256}: fișierul de pe disc are altă amprentă, {actual}.")

    return data


# --- Rândul și tabelul --------------------------------------------------------

def result_row(sha256: str, ruleset_sha256: str, result: FileResult) -> Dict[str, str]:
    """Un rând din tabel. Indicatorii nu depind de prag, deci apar o dată."""
    judgement = result.verdicts[0].judgement
    scan = result.scan

    row = {
        "sha256": sha256,
        "clasa_extensiei": result.extension_class,
        "versiune_motor": str(judgement.engine),
        "amprenta_rulesetului": ruleset_sha256,
        "treapta": EVIDENCE,
        "indicatori": ";".join(judgement.lit),
        "reguli_yara": ";".join(scan.matched),
        "scanare_nereusita": f"{scan.failure.value}: {scan.detail}" if scan.failure else "",
        "familie": judgement.family.name.lower(),
        "note_antet": ";".join(judgement.notes),
        "vector_t1": result.vector.hex(),
    }
    for item in result.verdicts:
        theta = item.judgement.params.theta
        row[f"verdict_theta_{theta}"] = item.verdict.value
        row[f"scor_theta_{theta}"] = str(item.judgement.interval.score)

    return row


def run(
    entries: Sequence[Entry], rules: yara.Rules, ruleset_sha256: str, password: Optional[bytes],
) -> List[Dict[str, str]]:
    """Verdictele, în ordinea intrărilor. Pe stderr apare mersul, fără verdicte."""
    rows = []
    for number, entry in enumerate(entries, start=1):
        started = time.monotonic()
        data = read_content(entry, password)
        try:
            result = judge_file(data, entry.extension, rules, PARAMETER_SETS)
        except Exception as error:
            # Un defect al motorului, nu al fișierului: se vede întreg, cu locul lui.
            error.add_note(f"la conținutul {entry.sha256}")
            raise

        rows.append(result_row(entry.sha256, ruleset_sha256, result))
        print(
            f"{number}/{len(entries)} {entry.sha256[:12]} {len(data)} B {time.monotonic() - started:.1f} s",
            file=sys.stderr,
        )

    return rows


def to_csv(rows: Sequence[Mapping[str, str]]) -> bytes:
    """Tabelul ca octeți: UTF-8 și LF, același pe orice sistem."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Calculeaza verdictele oracolului pe corpus.")
    parser.add_argument("--preregistration", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--extensions", type=Path, required=True, help="sha256, extensie, clasa")
    parser.add_argument("--sources", type=Path, required=True, help=f"sha256, cale, ambalaj ({PLAIN} | {AES_ARCHIVE})")
    parser.add_argument("--ruleset", type=Path, default=RULESET_FILE)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(arguments)

    try:
        if options.output.exists():
            raise OracleError(f"{options.output} există deja; un tabel de verdicte nu se rescrie.")
        # Altfel s-ar afla abia la scriere, după toată rularea.
        if not options.output.parent.is_dir():
            raise OracleError(f"Nu există directorul {options.output.parent}.")

        entries = load_entries(options.manifest, options.extensions, options.sources)
        check_preregistration(options.preregistration, {
            "amprenta motorului": current_version().fingerprint,
            "amprenta rulesetului": RULESET_SHA256,
            "amprenta tabelului de extensii": table_fingerprint(options.extensions),
        })

        password = os.environ.get(PASSWORD_VARIABLE, "").encode("utf-8") or None
        if password is None and any(entry.archived for entry in entries):
            raise OracleError(f"Lipsește parola arhivelor: variabila de mediu {PASSWORD_VARIABLE}.")

        rows = run(entries, load(options.ruleset, RULESET_SHA256), RULESET_SHA256, password)
        table = to_csv(rows)
        with open(options.output, "xb") as opened:
            opened.write(table)
    except (OracleError, RulesetError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    # Fără diacritice: consola Windows poate să nu aibă „ț”, iar print ar cădea.
    counts = Counter(row[f"verdict_theta_{ORACLE.theta}"].replace("ț", "t") for row in rows)
    print(f"motor {current_version()}, yara-python {yara.__version__}, Python {sys.version.split()[0]}")
    print(f"continuturi: {len(rows)}; scanari nereusite: {sum(bool(row['scanare_nereusita']) for row in rows)}")
    print(f"la theta {ORACLE.theta}: " + ", ".join(f"{verdict} {count}" for verdict, count in sorted(counts.items())))
    print(f"amprenta tabelului: {hashlib.sha256(table).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
