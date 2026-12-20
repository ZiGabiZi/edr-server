"""
YARA pe agent, a doua parte: ce plătește fiecare variantă.
==========================================================

Pune alături protocolul de azi și trei variante în care agentul rulează regulile
YARA (measurements/yara-agent-1.md). Citește doar tabele publice, deci oricine îl
poate reface fără corpus:

    oracol-1-verdicte.csv       vectorul T1 și verdictul pe fișierul întreg
    yara-agent-1-dovezi.csv     regulile potrivite și dovada lor (yara_agent.py)
    yara-agent-1-vederi.csv     pe ce endpoint-uri a apărut fiecare conținut

Folosire, din edr-server:

    python -m measurements.yara_agent_bilant
        --preregistration measurements/yara-agent-1.md
        --verdicts measurements/oracol-1-verdicte.csv
        --proofs measurements/yara-agent-1-dovezi.csv
        --views measurements/yara-agent-1-vederi.csv
        --output measurements/yara-agent-1-bilant.csv
        [--timings measurements/yara-agent-1-timpi.csv ...]

Variantele
----------
    azi               vectorul; ce nu se închide urcă întreg
    yara-verdict      vectorul și regulile potrivite; nu urcă nimic
    yara-dovada-t3    la fel, iar pentru un malițios dat de YARA se cere fișierul
    yara-dovada-t2    la fel, dar se cer întâi bucățile din jurul potrivirii

Cum se socotește
----------------
Un conținut îl plătește endpoint-ul pe care a apărut întâi; celelalte îl
moștenesc. Confirmările cerute altui agent nu intră. Pe fiecare rând stau alături
două repere: fiecare fișier trimis la fiecare vedere și fiecare conținut trimis
o singură dată.

Puterea lui T2 se judecă în yara-dovada-t2 față de yara-dovada-t3, cu regula din
contracts/PROTOCOL.md §2.4: dovedește cel puțin o potrivire și trimite mai puțini
octeți, și fără cel mai mare fișier dovedit.

Timpii nu intră în tabel: nu ies la fel de două ori. Cu --timings, rezumatul lor
se tipărește, iar a doua rulare se compară cu prima.

Ce oprește calculul
-------------------
Tabele care nu descriu aceleași conținuturi, același motor sau aceleași reguli; o
dovadă care nu se potrivește cu mărimea sau cu regulile rândului; un verdict al
agentului diferit de al oracolului.
"""

import argparse
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from app.analysis import Decision, judge
from app.analysis.version import current_version
from measurements.oracol import OracleError, check_preregistration, read_table, table_fingerprint
from measurements.putere import ARMS, CLOSED_AT_T0, PowerTestError, check_output, to_csv
# Cu numele lor private, ca să nu fie scrise de două ori: putere_bilant.py nu se
# mai schimbă, fiindcă amprenta lui e publicată.
from measurements.putere_bilant import MALICIOUS, REQUEST_BYTES, VERDICTS, _names, _whole
from measurements.yara_agent import (
    BUDGET_BYTES,
    NO_EARLY_RULE,
    NOT_REQUESTED,
    OVER_BUDGET,
    PROVEN,
    SMALL_FILE,
    SPAN_BYTES,
    UNPROVEN,
    code_fingerprints,
)
from pdp import decode_vector
from pdp.schema import T1Vector
from rules.ruleset import RULESET_SHA256

TODAY = "azi"
VERDICT_ONLY = "yara-verdict"
PROOF_T3 = "yara-dovada-t3"
PROOF_T2 = "yara-dovada-t2"
VARIANTS = (TODAY, VERDICT_ONLY, PROOF_T3, PROOF_T2)

PARK = "parc"

# Pe lângă nume, agentul spune câți octeți ar avea dovada regulii.
RULE_SIZE_BYTES = 4

# Peste diferența asta între două rulări, timpii cer o explicație. E o judecată.
TIMING_TOLERANCE = 0.20

COLUMNS: Tuple[str, ...] = (
    "varianta", "brat", "endpoint", "vederi", "continuturi_noi", "cereri_t1", "trec_de_t1",
    "cereri_t2", "dovezi_t2", "cereri_t3", "ratari",
    "octeti_t1", "octeti_t2", "octeti_t3", "octeti",
    "octeti_fiecare_vedere", "octeti_fiecare_continut",
    "economie_t2", "cel_mai_mare_dovedit", "economie_fara_el", "putere_t2",
)


@dataclass(frozen=True)
class Measured:
    """Ce știe agentul despre un conținut care trece de T0."""

    vector: T1Vector
    vector_bytes: int
    rules: Tuple[str, ...]
    failed: bool            # scanarea n-a dat un răspuns de încredere
    outcome: str            # ce s-a întâmplat cu dovada
    proof_bytes: int        # bucățile și locul lor; 0 dacă nu s-au cerut


@dataclass(frozen=True)
class Content:
    sha256: str
    size: int
    disposition: str
    endpoints: Tuple[int, ...]      # în ordinea sosirii; primul plătește
    oracle: str
    measured: Optional[Measured]    # None: închis la T0 în amândouă brațele


@dataclass(frozen=True)
class Cost:
    """Octeții unui conținut, pe treapta pe care au plecat; 0 fără cerere."""

    t1: int = 0
    t2: int = 0
    t3: int = 0

    @property
    def total(self) -> int:
        return self.t1 + self.t2 + self.t3


# --- Drumul unui conținut ----------------------------------------------------------

def structure_decides(measured: Measured) -> bool:
    return judge(measured.vector).decision is not Decision.ESCALATE


def cost(content: Content, variant: str) -> Cost:
    """Ce trimite un conținut care a trecut de T0, la punctul declarat."""
    if variant not in VARIANTS:
        raise ValueError(f"Variantă necunoscută: {variant!r}.")
    if content.measured is None:
        raise ValueError(f"{content.sha256} se închide la T0.")

    measured = content.measured
    closed = structure_decides(measured)

    if variant == TODAY:
        return Cost(REQUEST_BYTES, t3=0 if closed else content.size)

    reported = measured.vector_bytes + sum(len(name.encode()) + RULE_SIZE_BYTES for name in measured.rules)
    t1 = max(REQUEST_BYTES, reported)

    if closed:
        return Cost(t1)
    # Fără răspuns de la YARA, rămâne drumul de azi.
    if measured.failed:
        return Cost(t1, t3=content.size)
    if not measured.rules or variant == VERDICT_ONLY:
        return Cost(t1)
    if variant == PROOF_T2 and measured.outcome in (PROVEN, UNPROVEN):
        left = 0 if measured.outcome == PROVEN else content.size
        return Cost(t1, REQUEST_BYTES + measured.proof_bytes, left)

    return Cost(t1, t3=content.size)


# --- Tabelele de intrare -------------------------------------------------------------

def _check_key(path: Path, sha256: str, row: Mapping[str, str]) -> None:
    actual = (row["versiune_motor"], row["amprenta_rulesetului"])
    if actual != (str(current_version()), RULESET_SHA256):
        raise PowerTestError(f"{path}: {sha256} e judecat cu alt motor sau alte reguli: {actual}.")


def _endpoints(path: Path, sha256: str, text: str) -> Tuple[int, ...]:
    numbers = tuple(_whole(path, sha256, number) for number in _names(text))
    if not numbers or 0 in numbers or len(set(numbers)) != len(numbers):
        raise PowerTestError(f"{path}: {sha256}: {text!r} nu e o listă de endpoint-uri.")
    return numbers


def _measured(path: Path, sha256: str, row: Mapping[str, str], reference: Mapping[str, str]) -> Measured:
    """Un rând din tabelul dovezilor, după ce se potrivește cu el însuși și cu oracolul."""
    size = _whole(path, sha256, row["dimensiune"])
    rules, failed, outcome = _names(row["reguli_yara"]), bool(row["scanare_nereusita"]), row["dovada"]
    proven = _names(row["reguli_dovedite"])

    if rules != (() if failed else _names(reference["reguli_yara"])):
        raise PowerTestError(f"{path}: {sha256}: alte reguli potrivite decât la oracol.")

    try:
        vector = decode_vector(bytes.fromhex(reference["vector_t1"]))
    except ValueError as error:
        raise PowerTestError(f"{sha256}: vectorul nu se poate citi: {error}") from error

    possible: Tuple[str, ...] = (NOT_REQUESTED,)
    if rules and judge(vector).decision is Decision.ESCALATE:
        possible = (SMALL_FILE,) if size <= BUDGET_BYTES else (NO_EARLY_RULE, OVER_BUDGET, PROVEN, UNPROVEN)
    if outcome not in possible:
        raise PowerTestError(f"{path}: {sha256}: dovada {outcome!r} nu se potrivește cu rândul ei.")

    if (outcome == PROVEN) != bool(proven) or not set(proven) <= set(rules):
        raise PowerTestError(f"{path}: {sha256}: regulile dovedite nu se potrivesc cu dovada {outcome!r}.")

    proof = 0
    if outcome in (PROVEN, UNPROVEN, OVER_BUDGET):
        proof = _whole(path, sha256, row["octeti_bucati"]) + SPAN_BYTES * _whole(path, sha256, row["bucati"])
        if (proof > BUDGET_BYTES) != (outcome == OVER_BUDGET) or row["regula_ceruta"] not in rules:
            raise PowerTestError(f"{path}: {sha256}: o dovadă de {proof} octeți nu poate fi {outcome!r}.")

    return Measured(vector, len(reference["vector_t1"]) // 2, rules, failed, outcome, proof)


def load_contents(verdicts: Path, proofs: Path, views: Path) -> List[Content]:
    """Tot corpusul, cu ce a găsit agentul pe conținuturile care trec de T0."""
    key = ("versiune_motor", "amprenta_rulesetului")
    oracle = read_table(verdicts, (*key, "verdict_theta_10", "scanare_nereusita", "reguli_yara", "vector_t1"))
    measured = read_table(proofs, (
        *key, "dispozitie", "dimensiune", "reguli_yara", "scanare_nereusita",
        "dovada", "regula_ceruta", "bucati", "octeti_bucati", "reguli_dovedite",
    ))
    seen = read_table(views, ("dispozitie", "dimensiune", "endpointuri"))

    escalated = {sha256 for sha256, row in seen.items() if row["dispozitie"] not in CLOSED_AT_T0}
    for path, actual, expected in ((views, set(seen), set(oracle)), (proofs, set(measured), escalated)):
        if actual != expected:
            raise PowerTestError(
                f"{path}: alte conținuturi decât cele așteptate, {len(actual ^ expected)} diferă, "
                f"de exemplu {min(actual ^ expected)}."
            )

    contents = []
    for sha256, view in seen.items():
        reference = oracle[sha256]
        _check_key(verdicts, sha256, reference)
        if reference["scanare_nereusita"] or reference["verdict_theta_10"] not in VERDICTS:
            raise PowerTestError(f"{verdicts}: {sha256} nu are un verdict pe fișierul întreg.")

        if view["dispozitie"] not in (*ARMS["rece"], *CLOSED_AT_T0):
            raise PowerTestError(f"{views}: {sha256} are dispoziția {view['dispozitie']!r}.")

        row = measured.get(sha256)
        if row is not None:
            _check_key(proofs, sha256, row)
            if any(row[name] != view[name] for name in ("dispozitie", "dimensiune")):
                raise PowerTestError(f"{proofs}: {sha256}: altă dispoziție sau mărime decât în {views}.")

        content = Content(
            sha256=sha256,
            size=_whole(views, sha256, view["dimensiune"]),
            disposition=view["dispozitie"],
            endpoints=_endpoints(views, sha256, view["endpointuri"]),
            oracle=reference["verdict_theta_10"],
            measured=None if row is None else _measured(proofs, sha256, row, reference),
        )
        _check_agent_verdict(content)
        contents.append(content)

    return contents


def _check_agent_verdict(content: Content) -> None:
    """Agentul are tot ce are oracolul, deci nu poate da alt verdict."""
    measured = content.measured
    if measured is None or measured.failed:
        return

    decision = judge(measured.vector, yara=bool(measured.rules)).decision
    if decision.value != content.oracle:
        raise PowerTestError(f"{content.sha256}: agentul dă {decision.value}, oracolul {content.oracle}.")


# --- Bilanțul ------------------------------------------------------------------------

def power_of_t2(paid: Sequence[Content]) -> Dict[str, str]:
    """Ce câștigă dovada pe bucăți față de fișierul cerut direct."""
    saved = {
        content.sha256: cost(content, PROOF_T3).total - cost(content, PROOF_T2).total for content in paid
    }
    proven = [content for content in paid if content.measured and content.measured.outcome == PROVEN]
    # La mărimi egale alege amprenta, ca rezultatul să nu depindă de ordine.
    largest = max(proven, key=lambda item: (item.size, item.sha256), default=None)

    total = sum(saved.values())
    without = total - (saved[largest.sha256] if largest else 0)
    return {
        "economie_t2": str(total),
        "cel_mai_mare_dovedit": largest.sha256 if largest else "",
        "economie_fara_el": str(without),
        "putere_t2": "da" if proven and total > 0 and without > 0 else "nu",
    }


def result_row(contents: Sequence[Content], variant: str, arm: str, endpoint: Optional[int]) -> Dict[str, str]:
    """Un rând: un endpoint sau, fără el, tot parcul."""
    viewed = [content for content in contents if endpoint is None or endpoint in content.endpoints]
    new = [content for content in contents if endpoint is None or endpoint == content.endpoints[0]]
    paid = [content for content in new if content.disposition in ARMS[arm]]
    costs = [cost(content, variant) for content in paid]

    row = {
        "varianta": variant,
        "brat": arm,
        "endpoint": PARK if endpoint is None else str(endpoint),
        "vederi": str(sum(len(content.endpoints) for content in viewed) if endpoint is None else len(viewed)),
        "continuturi_noi": str(len(new)),
        "cereri_t1": str(len(paid)),
        "trec_de_t1": str(sum(item.t2 > 0 or item.t3 > 0 for item in costs)),
        "cereri_t2": str(sum(item.t2 > 0 for item in costs)),
        "dovezi_t2": str(sum(item.t2 > 0 and item.t3 == 0 for item in costs)),
        "cereri_t3": str(sum(item.t3 > 0 for item in costs)),
        # Deasupra lui T0 verdictul e mereu al oracolului. Rămân cele din RDS.
        "ratari": str(sum(
            content.disposition == "known_software" and content.oracle == MALICIOUS for content in new
        )),
        "octeti_t1": str(sum(item.t1 for item in costs)),
        "octeti_t2": str(sum(item.t2 for item in costs)),
        "octeti_t3": str(sum(item.t3 for item in costs)),
        "octeti": str(sum(item.total for item in costs)),
        "octeti_fiecare_vedere": str(sum(
            content.size * (len(content.endpoints) if endpoint is None else 1) for content in viewed
        )),
        "octeti_fiecare_continut": str(sum(content.size for content in new)),
        **dict.fromkeys(("economie_t2", "cel_mai_mare_dovedit", "economie_fara_el", "putere_t2"), ""),
    }
    if variant == PROOF_T2 and endpoint is None:
        row.update(power_of_t2(paid))

    return row


def evaluate(contents: Sequence[Content]) -> List[Dict[str, str]]:
    """Fiecare variantă, pe fiecare braț: întâi parcul, apoi endpoint cu endpoint."""
    endpoints = sorted({number for content in contents for number in content.endpoints})
    return [
        result_row(contents, variant, arm, endpoint)
        for arm in ARMS for variant in VARIANTS for endpoint in (None, *endpoints)
    ]


# --- Timpii ----------------------------------------------------------------------------

@dataclass(frozen=True)
class Timings:
    """Timpii unui grup de conținuturi, în nanosecunde."""

    size: int
    sha256: int
    vector: int
    yara: int
    yara_median: float
    yara_largest: int

    @property
    def ratio(self) -> float:
        """De câte ori costă YARA cât munca de azi a agentului."""
        return self.yara / (self.sha256 + self.vector)

    @property
    def rate(self) -> float:
        """Viteza scanării, în MiB pe secundă."""
        return (self.size / 2**20) / (self.yara / 10**9)


def load_timings(path: Path, contents: Sequence[Content]) -> Dict[str, Tuple[int, int, int]]:
    """SHA-256, vectorul și YARA, pentru exact conținuturile măsurate."""
    names = ("sha256_ns", "vector_ns", "yara_ns")
    table = read_table(path, ("dimensiune", *names))
    sizes = {content.sha256: content.size for content in contents if content.measured}

    if table.keys() != sizes.keys():
        raise PowerTestError(f"{path} nu are aceleași conținuturi ca tabelul dovezilor.")

    timings = {}
    for sha256, row in table.items():
        if _whole(path, sha256, row["dimensiune"]) != sizes[sha256]:
            raise PowerTestError(f"{path}: {sha256} are altă mărime decât în tabelul dovezilor.")
        hashed, extracted, scanned = (_whole(path, sha256, row[name]) for name in names)
        if not scanned or not hashed + extracted:
            raise PowerTestError(f"{path}: {sha256} are un timp zero.")
        timings[sha256] = (hashed, extracted, scanned)

    return timings


def summarize(members: Sequence[Content], timings: Mapping[str, Tuple[int, int, int]]) -> Timings:
    rows = [timings[content.sha256] for content in members]
    scans = [scanned for _, _, scanned in rows]
    return Timings(
        size=sum(content.size for content in members),
        sha256=sum(hashed for hashed, _, _ in rows),
        vector=sum(extracted for _, extracted, _ in rows),
        yara=sum(scans),
        yara_median=median(scans),
        yara_largest=max(scans),
    )


def print_timings(paths: Sequence[Path], contents: Sequence[Content]) -> None:
    """Rezumatul fiecărei rulări, iar de la a doua, și diferența față de prima."""
    totals: List[int] = []
    for path in paths:
        timings = load_timings(path, contents)
        measured = [content for content in contents if content.measured]
        groups = {
            "toate": measured,
            # Fără diacritice: consola Windows poate să nu le aibă.
            **{f"dispozitia {name}": [item for item in measured if item.disposition == name] for name in ARMS["rece"]},
            # Un conținut e scanat de primul agent și de cel care îi confirmă
            # verdictul; pentru următorii, răspunde memoria parcului (PROTOCOL §5.2).
            **{
                f"endpoint {number}": [item for item in measured if number in item.endpoints[:2]]
                for number in sorted({number for item in measured for number in item.endpoints})
            },
        }

        print(f"timpi din {path.name}:")
        for name, members in groups.items():
            if not members:
                continue
            found = summarize(members, timings)
            print(
                f"  {name}: {len(members)} fisiere, SHA-256 {found.sha256 / 10**9:.1f} s, "
                f"vector {found.vector / 10**9:.1f} s, YARA {found.yara / 10**9:.1f} s "
                f"({found.ratio:.2f} x restul, {found.rate:.1f} MiB/s, "
                f"mediana {found.yara_median / 10**6:.1f} ms, maxim {found.yara_largest / 10**9:.1f} s)"
            )
        totals.append(sum(scanned for _, _, scanned in timings.values()))

    for path, total in zip(paths[1:], totals[1:]):
        difference = abs(total - totals[0]) / min(total, totals[0])
        verdict = "peste" if difference > TIMING_TOLERANCE else "sub"
        print(f"{path.name} fata de {paths[0].name}: {difference:.1%}, {verdict} pragul de {TIMING_TOLERANCE:.0%}")


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Compara protocolul de azi cu YARA pe agent.")
    parser.add_argument("--preregistration", type=Path, required=True)
    parser.add_argument("--verdicts", type=Path, required=True, help="tabelul oracolului")
    parser.add_argument("--proofs", type=Path, required=True, help="tabelul dovezilor, de la yara_agent.py")
    parser.add_argument("--views", type=Path, required=True, help="tabelul vederilor, de la yara_agent.py")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timings", type=Path, nargs="+", default=[], help="timpii, cate un tabel pe rulare")
    options = parser.parse_args(arguments)

    try:
        check_output(options.output)
        check_preregistration(options.preregistration, {
            "amprenta motorului": current_version().fingerprint,
            "amprenta rulesetului": RULESET_SHA256,
            "amprenta tabelului de verdicte": table_fingerprint(options.verdicts),
            **code_fingerprints(),
        })

        contents = load_contents(options.verdicts, options.proofs, options.views)
        rows = evaluate(contents)
        print_timings(options.timings, contents)

        table = to_csv(COLUMNS, rows)
        with open(options.output, "xb") as opened:
            opened.write(table)
    except (OracleError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    measured = [content.measured for content in contents if content.measured]
    print(f"continuturi: {len(contents)}, masurate: {len(measured)}, "
          f"scanari nereusite: {sum(item.failed for item in measured)}")
    for row in rows:
        if row["brat"] == "rece" and row["endpoint"] == PARK:
            print(f"{row['varianta']}: trec de T1 {row['trec_de_t1']}, T2 {row['octeti_t2']} B, "
                  f"T3 {row['octeti_t3']} B, in total {row['octeti']} B")
            if row["putere_t2"]:
                print(f"  T2 dovedeste {row['dovezi_t2']} din {row['cereri_t2']}, economie {row['economie_t2']} B, "
                      f"fara cel mai mare {row['economie_fara_el']} B, putere: {row['putere_t2']}")
    print(f"amprenta tabelului: {hashlib.sha256(table).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
