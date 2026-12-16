"""
Testul de putere, a doua parte: bilanțul de octeți al fiecărei trepte.
======================================================================

Răspunde la întrebarea din contracts/PROTOCOL.md §2.4: rămâne treapta pe scară?
Citește doar două tabele publice, deci oricine îl poate reface fără corpus:

    oracol-1-verdicte.csv    vectorul T1 și verdictul pe fișierul întreg
    putere-1-regiuni.csv     ce s-a trimis și ce s-a potrivit la T2 (putere.py)

Folosire, din edr-server:

    python -m measurements.putere_bilant
        --preregistration measurements/putere-1.md
        --verdicts measurements/oracol-1-verdicte.csv
        --regions measurements/putere-1-regiuni.csv
        --output measurements/putere-1-bilant.csv

Cum se socotește
----------------
Fiecare conținut urcă pe scară până îl închide o treaptă; ce rămâne deschis se
trimite întreg la T3. Costul lui e suma cererilor: 1 KiB la T1, 1 KiB plus
regiunile la T2, fișierul întreg la T3. O treaptă se judecă punând alături scara
cu ea și scara fără ea. Are putere dacă:

    1. închide cel puțin un conținut;
    2. scara cu ea trimite mai puțini octeți, și după ce cel mai mare fișier
       închis de ea e scos din amândouă.

T1 se judecă întâi. Dacă n-are putere, iese din scară înainte de a fi judecat T2.
Scara aceasta se hotărăște o singură dată, la punctul declarat, și se folosește
pe toate rândurile de context.

Ce rânduri hotărăsc
-------------------
Doar cele cu hotaraste = da: brațul rece, θ = 10, α = 1 și, la T2, plafonul din
contract. Restul sunt context: brațul semiînzestrat, celelalte praguri, grila lui
α și plafonul de 16 KiB.

Ce oprește calculul
-------------------
La T1 și T2, motorul are voie să închidă malițios doar ce e malițios și pe
fișierul întreg, iar la α = 1 nu are voie nici să rateze (PROTOCOL §3.3, §4.2).
O singură abatere înseamnă un defect, nu un rezultat, deci nu se scrie nimic. La
fel o regulă potrivită la T2 pe care oracolul n-a văzut-o.
"""

import argparse
import hashlib
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from app.analysis import Decision, judge
from app.analysis.params import ALPHA_GRID, ORACLE, PARAMETER_SETS, STRICT_ALPHA, EngineParams
from app.analysis.version import current_version
from measurements.oracol import OracleError, check_preregistration, read_table, table_fingerprint
from measurements.putere import ARMS, BUDGETS, PowerTestError, check_output, code_fingerprints, to_csv
from pdp import decode_vector
from pdp.schema import T1Vector
from rules.ruleset import RULESET_SHA256

# Cât costă o cerere, fără regiuni (PROTOCOL §2.4).
REQUEST_BYTES = 1024

MALICIOUS = Decision.MALICIOUS.value
VERDICTS = (MALICIOUS, Decision.NOT_DETECTED.value)

Ladder = Tuple[str, ...]        # treptele dintre T0 și T3, în ordine

COLUMNS: Tuple[str, ...] = (
    "hotaraste", "treapta", "brat", "theta", "alpha", "plafon", "scara_fara",
    "continuturi", "cereri", "inchise_malitios", "inchise_nedetectat", "ratari",
    "octeti_fara", "octeti_cu", "economie",
    "cel_mai_mare_inchis", "economie_fara_el", "putere",
)


@dataclass(frozen=True)
class Sent:
    """O cerere T2: octeții regiunilor și regulile care s-au potrivit."""

    size: int
    rules: Tuple[str, ...]


@dataclass(frozen=True)
class Content:
    sha256: str
    size: int
    disposition: str
    vector: T1Vector
    oracle: Mapping[int, str]               # θ → verdictul pe fișierul întreg
    sent: Mapping[int, Optional[Sent]]      # plafon → cererea T2; None dacă sare peste


@dataclass(frozen=True)
class Policy:
    """Cum judecă motorul pe scară."""

    params: EngineParams = ORACLE
    alpha: Union[Fraction, int] = STRICT_ALPHA
    budget: int = BUDGETS[0]


@dataclass(frozen=True)
class Walk:
    """Drumul unui conținut: ce s-a trimis și unde s-a închis."""

    size: int
    tiers: Ladder                       # treptele care au primit o cerere
    closed_by: Optional[str] = None     # None: a ajuns la T3
    decision: Optional[Decision] = None


@dataclass(frozen=True)
class Balance:
    """Scara cu treapta față de scara fără ea."""

    contents: int
    requests: int
    closed: Tuple[Tuple[Content, Decision], ...]
    missed: int
    bytes_without: int
    bytes_with: int
    largest: Optional[Content]
    saved_without_largest: int

    @property
    def saved(self) -> int:
        return self.bytes_without - self.bytes_with

    @property
    def power(self) -> bool:
        return bool(self.closed) and self.saved > 0 and self.saved_without_largest > 0


# --- Scara --------------------------------------------------------------------

def walk(content: Content, ladder: Ladder, policy: Policy) -> Walk:
    """Urcă un conținut, treaptă cu treaptă, până se închide.

    Motorul are vectorul la orice treaptă. Pe o scară fără T1, el vine odată cu
    cererea T2 și încape în cei 1 KiB ai ei.
    """
    size = 0
    visited: List[str] = []
    yara: Optional[bool] = None

    for tier in ladder:
        if tier == "T2":
            sent = content.sent[policy.budget]
            if sent is None:
                continue
            size += sent.size
            # Tăcerea nu stinge grupul: la T2 n-au răspuns toate regulile.
            yara = True if sent.rules else None

        size += REQUEST_BYTES
        visited.append(tier)
        decision = judge(content.vector, yara=yara, params=policy.params, alpha=policy.alpha).decision
        if decision is not Decision.ESCALATE:
            _check_closure(content, tier, decision, policy)
            return Walk(size, tuple(visited), tier, decision)

    return Walk(size + content.size, tuple(visited))


def _check_closure(content: Content, tier: str, decision: Decision, policy: Policy) -> None:
    """Închiderile pe care motorul le garantează, comparate cu oracolul."""
    expected = content.oracle[policy.params.theta]
    if decision.value == expected:
        return

    # O ratare la α < 1 e prețul relaxării, nu un defect.
    if decision is Decision.NOT_DETECTED and policy.alpha < STRICT_ALPHA:
        return

    raise PowerTestError(
        f"{content.sha256}: {tier} închide {decision.value}, oracolul spune {expected}, "
        f"la θ = {policy.params.theta} și α = {policy.alpha}."
    )


def balance(contents: Sequence[Content], without: Ladder, tier: str, policy: Policy) -> Balance:
    """Ce schimbă o treaptă adăugată la sfârșitul unei scări."""
    before = [walk(content, without, policy) for content in contents]
    after = [walk(content, (*without, tier), policy) for content in contents]

    closed = tuple(
        (content, step.decision) for content, step in zip(contents, after)
        if step.closed_by == tier and step.decision is not None
    )
    saved = {
        content.sha256: old.size - new.size
        for content, old, new in zip(contents, before, after)
    }
    # La mărimi egale alege amprenta, ca rezultatul să nu depindă de ordine.
    largest = max((content for content, _ in closed), key=lambda item: (item.size, item.sha256), default=None)

    return Balance(
        contents=len(contents),
        requests=sum(tier in step.tiers for step in after),
        closed=closed,
        missed=sum(
            decision is Decision.NOT_DETECTED and content.oracle[policy.params.theta] == MALICIOUS
            for content, decision in closed
        ),
        bytes_without=sum(step.size for step in before),
        bytes_with=sum(step.size for step in after),
        largest=largest,
        saved_without_largest=sum(saved.values()) - (saved[largest.sha256] if largest else 0),
    )


# --- Tabelele de intrare --------------------------------------------------------

def _names(text: str) -> Tuple[str, ...]:
    return tuple(text.split(";")) if text else ()


def _whole(path: Path, sha256: str, text: str) -> int:
    # int() ar primi și „ 12”, „+12” sau „1_2”.
    if not (text.isascii() and text.isdigit()):
        raise PowerTestError(f"{path}: {sha256}: {text!r} nu e un număr de octeți.")
    return int(text)


def load_contents(verdicts: Path, regions: Path) -> List[Content]:
    """Conținuturile măsurate la T2, cu ce spune oracolul despre ele."""
    verdict_columns = [f"verdict_theta_{params.theta}" for params in PARAMETER_SETS]
    key = ("versiune_motor", "amprenta_rulesetului")
    oracle = read_table(verdicts, (*key, *verdict_columns, "reguli_yara", "scanare_nereusita", "vector_t1"))
    measured = read_table(regions, (*key, "dispozitie", "dimensiune", *(
        f"{name}_{budget}" for budget in BUDGETS for name in ("octeti", "reguli")
    )))

    contents = []
    for sha256, row in measured.items():
        if sha256 not in oracle:
            raise PowerTestError(f"{regions}: {sha256} nu are verdict în {verdicts}.")
        reference = oracle[sha256]

        for path, owner in ((verdicts, reference), (regions, row)):
            actual = tuple(owner[column] for column in key)
            if actual != (str(current_version()), RULESET_SHA256):
                raise PowerTestError(f"{path}: {sha256} e judecat cu alt motor sau alte reguli: {actual}.")

        # Fără verdict pe fișierul întreg nu se știe dacă o închidere e o ratare.
        answers = {params.theta: reference[column] for params, column in zip(PARAMETER_SETS, verdict_columns)}
        if reference["scanare_nereusita"] or not set(answers.values()) <= set(VERDICTS):
            raise PowerTestError(f"{verdicts}: {sha256} nu are un verdict pe fișierul întreg.")

        if row["dispozitie"] not in ARMS["rece"]:
            raise PowerTestError(f"{regions}: {sha256} nu trece de T0, cu dispoziția {row['dispozitie']!r}.")

        size = _whole(regions, sha256, row["dimensiune"])
        sent: Dict[int, Optional[Sent]] = {}
        for budget in BUDGETS:
            text, rules = row[f"octeti_{budget}"], _names(row[f"reguli_{budget}"])
            if (text == "") != (size <= budget) or (rules and not text):
                raise PowerTestError(f"{regions}: {sha256}: cererea T2 nu se potrivește cu mărimea {size}.")

            unknown = set(rules) - set(_names(reference["reguli_yara"]))
            if unknown:
                raise PowerTestError(
                    f"{sha256}: la T2 s-a potrivit {min(unknown)}, pe care oracolul n-o are pe fișierul întreg."
                )

            sent[budget] = Sent(_whole(regions, sha256, text), rules) if text else None
            if text and int(text) > budget:
                raise PowerTestError(f"{regions}: {sha256}: {text} octeți trec peste plafonul de {budget}.")

        try:
            vector = decode_vector(bytes.fromhex(reference["vector_t1"]))
        except ValueError as error:
            raise PowerTestError(f"{verdicts}: {sha256}: vectorul nu se poate citi: {error}") from error

        contents.append(Content(sha256, size, row["dispozitie"], vector, answers, sent))

    return contents


# --- Bilanțul întreg --------------------------------------------------------------

def result_row(
    result: Balance, tier: str, arm: str, policy: Policy, without: Ladder, decides: bool,
) -> Dict[str, str]:
    counts = [decision for _, decision in result.closed]
    return {
        "hotaraste": "da" if decides else "nu",
        "treapta": tier,
        "brat": arm,
        "theta": str(policy.params.theta),
        "alpha": f"{float(policy.alpha):g}",
        "plafon": str(policy.budget) if tier == "T2" else "",
        "scara_fara": "-".join(("T0", *without, "T3")),
        "continuturi": str(result.contents),
        "cereri": str(result.requests),
        "inchise_malitios": str(counts.count(Decision.MALICIOUS)),
        "inchise_nedetectat": str(counts.count(Decision.NOT_DETECTED)),
        "ratari": str(result.missed),
        "octeti_fara": str(result.bytes_without),
        "octeti_cu": str(result.bytes_with),
        "economie": str(result.saved),
        "cel_mai_mare_inchis": result.largest.sha256 if result.largest else "",
        "economie_fara_el": str(result.saved_without_largest),
        "putere": "da" if result.power else "nu",
    }


def evaluate(contents: Sequence[Content]) -> List[Dict[str, str]]:
    """Toate rândurile: întâi T1, apoi T2 pe scara rămasă."""
    arms = {
        arm: [content for content in contents if content.disposition in dispositions]
        for arm, dispositions in ARMS.items()
    }
    declared = Policy()
    kept: Ladder = ("T1",) if balance(arms["rece"], (), "T1", declared).power else ()

    rows = []
    # Plafonul nu schimbă nimic la T1, deci acolo apare o singură dată.
    for tier, without, budgets in (("T1", (), BUDGETS[:1]), ("T2", kept, BUDGETS)):
        for arm, members in arms.items():
            for budget in budgets:
                for params in PARAMETER_SETS:
                    for alpha in ALPHA_GRID:
                        policy = Policy(params, alpha, budget)
                        rows.append(result_row(
                            balance(members, without, tier, policy), tier, arm, policy, without,
                            decides=arm == "rece" and policy == declared,
                        ))

    return rows


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Face bilantul de octeti al treptelor T1 si T2.")
    parser.add_argument("--preregistration", type=Path, required=True)
    parser.add_argument("--verdicts", type=Path, required=True, help="tabelul oracolului")
    parser.add_argument("--regions", type=Path, required=True, help="tabelul scris de putere.py")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args(arguments)

    try:
        check_output(options.output)
        check_preregistration(options.preregistration, {
            "amprenta motorului": current_version().fingerprint,
            "amprenta rulesetului": RULESET_SHA256,
            "amprenta tabelului de verdicte": table_fingerprint(options.verdicts),
            **code_fingerprints(),
        })

        rows = evaluate(load_contents(options.verdicts, options.regions))
        table = to_csv(COLUMNS, rows)
        with open(options.output, "xb") as opened:
            opened.write(table)
    except (OracleError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    # Fără diacritice: consola Windows poate să nu le aibă.
    for row in rows:
        if row["hotaraste"] == "da":
            print(
                f"{row['treapta']}: inchide {int(row['inchise_malitios']) + int(row['inchise_nedetectat'])} "
                f"din {row['cereri']} cereri, economie {row['economie']} B, "
                f"fara cel mai mare {row['economie_fara_el']} B, putere: {row['putere']}"
            )
    print(f"amprenta tabelului: {hashlib.sha256(table).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
