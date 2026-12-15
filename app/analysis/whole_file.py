"""
Judecata fișierului întreg: treapta T3 și oracolul.
===================================================

Leagă cele trei părți ale motorului peste tot conținutul unui fișier: vectorul
T1 refăcut de pdp, scanarea cu toate regulile YARA și scorul. Același drum îl
face serverul la T3 și gazda când calculează oracolul, deci cele două nu pot da
verdicte diferite pe același conținut (contracts/PROTOCOL.md §3.6).

Cu dovada întreagă nu mai rămâne nimic de cerut, deci verdictul e unul din trei:
malițios, nedetectat sau analysis_failed. Ultimul apare într-un singur caz:
scanarea YARA n-a dat un răspuns de încredere, iar structura singură nu atinge
pragul (PROTOCOL §3.2). Un fișier stricat nu ajunge acolo: pdp pune un steag în
vector, iar regulile YARA rulează oricum.

Nu citește fișiere și nu verifică amprente: primește octeții, iar cine îi
citește răspunde că sunt ai fișierului cerut.

Importă yara_scan, deci cere yara-python și nu e importat de app.analysis.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Sequence, Tuple

import yara

from app.analysis import Judgement, judge
from app.analysis.extension_class import extension_class
from app.analysis.interval import Decision
from app.analysis.params import ORACLE, YARA_TIMEOUT_SECONDS, EngineParams
from app.analysis.yara_scan import YaraScan, scan_file
from pdp import decode_vector, extract_vector


class Verdict(Enum):
    """Verdictul motorului (PROTOCOL §1), nu decizia pe o treaptă."""

    MALICIOUS = "malițios"
    NOT_DETECTED = "nedetectat"
    ANALYSIS_FAILED = "analysis_failed"


# Fără ESCALATE: de la fișierul întreg nu mai e unde urca. Nedecis rămâne doar
# fișierul căruia scanarea nereușită îi lasă deschis grupul yara.
_VERDICTS: Dict[Decision, Verdict] = {
    Decision.MALICIOUS: Verdict.MALICIOUS,
    Decision.NOT_DETECTED: Verdict.NOT_DETECTED,
    Decision.UNDECIDED_UNDER_POLICY: Verdict.ANALYSIS_FAILED,
}


@dataclass(frozen=True)
class FileVerdict:
    verdict: Verdict
    judgement: Judgement        # scorul, unitățile, indicatorii aprinși, parametrii


@dataclass(frozen=True)
class FileResult:
    extension_class: str                    # face parte din cheia verdictului
    vector: bytes                           # T1, exact cum l-ar trimite agentul
    scan: YaraScan                          # regulile potrivite sau cauza eșecului
    verdicts: Tuple[FileVerdict, ...]       # câte unul pentru fiecare set de parametri


def judge_file(
    data: bytes,
    extension: str,
    rules: yara.Rules,
    parameter_sets: Sequence[EngineParams] = (ORACLE,),
    timeout: int = YARA_TIMEOUT_SECONDS,
) -> FileResult:
    """Verdictul pe tot conținutul, cu extensia pe care fișierul o are pe endpoint.

    rules e rulesetul întreg (rules.ruleset.load). Pragurile cerute se judecă pe
    același vector și pe aceeași scanare: ele nu schimbă dovada, doar scorul.
    """
    # pdp ar face din bytes(5) cinci zerouri și ar judeca un fișier inexistent.
    if not isinstance(data, bytes):
        raise TypeError(f"data trebuie să fie bytes, nu {type(data).__name__}.")

    if not parameter_sets:
        raise ValueError("Lipsește setul de parametri: n-ar ieși niciun verdict.")

    klass = extension_class(extension)
    vector = extract_vector(data, extension)
    scan = scan_file(rules, data, timeout)

    judgements = [
        judge(decode_vector(vector), yara=scan.state, params=params, can_escalate=False)
        for params in parameter_sets
    ]

    return FileResult(
        extension_class=klass,
        vector=vector,
        scan=scan,
        verdicts=tuple(
            FileVerdict(_VERDICTS[judgement.decision], judgement) for judgement in judgements
        ),
    )
