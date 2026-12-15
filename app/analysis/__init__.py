"""
Motorul de analiză al protocolului de divulgare progresivă.
===========================================================

Judecă un fișier după regulile din contracts/PROTOCOL.md §3–§4: indicatorii,
grupurile, scorul, intervalul și decizia pe treaptă. judge nu citește fișiere și
nu rulează YARA; primește vectorul T1 decodat de pdp.decode_vector și, separat,
starea grupului yara, pe care o dă yara_scan.

Stă doar pe server și pe gazdă, nu pe agent.

Părțile
-------
    params.py          numerele: θ, ponderile, α, pragurile indicatorilor
    indicators.py      tabelul indicatorilor și al grupurilor; vector → aprins/stins
    interval.py        unitățile de scor, marginile, decizia
    version.py         numărul declarat și amprenta codului
    early_rules.py     textul unei reguli YARA → poate rula la T2 sau doar la T3
    reconstruction.py  regiunile primite la T2, puse la locul lor în fișier
    extension_class.py extensia de pe endpoint → clasa ei, din cheia verdictului
    yara_scan.py       regulile YARA peste octeți → starea grupului yara
    whole_file.py      fișierul întreg → verdict: treapta T3 și oracolul

Ultimele două cer yara-python, deci nu sunt importate de aici.

API-ul
------
    judge(vector, yara=None, params=ORACLE, alpha=1, can_escalate=True) -> Judgement
"""

from dataclasses import dataclass
from fractions import Fraction
from typing import Tuple, Union

from app.analysis.indicators import INDICATORS, evaluate
from app.analysis.interval import Decision, Interval, State, compute_interval, decide
from app.analysis.params import ORACLE, EngineParams
from app.analysis.version import EngineVersion, current_version
from pdp.schema import FLAG_TRUNCATED, FLAG_UNREADABLE, Family, T1Vector

# Ce spune antetul vectorului despre fișier, pentru explicație. Nu schimbă
# scorul: un bloc necitibil și-a stins deja indicatorii în indicators.py.
NOTE_UNREADABLE = "structura_necitibila"
NOTE_TRUNCATED = "fisier_trunchiat"


@dataclass(frozen=True)
class Judgement:
    family: Family
    params: EngineParams
    interval: Interval
    decision: Decision
    lit: Tuple[str, ...]        # indicatorii aprinși, membrii grupurilor fiecare
    notes: Tuple[str, ...]      # observațiile din antet
    engine: EngineVersion       # cine a judecat: cheia verdictului, PROTOCOL §3.6


def judge(
    vector: T1Vector,
    yara: State = None,
    params: EngineParams = ORACLE,
    alpha: Union[Fraction, int] = 1,
    can_escalate: bool = True,
) -> Judgement:
    """Scorul, intervalul și decizia pentru un vector T1.

    yara e starea grupului yara: None cât timp regulile n-au rulat (la T1
    mereu), True sau False după ce au rulat. can_escalate îl dă mașina de
    stări: dacă politica mai permite o treaptă care poate îngusta intervalul.

    Intrările vin din afara motorului, deci se verifică aici: un vector care
    nu e T1Vector sau un set de parametri care nu e EngineParams opresc
    judecata; starea yara și can_escalate le verifică interval.py.
    """
    if not isinstance(vector, T1Vector):
        raise TypeError(f"vector trebuie să fie T1Vector (pdp.decode_vector), nu {type(vector).__name__}.")

    if not isinstance(params, EngineParams):
        raise TypeError(f"params trebuie să fie EngineParams, nu {type(params).__name__}.")

    states = evaluate(vector)
    interval = compute_interval(states, yara, params, alpha)

    notes = tuple(
        note for flag, note in ((FLAG_UNREADABLE, NOTE_UNREADABLE), (FLAG_TRUNCATED, NOTE_TRUNCATED))
        if vector.has_flag(flag)
    )

    return Judgement(
        family=vector.family,
        params=params,
        interval=interval,
        decision=decide(interval, params.theta, can_escalate),
        lit=tuple(indicator.id for indicator in INDICATORS if states[indicator.id]),
        notes=notes,
        engine=current_version(),
    )


__all__ = [
    "Decision",
    "EngineParams",
    "EngineVersion",
    "Interval",
    "Judgement",
    "NOTE_TRUNCATED",
    "NOTE_UNREADABLE",
    "ORACLE",
    "judge",
]
