"""
Scorul, intervalul și decizia pe treaptă.
=========================================

Transcrie contracts/PROTOCOL.md §3.2–§3.3 și §4.1–§4.2. Primește starea fiecărui
indicator (aprins, stins sau neevaluat) și starea grupului yara; întoarce scorul
evaluat, cele trei margini și decizia. Funcții pure: fără fișiere, fără rețea,
fără YARA.

Unitățile de scor
-----------------
Un indicator fără grup e o unitate, cu ponderea clasei lui. Un grup e o singură
unitate, cu ponderea lui, oricâți membri s-ar aprinde: semnele care măsoară
același lucru contează o dată. Membrii unui grup apar totuși, fiecare, în
explicația verdictului.

Garanția
--------
Cu dovada întreagă nu rămâne nimic neevaluat: marginile coincid cu scorul,
oricare ar fi α, iar decizia e verdictul oracolului (PROTOCOL §3.3). Cu dovadă
parțială și α = 1, o închidere se face doar când tot intervalul e de aceeași
parte a pragului, deci nu poate contrazice oracolul.
"""

from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import Iterable, Mapping, Optional, Tuple, Union

from app.analysis.indicators import GROUPS, INDICATORS, Indicator, group_members
from app.analysis.params import CLASS_WEIGHTS, EngineParams

State = Optional[bool]   # True aprins, False stins, None neevaluat


def check_state(name: str, state: object) -> State:
    """O stare e True, False sau None; orice altceva oprește motorul.

    Restul modulului numără doar `is True` și lasă deschis doar `is None`. O
    valoare străină n-ar fi nici una, nici alta, deci ar trece în tăcere drept
    evaluată și stinsă. Exemplul reprodus cu yara-python 4.5.4: lista de
    potriviri întoarsă de rules.match(), dată direct ca stare yara, făcea dintr-un
    fișier potrivit unul nedetectat. 1 și 0 sunt refuzate și ele: Python le
    socotește egale cu True și False, dar ele vin dintr-o conversie uitată, nu
    dintr-o evaluare.
    """
    if state is None or type(state) is bool:
        return state

    shown = repr(state)
    if len(shown) > 60:
        shown = shown[:57] + "..."

    raise TypeError(
        f"Starea lui {name} trebuie să fie True, False sau None, "
        f"nu {type(state).__name__}: {shown}."
    )


class Decision(Enum):
    """Decizia pe treaptă (PROTOCOL §4.1)."""

    MALICIOUS = "malițios"
    NOT_DETECTED = "nedetectat"
    ESCALATE = "escaladează"
    UNDECIDED_UNDER_POLICY = "nedecis_sub_politica"


@dataclass(frozen=True)
class Unit:
    """O unitate de scor: un indicator fără grup sau un grup întreg."""

    id: str
    weight: int
    state: State


@dataclass(frozen=True)
class Interval:
    score: int                  # suma ponderilor unităților aprinse
    lower: int                  # + ponderile negative neevaluate
    upper: int                  # + ponderile pozitive neevaluate
    upper_relaxed: Fraction     # + α × ponderile pozitive neevaluate (§4.2)
    alpha: Fraction
    units: Tuple[Unit, ...]

    @property
    def unevaluated(self) -> Tuple[str, ...]:
        return tuple(unit.id for unit in self.units if unit.state is None)


def group_state(member_states: Iterable[State]) -> State:
    """Starea unui grup din starea membrilor lui.

    Un membru evaluat și aprins aprinde grupul, chiar dacă alții sunt încă
    neevaluați: ponderea grupului e deja câștigată. Toți evaluați și stinși îl
    sting. Altfel grupul e neevaluat.

    Fiecare membru se verifică înainte de orice decizie, ca un membru aprins să
    nu ascundă o valoare străină de lângă el.
    """
    states = [check_state("unui membru de grup", state) for state in member_states]

    if any(state is True for state in states):
        return True

    if all(state is False for state in states):
        return False

    return None


def _exact_alpha(alpha: Union[Fraction, int]) -> Fraction:
    # Un float ar compara inexact chiar la prag (0,1 nu e reprezentabil exact),
    # iar grila e fixată ca fracții (params.ALPHA_GRID).
    if isinstance(alpha, bool) or not isinstance(alpha, (Fraction, int)):
        raise TypeError(f"α trebuie să fie Fraction sau int, nu {type(alpha).__name__}.")

    exact = Fraction(alpha)

    if not 0 <= exact <= 1:
        raise ValueError(f"α = {exact} e în afara intervalului [0, 1] (PROTOCOL §4.2).")

    return exact


def score_units(
    states: Mapping[str, State],
    yara: State,
    params: EngineParams,
    indicators: Tuple[Indicator, ...] = INDICATORS,
) -> Tuple[Unit, ...]:
    """Unitățile de scor, cu ponderea și starea fiecăreia."""
    expected = {indicator.id for indicator in indicators}

    if set(states) != expected:
        raise ValueError(
            f"Stările nu acoperă exact indicatorii: lipsesc "
            f"{sorted(expected - set(states))}, în plus {sorted(set(states) - expected)}. "
            f"Un indicator neevaluat se dă explicit ca None."
        )

    for indicator in indicators:
        check_state(indicator.id, states[indicator.id])

    check_state("yara", yara)

    units = [
        Unit(indicator.id, CLASS_WEIGHTS[indicator.klass], states[indicator.id])
        for indicator in indicators
        if indicator.group is None
    ]

    for group in GROUPS:
        # Doar yara n-are clasă: ponderea lui vine din setul de parametri, iar
        # starea lui din afara motorului structural (regulile YARA).
        if group.klass is None:
            units.append(Unit(group.id, params.yara_weight, yara))
        else:
            members = group_members(group.id, indicators)
            units.append(Unit(
                group.id,
                CLASS_WEIGHTS[group.klass],
                group_state(states[member] for member in members),
            ))

    return tuple(units)


def compute_interval(
    states: Mapping[str, State],
    yara: State,
    params: EngineParams,
    alpha: Union[Fraction, int] = 1,
    indicators: Tuple[Indicator, ...] = INDICATORS,
) -> Interval:
    """Scorul evaluat și marginile intervalului (PROTOCOL §3.3, §4.2)."""
    alpha = _exact_alpha(alpha)
    units = score_units(states, yara, params, indicators)

    score = sum(unit.weight for unit in units if unit.state is True)
    open_positive = sum(unit.weight for unit in units if unit.state is None and unit.weight > 0)
    open_negative = sum(unit.weight for unit in units if unit.state is None and unit.weight < 0)

    return Interval(
        score=score,
        lower=score + open_negative,
        upper=score + open_positive,
        upper_relaxed=score + alpha * open_positive,
        alpha=alpha,
        units=units,
    )


def decide(interval: Interval, theta: int, can_escalate: bool) -> Decision:
    """Exact una dintre cele patru decizii (PROTOCOL §4.1).

    can_escalate spune dacă politica mai permite o treaptă care poate îngusta
    intervalul; îl dă mașina de stări, nu motorul. Trebuie să fie bool: o
    listă goală sau 0 ar însemna în tăcere „nu mai urcă nimic”.
    """
    if type(can_escalate) is not bool:
        raise TypeError(f"can_escalate trebuie să fie bool, nu {type(can_escalate).__name__}.")

    if interval.lower >= theta:
        return Decision.MALICIOUS

    if interval.upper_relaxed < theta:
        return Decision.NOT_DETECTED

    if can_escalate:
        return Decision.ESCALATE

    return Decision.UNDECIDED_UNDER_POLICY
