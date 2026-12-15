"""
Adaptorul YARA: din rezultatul unei scanări în starea grupului yara.
====================================================================

Motorul primește pentru grupul yara doar True, False sau None
(interval.check_state). Modulul acesta rulează regulile primite peste octeții
primiți și traduce ce spune YARA într-una dintre cele trei stări. Nu alege
regulile și nu știe de ponderi.

    s-a potrivit o regulă              → True
    nicio regulă, la T3                → False
    nicio regulă, la T2                → None
    scanarea nu e de încredere         → None, cu motivul în failure

La T2 tăcerea nu stinge grupul: regulile care cer fișierul întreg n-au rulat
încă (contracts/PROTOCOL.md §3.3). La T3 o stinge doar dacă au rulat toate
regulile peste tot fișierul; asta o garantează apelantul.

Când o scanare nu e de încredere
--------------------------------
Trei cazuri, tratate la fel: „nu știu”, niciodată „nu s-a potrivit”.

- Eroare: YARA s-a oprit (yara.Error) sau n-a avut memorie (MemoryError).
- Expirare: a trecut limita de timp.
- Prea multe potriviri: YARA nu mai numără un șir după 1.000.000 de apariții
  și merge mai departe, fără excepție, doar cu un avertisment. Reprodus cu
  yara-python 4.5.4 pe 3 MB de zerouri: o regulă cu #a > 2000000 tace, deși e
  adevărată, iar una cu #a < 2000000 se potrivește, deși e falsă. Greșeala
  trece și la regulile care depind de prima („not p”). De aceea nici
  potrivirile celorlalte reguli din aceeași scanare nu se folosesc.

Modulul nu e importat de app.analysis: judge merge și fără yara-python.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple

import yara

from app.analysis.indicators import Evidence
from app.analysis.interval import State
from app.analysis.params import YARA_TIMEOUT_SECONDS


class ScanFailure(Enum):
    """De ce o scanare n-a dat un răspuns de încredere."""

    ERROR = "eroare"
    TIMEOUT = "expirare"
    TOO_MANY_MATCHES = "prea_multe_potriviri"


@dataclass(frozen=True)
class YaraScan:
    state: State
    matched: Tuple[str, ...] = ()           # regulile potrivite, pentru explicație
    failure: Optional[ScanFailure] = None   # None: scanarea e de încredere
    detail: str = ""                        # mesajul YARA sau șirurile plafonate


def _match(
    rules: yara.Rules, data: bytes, timeout: int, on_warning: Callable[[int, object], int],
) -> List[yara.Match]:
    return rules.match(data=data, timeout=timeout, warnings_callback=on_warning)


def _check_inputs(rules: object, data: object, evidence: object, timeout: object) -> None:
    if not isinstance(rules, yara.Rules):
        raise TypeError(f"rules trebuie să fie yara.Rules (yara.compile), nu {type(rules).__name__}.")

    # YARA primește și str, pe care l-ar scana ca UTF-8: alți octeți decât ai
    # fișierului, fără nicio eroare.
    if not isinstance(data, bytes):
        raise TypeError(f"data trebuie să fie bytes, nu {type(data).__name__}.")

    if not isinstance(evidence, Evidence):
        raise TypeError(f"evidence trebuie să fie Evidence, nu {type(evidence).__name__}.")

    if evidence is Evidence.T1:
        raise ValueError("YARA nu rulează la T1: vectorul nu conține octeții fișierului.")

    # YARA acceptă și o limită negativă sau zero, care nu mai limitează nimic.
    if type(timeout) is not int:
        raise TypeError(f"timeout trebuie să fie int, în secunde, nu {type(timeout).__name__}.")

    if timeout <= 0:
        raise ValueError(f"timeout trebuie să fie pozitiv, nu {timeout}.")


def scan(
    rules: yara.Rules,
    data: bytes,
    evidence: Evidence,
    timeout: int = YARA_TIMEOUT_SECONDS,
) -> YaraScan:
    """Rulează regulile peste octeți și întoarce starea grupului yara.

    La T2, rules conține doar regulile timpurii, iar data e reconstrucția rară.
    La T3, rules e tot rulesetul, iar data e fișierul întreg.
    """
    _check_inputs(rules, data, evidence, timeout)
    capped: List[str] = []

    def on_warning(_kind: int, string: object) -> int:
        capped.append(f"{getattr(string, 'rule', '?')}:{getattr(string, 'string', '?')}")
        return yara.CALLBACK_CONTINUE

    try:
        matches = _match(rules, data, timeout, on_warning)
    except yara.TimeoutError:   # subclasă a lui yara.Error, deci înaintea ei
        return YaraScan(None, failure=ScanFailure.TIMEOUT, detail=f"peste {timeout} s")
    except (yara.Error, MemoryError) as error:
        return YaraScan(None, failure=ScanFailure.ERROR, detail=f"{type(error).__name__}: {error}")

    if capped:
        return YaraScan(None, failure=ScanFailure.TOO_MANY_MATCHES, detail=", ".join(sorted(capped)))

    if matches:
        return YaraScan(True, matched=tuple(sorted(match.rule for match in matches)))

    return YaraScan(False if evidence is Evidence.T3 else None)
