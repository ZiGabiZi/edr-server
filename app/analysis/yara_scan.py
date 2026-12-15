"""
Adaptorul YARA: din rezultatul unei scanări în starea grupului yara.
====================================================================

Motorul primește pentru grupul yara doar True, False sau None
(interval.check_state). Modulul acesta rulează regulile primite peste octeții
primiți și traduce ce spune YARA într-una dintre cele trei stări. Nu alege
regulile și nu știe de ponderi.

    scan_file, la T3, peste tot fișierul
        s-a potrivit o regulă                        → True
        nicio regulă                                 → False

    scan_regions, la T2, peste reconstrucția rară
        s-a potrivit o regulă timpurie, pe octeți
        primiți                                      → True
        orice altceva                                → None

    scanarea nu e de încredere, la oricare           → None, cu motivul în failure

La T2 tăcerea nu stinge grupul: regulile care cer fișierul întreg n-au răspuns
încă (contracts/PROTOCOL.md §3.3). La T3 o stinge doar dacă au rulat toate
regulile peste tot fișierul; asta o garantează apelantul.

Ce înseamnă „pe octeți primiți”
-------------------------------
În reconstrucție, ce n-a venit e zero, iar YARA nu știe asta. Zerourile pot
completa un șir hex care nu există în fișier sau pot face dintr-o bucată de
cuvânt un cuvânt întreg. De aceea o potrivire se folosește doar dacă fiecare
apariție raportată a regulii stă întreagă în octeții primiți, cu încă doi pe
fiecare parte: pe aceia îi citește YARA ca să vadă unde se termină cuvântul
(fullword și \\b), doi fiindcă un caracter wide ocupă doi octeți.

Rulează tot rulesetul, compilat o singură dată, iar potrivirile regulilor care
nu sunt timpurii se lasă deoparte. O regulă timpurie nu depinde de alta, deci
răspunsul ei e același ca într-un set doar de timpurii.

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
from typing import Callable, List, Mapping, Optional, Tuple

import yara

from app.analysis.early_rules import Classification, reads_received
from app.analysis.interval import State
from app.analysis.params import YARA_TIMEOUT_SECONDS
from app.analysis.reconstruction import Reconstruction

# Câți octeți de lângă o potrivire citește YARA: un caracter, iar unul wide are doi.
NEIGHBOUR_BYTES = 2


class ScanFailure(Enum):
    """De ce o scanare n-a dat un răspuns de încredere."""

    ERROR = "eroare"
    TIMEOUT = "expirare"
    TOO_MANY_MATCHES = "prea_multe_potriviri"


@dataclass(frozen=True)
class YaraScan:
    state: State
    matched: Tuple[str, ...] = ()           # regulile potrivite, pentru explicație
    unproven: Tuple[str, ...] = ()          # timpurii potrivite și pe octeți neprimiți
    failure: Optional[ScanFailure] = None   # None: scanarea e de încredere
    detail: str = ""                        # mesajul YARA sau șirurile plafonate


def _match(
    rules: yara.Rules, data: bytes, timeout: int, on_warning: Callable[[int, object], int],
) -> List[yara.Match]:
    return rules.match(data=data, timeout=timeout, warnings_callback=on_warning)


def _check_inputs(rules: object, timeout: object) -> None:
    if not isinstance(rules, yara.Rules):
        raise TypeError(f"rules trebuie să fie yara.Rules (yara.compile), nu {type(rules).__name__}.")

    # YARA acceptă și o limită negativă sau zero, care nu mai limitează nimic.
    if type(timeout) is not int:
        raise TypeError(f"timeout trebuie să fie int, în secunde, nu {type(timeout).__name__}.")

    if timeout <= 0:
        raise ValueError(f"timeout trebuie să fie pozitiv, nu {timeout}.")


def _scan(rules: yara.Rules, data: bytes, timeout: int) -> Tuple[List[yara.Match], Optional[YaraScan]]:
    """Potrivirile sau, dacă scanarea nu e de încredere, rezultatul care spune de ce."""
    capped: List[str] = []

    def on_warning(_kind: int, string: object) -> int:
        capped.append(f"{getattr(string, 'rule', '?')}:{getattr(string, 'string', '?')}")
        return yara.CALLBACK_CONTINUE

    try:
        matches = _match(rules, data, timeout, on_warning)
    except yara.TimeoutError:   # subclasă a lui yara.Error, deci înaintea ei
        return [], YaraScan(None, failure=ScanFailure.TIMEOUT, detail=f"peste {timeout} s")
    except (yara.Error, MemoryError) as error:
        return [], YaraScan(None, failure=ScanFailure.ERROR, detail=f"{type(error).__name__}: {error}")

    if capped:
        return [], YaraScan(None, failure=ScanFailure.TOO_MANY_MATCHES, detail=", ".join(sorted(capped)))

    return matches, None


def scan_file(rules: yara.Rules, data: bytes, timeout: int = YARA_TIMEOUT_SECONDS) -> YaraScan:
    """T3: tot rulesetul, peste fișierul întreg."""
    _check_inputs(rules, timeout)

    # YARA primește și str, pe care l-ar scana ca UTF-8: alți octeți decât ai
    # fișierului, fără nicio eroare.
    if not isinstance(data, bytes):
        raise TypeError(f"data trebuie să fie bytes, nu {type(data).__name__}.")

    matches, failed = _scan(rules, data, timeout)
    if failed is not None:
        return failed

    return YaraScan(bool(matches), matched=tuple(sorted(match.rule for match in matches)))


def scan_regions(
    rules: yara.Rules,
    classified: Mapping[str, Classification],
    partial: Reconstruction,
    timeout: int = YARA_TIMEOUT_SECONDS,
) -> YaraScan:
    """T2: tot rulesetul, peste regiunile primite; contează doar regulile timpurii.

    classified e early_rules.classify_ruleset, pe textul din care s-au compilat
    rules.
    """
    _check_inputs(rules, timeout)

    if not isinstance(partial, Reconstruction):
        raise TypeError(f"partial trebuie să fie Reconstruction, nu {type(partial).__name__}.")

    if not isinstance(classified, Mapping):
        raise TypeError(f"classified trebuie să fie un dicționar, nu {type(classified).__name__}.")

    if sorted(rule.identifier for rule in rules) != sorted(classified):
        raise ValueError("classified nu are aceleași reguli ca rules.")

    matches, failed = _scan(rules, partial.data, timeout)
    if failed is not None:
        return failed

    proven: List[str] = []
    unproven: List[str] = []

    for match in matches:
        rule = classified[match.rule]
        if rule.early:
            trusted = _instances_received(match, partial) and reads_received(rule, partial)
            (proven if trusted else unproven).append(match.rule)

    return YaraScan(
        True if proven else None,
        matched=tuple(sorted(proven)),
        unproven=tuple(sorted(unproven)),
    )


def _instances_received(match: yara.Match, partial: Reconstruction) -> bool:
    """Stă fiecare apariție, cu vecinii ei, în octeții primiți?

    Toate, nu doar câte ajung: YARA nu spune pe care dintre ele s-a sprijinit
    condiția.
    """
    size = len(partial.data)

    return all(
        partial.covers(
            max(0, found.offset - NEIGHBOUR_BYTES),
            min(size, found.offset + found.matched_length + NEIGHBOUR_BYTES),
        )
        for string in match.strings
        for found in string.instances
    )
