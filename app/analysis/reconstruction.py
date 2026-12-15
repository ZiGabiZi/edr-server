"""
Reconstrucția rară: regiunile primite la T2, puse la locul lor în fișier.
=========================================================================

La T2 agentul trimite câteva regiuni, nu fișierul. Ca regulile YARA să vadă
offseturile adevărate, regiunile se așază la pozițiile lor într-un conținut cât
fișierul de mare, cu zerouri în rest (contracts/PROTOCOL.md §3.1).

Zerourile nu sunt octeți ai fișierului. De aceea reconstrucția ține minte și ce
a fost primit, iar cele două se fac împreună, din aceleași regiuni: nu există
cale de a da octeții fără să spui care sunt adevărați.

Regiunile vin de la agent, deci se verifică. Mărimea maximă a unui fișier nu se
judecă aici: conținutul se ține întreg în memorie, iar limita o pune apelantul.
"""

from dataclasses import dataclass
from typing import Iterable, List, Tuple


@dataclass(frozen=True)
class Reconstruction:
    """Se face doar cu reconstruct."""

    data: bytes                             # cât fișierul de mare
    received: Tuple[Tuple[int, int], ...]   # [început, sfârșit), în ordine, lipite

    def covers(self, start: int, end: int) -> bool:
        """Au fost primiți toți octeții din [start, end)?"""
        return any(first <= start and end <= last for first, last in self.received)


def reconstruct(size: int, regions: Iterable[Tuple[int, bytes]]) -> Reconstruction:
    """Așază regiunile, date ca (offset, octeți), într-un fișier de size octeți."""
    _check_whole_number("size", size)

    data = bytearray(size)
    received: List[Tuple[int, int]] = []

    for offset, content in sorted(_checked(size, regions), key=lambda region: region[0]):
        end = offset + len(content)
        start, reached = received[-1] if received else (0, 0)

        # Regiunile se pot suprapune: la un PE mic, antetul și începutul codului.
        # Dar doi octeți diferiți la aceeași poziție nu descriu niciun fișier.
        common = max(0, min(reached, end) - offset)
        if data[offset:offset + common] != content[:common]:
            raise ValueError(f"Regiunea de la {offset} contrazice alta, pe octeții comuni.")

        data[offset:end] = content

        if received and offset <= reached:
            received[-1] = (start, max(reached, end))
        else:
            received.append((offset, end))

    return Reconstruction(bytes(data), tuple(received))


def _checked(size: int, regions: Iterable[Tuple[int, bytes]]) -> List[Tuple[int, bytes]]:
    checked: List[Tuple[int, bytes]] = []

    for offset, content in regions:
        _check_whole_number("offset", offset)

        if not isinstance(content, bytes):
            raise TypeError(f"Octeții unei regiuni trebuie să fie bytes, nu {type(content).__name__}.")

        if offset + len(content) > size:
            raise ValueError(
                f"Regiunea [{offset}, {offset + len(content)}) iese din fișierul de {size} octeți."
            )

        if content:     # o regiune goală nu aduce nicio dovadă
            checked.append((offset, content))

    return checked


def _check_whole_number(name: str, value: object) -> None:
    # bool e subclasă a lui int: True ar trece drept 1.
    if type(value) is not int:
        raise TypeError(f"{name} trebuie să fie int, nu {type(value).__name__}.")

    if value < 0:
        raise ValueError(f"{name} trebuie să fie cel puțin 0, nu {value}.")
