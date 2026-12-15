"""
Versiunea motorului: un număr declarat și amprenta codului.
===========================================================

Cheia unui verdict e (sha256, clasa_extensiei, versiune_motor,
amprenta_rulesetului, treaptă_de_dovadă) (contracts/PROTOCOL.md §3.6). Un vector
diferit dă alt verdict, deci versiunea motorului acoperă și extractorul:
amprenta se ia peste codul din pdp/ și din app/analysis/.

Regula: orice schimbare a acestui cod, inclusiv un comentariu, cere un număr
nou. versions.json păstrează istoricul număr → amprentă, iar un test pică dacă
amprenta curentă nu e cea a numărului curent. Așa, un verdict pre-înregistrat
cu versiunea N nu poate fi reprodus pe tăcute cu alt cod sub același N. Ce
testul nu poate opri: rescrierea amprentei unui număr deja folosit; aceea se
vede doar în istoria git.

Când e „folosit” un număr: din momentul în care un verdict pre-înregistrat în
measurements/ îl poartă. Până atunci numărul e deschis: o schimbare făcută în
mai mulți pași, fiecare comis separat, rescrie amprenta numărului deschis la
fiecare pas, ca testul să treacă după fiecare commit. După ce un verdict îl
poartă, amprenta lui nu se mai atinge; orice schimbare cere numărul următor.

De ce textul fișierelor și nu arborele sintactic: un AST fără comentarii ar
ignora schimbările de comentarii, dar forma lui diferă între versiunile de
Python (agentul are 3.14, serverul 3.12). Textul, cu capetele de linie aduse la
LF, e același pe Windows și pe Linux.
"""

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Tuple

ENGINE_VERSION = 2

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSIONS_FILE = Path(__file__).with_name("versions.json")

# Directoarele al căror cod hotărăște verdictul, relativ la rădăcina repo-ului.
COVERED_DIRECTORIES: Tuple[str, ...] = ("pdp", "app/analysis")


@dataclass(frozen=True)
class EngineVersion:
    number: int
    fingerprint: str    # SHA-256 hex al codului acoperit

    def __str__(self) -> str:
        return f"{self.number}+{self.fingerprint[:12]}"


def covered_files(root: Path = REPO_ROOT) -> Tuple[Path, ...]:
    """Fișierele .py acoperite, sortate după calea relativă cu /."""
    files = [
        path
        for directory in COVERED_DIRECTORIES
        for path in (root / directory).rglob("*.py")
        if "__pycache__" not in path.parts
    ]
    return tuple(sorted(files, key=lambda path: path.relative_to(root).as_posix()))


def code_fingerprint(root: Path = REPO_ROOT) -> str:
    """SHA-256 peste calea relativă și textul fiecărui fișier acoperit.

    Fiecare fișier intră ca: calea, NUL, lungimea textului, NUL, textul. Lungimea
    împiedică două împărțiri diferite ale acelorași octeți să dea aceeași
    amprentă.
    """
    digest = hashlib.sha256()

    for path in covered_files(root):
        text = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0")
        digest.update(str(len(text)).encode("ascii") + b"\0")
        digest.update(text)

    return digest.hexdigest()


def recorded_versions(path: Path = VERSIONS_FILE) -> Dict[int, str]:
    """Istoricul din versions.json: număr → amprentă."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {int(number): fingerprint for number, fingerprint in raw.items()}


@lru_cache(maxsize=1)
def current_version() -> EngineVersion:
    """Versiunea codului care rulează acum. Se calculează o dată pe proces."""
    return EngineVersion(ENGINE_VERSION, code_fingerprint())
