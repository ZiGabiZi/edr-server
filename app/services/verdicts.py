"""
Verdictul dat de motor pe dovada unui agent (contracts/PROTOCOL.md §3.6 și §4.1).

La T1 regulile YARA nu au rulat, iar o potrivire ar ajunge singură la prag. De
aceea un vector poate dovedi doar că fișierul e malițios. Altfel fișierul rămâne
nedecis, niciodată „curat”.

Un verdict nu se modifică. Cheia lui numește tot ce l-a hotărât, deci un motor nou
adaugă alt rând.
"""

import json
import sqlite3
from datetime import datetime
from typing import Optional

from app.analysis import Judgement, judge
from app.analysis.extension_class import UNKNOWN
from app.services.disclosure_requests import Content, stamp
from pdp import Family, VectorFormatError, decode_vector
from pdp.schema import FLAG_EXTENSION_MISMATCH, encode_vector


# La T1 nu rulează nicio regulă, deci verdictul nu depinde de vreun ruleset.
_NO_RULESET = ""

# Familiile recunoscute din conținut, fiecare cu clasa extensiilor ei. La celelalte,
# extensia hotărăște ce se măsoară.
_OWN_CLASS = {
    Family.PE: "pe",
    Family.MSI: "msi",
    Family.LNK: "lnk",
    Family.ARCHIVE: "arhivă",
}


def vector_for_class(vector: bytes, extension_class: str) -> Optional[bytes]:
    """
    Vectorul pe care l-ar da aceiași octeți cu o extensie din altă clasă.

    None dacă doar un agent îl poate calcula: la scripturi, html și fișierele
    nerecunoscute, extensia schimbă măsurile (contracts/PROTOCOL.md §3.7). La fel
    pentru un vector păstrat într-o schemă pe care serverul nu o mai citește.
    """
    try:
        known = decode_vector(vector)
    except VectorFormatError:
        return None
    if known.family not in _OWN_CLASS:
        return None

    flags = known.flags & ~FLAG_EXTENSION_MISMATCH
    if extension_class not in (_OWN_CLASS[known.family], UNKNOWN):
        flags |= FLAG_EXTENSION_MISMATCH
    return encode_vector(known.family, flags, known.general, known.block)


def judge_vector(vector: bytes) -> Judgement:
    """Judecata motorului. Plafonul serverului e T1, deci nu mai are unde urca."""
    return judge(decode_vector(vector), can_escalate=False)


def record_verdict(
    connection: sqlite3.Connection,
    content: Content,
    tier: str,
    request_id: str,
    judgement: Judgement,
    now: datetime,
) -> None:
    """
    Scrie verdictul lângă cererea care a adus dovada.

    Cererea poate fi a aceluiași fișier cu altă extensie.
    """
    connection.execute(
        """
        INSERT INTO verdicts
            (sha256, extension_class, engine, ruleset, tier,
             verdict, score, indicators, request_id, decided_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            bytes.fromhex(content.sha256),
            content.extension_class,
            str(judgement.engine),
            _NO_RULESET,
            tier,
            judgement.decision.value,
            judgement.interval.score,
            json.dumps(judgement.lit),
            request_id,
            stamp(now),
        ),
    )
