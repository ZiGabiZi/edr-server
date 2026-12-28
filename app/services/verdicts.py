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

from app.analysis import Judgement, judge
from app.services.disclosure_requests import Request, stamp
from pdp import decode_vector


# La T1 nu rulează nicio regulă, deci verdictul nu depinde de vreun ruleset.
_NO_RULESET = ""


def judge_vector(vector: bytes) -> Judgement:
    """Judecata motorului. Plafonul serverului e T1, deci nu mai are unde urca."""
    return judge(decode_vector(vector), can_escalate=False)


def record_verdict(
    connection: sqlite3.Connection,
    request: Request,
    judgement: Judgement,
    now: datetime,
) -> None:
    """Scrie verdictul lângă cererea care a adus dovada."""
    connection.execute(
        """
        INSERT INTO verdicts
            (sha256, extension_class, engine, ruleset, tier,
             verdict, score, indicators, request_id, decided_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            bytes.fromhex(request.content.sha256),
            request.content.extension_class,
            str(judgement.engine),
            _NO_RULESET,
            request.tier,
            judgement.decision.value,
            judgement.interval.score,
            json.dumps(judgement.lit),
            request.request_id,
            stamp(now),
        ),
    )
