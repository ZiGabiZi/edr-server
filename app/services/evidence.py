"""
Dovezile T1 primite și ce spun ele împreună (contracts/PROTOCOL.md §3.7 și §5.2).
===============================================================================

Vectorul e o afirmație a agentului, iar serverul nu are fișierul. De aceea un verdict
are nevoie de doi agenți: dacă al doilea trimite aceeași dovadă, verdictul e
confirmat; dacă trimite alta, unul dintre ei greșește și nu se știe care.

Se compară doar dovezi calculate cu aceeași versiune a extractorului. Altă versiune
poate da alt vector pentru același fișier, fără ca vreun agent să mintă.
"""

import logging
import sqlite3
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from app.services.disclosure_requests import Content, Request
from app.services.event_store import warn_after_commit
from app.services.verdicts import vector_for_class
from pdp import SCHEMA_VERSION


logger = logging.getLogger(__name__)

CONFIRMED = "confirmed"
CONTRADICTED = "contradicted"
NOT_COMPARABLE = "not_comparable"


@dataclass(frozen=True)
class Evidence:
    """Vectorul T1 și versiunea extractorului care l-a calculat."""

    vector: bytes
    extractor_version: str


@dataclass(frozen=True)
class KnownEvidence:
    """Dovada unui agent, adusă la clasa de extensie a fișierului judecat."""

    evidence: Evidence
    agent_id: str
    request_id: str
    tier: str


def known_evidence(
    connection: sqlite3.Connection, content: Content
) -> List[KnownEvidence]:
    """
    Dovezile din care se poate judeca fișierul, în ordinea sosirii.

    Și cele date pentru aceiași octeți cu altă extensie, dacă vectorul lor se poate
    aduce la extensia de acum. Un vector dintr-o schemă mai veche nu se mai poate
    citi, deci fișierul se cere din nou.
    """
    rows = connection.execute(
        """
        SELECT extension_class, vector, extractor_version, agent_id, request_id, tier
        FROM disclosure_requests JOIN t1_evidence USING (request_id)
        WHERE sha256 = ? AND closed_at IS NOT NULL
          -- Primul octet al vectorului e versiunea schemei.
          AND substr(vector, 1, 1) = ?
        ORDER BY closed_at, disclosure_requests.rowid
        """,
        (bytes.fromhex(content.sha256), bytes([SCHEMA_VERSION])),
    )

    known = []
    for extension_class, vector, version, *source in rows.fetchall():
        if extension_class != content.extension_class:
            vector = vector_for_class(vector, content.extension_class)
        if vector is not None:
            known.append(KnownEvidence(Evidence(vector, version), *source))
    return known


def is_contradicted(known: Sequence[KnownEvidence]) -> bool:
    """Același extractor a dat vectori diferiți pentru același fișier."""
    different = {item.evidence for item in known}
    return len({evidence.extractor_version for evidence in different}) < len(different)


def deciding_evidence(known: Sequence[KnownEvidence]) -> Tuple[KnownEvidence, bool]:
    """
    Dovada după care se judecă fișierul și dacă o susțin doi agenți.

    Prima trimisă la fel de doi agenți; dacă nu e niciuna, prima sosită. Cât parcul
    are două versiuni de extractor, cea confirmată poate să nu fie prima sosită.
    """
    for item in known:
        if any(
            other.agent_id != item.agent_id and other.evidence == item.evidence
            for other in known
        ):
            return item, True
    return known[0], False


def store_evidence(
    connection: sqlite3.Connection, request: Request, evidence: Evidence
) -> None:
    """Păstrează dovada și o compară cu cele de dinainte."""
    before = known_evidence(connection, request.content)
    connection.execute(
        "INSERT INTO t1_evidence (request_id, vector, extractor_version)"
        " VALUES (?, ?, ?)",
        (request.request_id, evidence.vector, evidence.extractor_version),
    )

    result = _compare(evidence, request.agent_id, before)
    if result is None:
        return
    connection.execute(
        "INSERT INTO evidence_comparisons (request_id, result) VALUES (?, ?)",
        (request.request_id, result),
    )
    if result == CONTRADICTED:
        warn_after_commit(
            logger,
            "Agent %r gave other evidence than %s for content %s (%s), with the same "
            "extractor: one of them is wrong. The content stays undecided.",
            request.agent_id,
            ", ".join(sorted({repr(item.agent_id) for item in before})),
            request.content.sha256,
            request.content.extension_class,
        )


def _compare(
    evidence: Evidence, agent_id: str, before: Sequence[KnownEvidence]
) -> Optional[str]:
    """Ce adaugă dovada nouă; None dacă e prima sau o repetă doar pe a agentului."""
    same_extractor = [
        item
        for item in before
        if item.evidence.extractor_version == evidence.extractor_version
    ]
    if any(item.evidence != evidence for item in same_extractor):
        return CONTRADICTED
    if any(item.agent_id != agent_id for item in same_extractor):
        return CONFIRMED
    if any(item.agent_id != agent_id for item in before):
        return NOT_COMPARABLE
    return None


def count_comparisons(
    connection: sqlite3.Connection,
    run_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> Dict[str, int]:
    """Ce au arătat dovezile venite după prima, într-o rulare sau în toate."""
    counts = dict(
        connection.execute(
            """
            SELECT result, COUNT(*)
            FROM evidence_comparisons JOIN disclosure_requests USING (request_id)
            WHERE (:run_id IS NULL OR closed_run_id = :run_id)
              AND (:agent_id IS NULL OR agent_id = :agent_id)
            GROUP BY result
            """,
            {"run_id": run_id, "agent_id": agent_id},
        ).fetchall()
    )
    return dict.fromkeys((CONFIRMED, CONTRADICTED, NOT_COMPARABLE), 0) | counts
