"""
Evidența cererilor de dovezi: ce s-a cerut, cui și cum s-a încheiat.
====================================================================

O cerere trece prin trei momente:
    - e deschisă pentru un agent și așteaptă;
    - pleacă în răspunsul la heartbeat, iar de atunci îi curge termenul;
    - se încheie cu un rezultat: al agentului sau al serverului.

Regulile (contracts/PROTOCOL.md §5.4, §5.6 și §6.4):
    - un conținut are cel mult o cerere deschisă, în tot parcul. O impune baza;
    - un agent are cel mult 8 cereri trimise și neîncheiate. Restul așteaptă;
    - o cerere expiră la 5 minute de la prima trimitere, nu de la deschidere:
      așteptarea de pe server nu e vina agentului. O repornire a serverului îi dă
      din nou termenul întreg.

Ce nu face modulul: nu alege agentul, nu judecă dovada și nu ține starea
conținutului. De aceea funcțiile primesc conexiunea din event_store.transaction():
cine le cheamă poate schimba și restul în aceeași tranzacție.
"""

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Sequence, Tuple
from uuid import uuid4

from app.services.agent_service import HEARTBEAT_INTERVAL_SECONDS, server_started_at
from app.services.event_store import EventStoreError


logger = logging.getLogger(__name__)

MAX_SENT_PER_AGENT = 8
EXPIRES_AFTER = timedelta(seconds=30 * HEARTBEAT_INTERVAL_SECONDS)
# Cât ține minte agentul fișierul din spatele unui eveniment (PROTOCOL.md §6.2).
REPORT_VALID_FOR = timedelta(days=7)

# Singura treaptă pe care o cere contractul v13.
_TIER = "T1"

OK = "ok"
REFUSED_POLICY = "refused_policy"
REFUSED_UNKNOWN = "refused_unknown"

# Rezultatele pe care le poate da agentul (contracts/PROTOCOL.md §6.3).
AGENT_OUTCOMES = frozenset({
    OK,
    "content_gone",
    "content_changed",
    "content_unreadable",
    REFUSED_UNKNOWN,
    REFUSED_POLICY,
    "unsupported",
    "agent_error",
})

# Rezultatele pe care le pune serverul.
INVALID_ANSWER = "invalid_answer"
EXPIRED = "expired"
AGENT_OFFLINE = "agent_offline"
REPORT_TOO_OLD = "report_too_old"
EVIDENCE_KNOWN = "evidence_known"

# Cererea s-a încheiat fără ca agentul să fi avut ocazia să răspundă.
NEVER_ASKED = frozenset({AGENT_OFFLINE, REPORT_TOO_OLD, EVIDENCE_KNOWN})

# Cererea s-a încheiat cu un răspuns, bun sau greșit.
ANSWERED = AGENT_OUTCOMES | {INVALID_ANSWER}
OUTCOMES = ANSWERED | NEVER_ASKED | {EXPIRED}


@dataclass(frozen=True)
class Content:
    """Amprenta împreună cu clasa extensiei: aceiași octeți pot primi alt scor."""

    sha256: str
    extension_class: str


@dataclass(frozen=True)
class Request:
    request_id: str
    content: Content
    tier: str
    agent_id: str
    client_event_id: str
    confirmation: bool


@dataclass(frozen=True)
class ClosedRequests:
    """Cererile unui agent încheiate cu același rezultat."""

    agent_id: str
    tier: str
    outcome: str
    count: int
    # Câte au un răspuns cu mărimea cunoscută și câți octeți au ele.
    sized_answers: int
    answer_bytes: int


class RequestGone(Exception):
    """Serverul nu mai așteaptă răspunsul sau nu l-a așteptat niciodată de la el."""


class AlreadyAnswered(Exception):
    """Agentul a răspuns deja la cererea aceasta."""


def open_request(
    connection: sqlite3.Connection,
    content: Content,
    agent_id: str,
    client_event_id: str,
    now: datetime,
    confirmation: bool = False,
) -> Optional[Request]:
    """Pune o cerere la rând; None dacă pentru conținut e deja una deschisă."""
    request = Request(
        request_id=str(uuid4()),
        content=content,
        tier=_TIER,
        agent_id=agent_id,
        client_event_id=client_event_id,
        confirmation=confirmation,
    )
    cursor = connection.execute(
        """
        INSERT INTO disclosure_requests
            (request_id, sha256, extension_class, tier, agent_id,
             client_event_id, confirmation, opened_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (sha256, extension_class) WHERE closed_at IS NULL DO NOTHING
        """,
        (
            request.request_id,
            bytes.fromhex(content.sha256),
            content.extension_class,
            request.tier,
            agent_id,
            client_event_id,
            int(confirmation),
            stamp(now),
        ),
    )
    return request if cursor.rowcount == 1 else None


def name_latest_event(
    connection: sqlite3.Connection,
    content: Content,
    agent_id: str,
    client_event_id: str,
) -> None:
    """
    Trece cererea care încă așteaptă la agent pe ultima lui raportare.

    Agentul uită evenimentele vechi, iar fișierul e mai probabil la calea nouă.
    Cererea își păstrează rândul.
    """
    connection.execute(
        """
        UPDATE disclosure_requests SET client_event_id = ?
        WHERE sha256 = ? AND extension_class = ? AND agent_id = ?
          AND closed_at IS NULL AND first_sent_at IS NULL
        """,
        (
            client_event_id,
            bytes.fromhex(content.sha256),
            content.extension_class,
            agent_id,
        ),
    )


def requests_to_send(
    connection: sqlite3.Connection, agent_id: str, now: datetime
) -> List[Request]:
    """
    Cererile din următorul răspuns la heartbeat al agentului.

    Întâi cele trimise deja, fiindcă un răspuns la heartbeat se poate pierde, apoi
    cele mai vechi din așteptare, cât mai e loc. Celor din urmă le pornește acum
    termenul.
    """
    sent = _sent_requests(connection, agent_id, now)
    waiting = _first_waiting(connection, agent_id, len(sent), now)
    connection.executemany(
        "UPDATE disclosure_requests SET first_sent_at = ? WHERE request_id = ?",
        [(stamp(now), request.request_id) for request in waiting],
    )
    return sent + waiting


def leaving_next(
    connection: sqlite3.Connection, agent_id: str, now: datetime
) -> List[Request]:
    """Cererile pe care agentul le-ar primi prima oară la heartbeat-ul următor."""
    sent = _sent_requests(connection, agent_id, now)
    return _first_waiting(connection, agent_id, len(sent), now)


def request_answered_by(
    connection: sqlite3.Connection, request_id: str, agent_id: str, now: datetime
) -> Request:
    """
    Cererea la care agentul are voie să răspundă acum.

    Ridică AlreadyAnswered dacă a răspuns deja și RequestGone în rest. O cerere a
    altui agent arată din afară ca una expirată: diferența i-ar spune unui agent ce
    cereri au ceilalți. În jurnal se vede.
    """
    row = connection.execute(
        f"""
        SELECT {_COLUMNS}, first_sent_at, outcome
        FROM disclosure_requests
        WHERE request_id = ? AND agent_id = ? AND first_sent_at IS NOT NULL
        """,
        (request_id, agent_id),
    ).fetchone()

    if row is None:
        # `%r`, fiindcă amândouă vin de la agent: un sfârșit de linie în ele ar
        # fabrica o linie de jurnal.
        logger.warning(
            "Agent %r answered disclosure request %r, which was never sent to it.",
            agent_id,
            request_id,
        )
        raise RequestGone(request_id)

    *columns, first_sent_at, outcome = row
    if outcome in ANSWERED:
        raise AlreadyAnswered(request_id)
    if outcome is not None or first_sent_at <= _oldest_valid(now):
        raise RequestGone(request_id)

    return _request(columns)


def close_request(
    connection: sqlite3.Connection,
    request_id: str,
    outcome: str,
    run_id: str,
    now: datetime,
    answer_bytes: Optional[int] = None,
) -> None:
    """
    Încheie o cerere deschisă. `answer_bytes` e corpul răspunsului, dacă a venit unul.

    `run_id` e rularea curentă, ca la evenimente: octeții unui răspuns aparțin
    rulării în care au sosit.
    """
    if outcome not in OUTCOMES:
        raise ValueError(f"{outcome!r} is not a disclosure outcome")

    cursor = connection.execute(
        """
        UPDATE disclosure_requests
        SET closed_at = ?, outcome = ?, closed_run_id = ?, answer_bytes = ?
        WHERE request_id = ? AND closed_at IS NULL
        """,
        (stamp(now), outcome, run_id, answer_bytes or None, request_id),
    )
    if cursor.rowcount != 1:
        raise EventStoreError(f"Disclosure request {request_id!r} is not open")


def expire_requests(
    connection: sqlite3.Connection, run_id: str, now: datetime
) -> List[Request]:
    """
    Încheie cererile cu termenul trecut, ale tuturor agenților, și le întoarce.

    Doar aici se consemnează o expirare, ca cine cheamă funcția să afle de fiecare
    și să poată întreba alt agent.
    """
    expired = _open_requests(connection, "first_sent_at <= ?", (_oldest_valid(now),))
    for request in expired:
        close_request(connection, request.request_id, EXPIRED, run_id, now)
    return expired


def agents_with_open_requests(connection: sqlite3.Connection) -> List[str]:
    rows = connection.execute(
        "SELECT DISTINCT agent_id FROM disclosure_requests WHERE closed_at IS NULL"
    )
    return [agent_id for (agent_id,) in rows]


def open_requests_of(
    connection: sqlite3.Connection, agent_id: str
) -> Tuple[List[Request], List[Request]]:
    """Cererile deschise ale agentului: cele trimise și cele care așteaptă."""
    return (
        _open_requests(
            connection, "agent_id = ? AND first_sent_at IS NOT NULL", (agent_id,)
        ),
        _open_requests(
            connection, "agent_id = ? AND first_sent_at IS NULL", (agent_id,)
        ),
    )


def waiting_on_old_reports(
    connection: sqlite3.Connection, now: datetime
) -> List[Request]:
    """Cererile netrimise a căror raportare a devenit prea veche."""
    return _open_requests(
        connection,
        f"first_sent_at IS NULL AND {_REPORT_TOO_OLD}",
        (stamp(now - REPORT_VALID_FOR),),
    )


def waiting_for_bytes(connection: sqlite3.Connection, sha256: str) -> List[Request]:
    """Cererile netrimise pentru aceiași octeți, sub orice extensie."""
    return _open_requests(
        connection,
        "first_sent_at IS NULL AND sha256 = ?",
        (bytes.fromhex(sha256),),
    )


def closed_requests(
    connection: sqlite3.Connection, content: Content
) -> List[Tuple[Request, str]]:
    """Cererile încheiate pentru un conținut, fiecare cu rezultatul ei."""
    rows = connection.execute(
        f"""
        SELECT {_COLUMNS}, outcome FROM disclosure_requests
        WHERE sha256 = ? AND extension_class = ? AND closed_at IS NOT NULL
        """,
        (bytes.fromhex(content.sha256), content.extension_class),
    )
    return [(_request(columns), outcome) for *columns, outcome in rows]


def count_closed(
    connection: sqlite3.Connection,
    run_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> List[ClosedRequests]:
    """
    Cererile încheiate într-o rulare, sau în toate, pe agent, treaptă și rezultat.

    Un răspuns respins cu 409 sau 410 nu e aici: nu a încheiat nicio cerere.
    """
    rows = connection.execute(
        """
        SELECT agent_id, tier, outcome,
               COUNT(*), COUNT(answer_bytes), COALESCE(SUM(answer_bytes), 0)
        FROM disclosure_requests
        WHERE closed_at IS NOT NULL
          AND (:run_id IS NULL OR closed_run_id = :run_id)
          AND (:agent_id IS NULL OR agent_id = :agent_id)
        GROUP BY agent_id, tier, outcome
        ORDER BY agent_id, tier, outcome
        """,
        {"run_id": run_id, "agent_id": agent_id},
    )
    return [ClosedRequests(*row) for row in rows]


def count_open(
    connection: sqlite3.Connection, agent_id: Optional[str] = None
) -> Tuple[int, int]:
    """Câte cereri sunt deschise acum: cele trimise și cele care așteaptă."""
    total, sent = connection.execute(
        """
        SELECT COUNT(*), COUNT(first_sent_at) FROM disclosure_requests
        WHERE closed_at IS NULL AND (:agent_id IS NULL OR agent_id = :agent_id)
        """,
        {"agent_id": agent_id},
    ).fetchone()
    return sent, total - sent


def note_sent(
    connection: sqlite3.Connection,
    run_id: str,
    agent_id: str,
    requests: int,
    byte_count: int,
) -> None:
    """Adună cererile dintr-un răspuns la heartbeat, și pe cele repetate."""
    connection.execute(
        """
        INSERT INTO sent_requests (run_id, agent_id, requests, bytes)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (run_id, agent_id) DO UPDATE SET
            requests = requests + excluded.requests,
            bytes = bytes + excluded.bytes
        """,
        (run_id, agent_id, requests, byte_count),
    )


def sent_totals(
    connection: sqlite3.Connection,
    run_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> Tuple[int, int]:
    """Câte cereri au plecat într-o rulare, sau în toate, și câți octeți au avut."""
    return connection.execute(
        """
        SELECT COALESCE(SUM(requests), 0), COALESCE(SUM(bytes), 0)
        FROM sent_requests
        WHERE (:run_id IS NULL OR run_id = :run_id)
          AND (:agent_id IS NULL OR agent_id = :agent_id)
        """,
        {"run_id": run_id, "agent_id": agent_id},
    ).fetchone()


_COLUMNS = (
    "request_id, sha256, extension_class, tier, agent_id, client_event_id, confirmation"
)


# O cerere netrimisă numește mereu ultima raportare a agentului, cea din
# content_reports.
_REPORT_TOO_OLD = """EXISTS (
    SELECT 1 FROM content_reports AS report
    WHERE report.sha256 = disclosure_requests.sha256
      AND report.extension_class = disclosure_requests.extension_class
      AND report.agent_id = disclosure_requests.agent_id
      AND report.reported_at <= ?
)"""


def _sent_requests(
    connection: sqlite3.Connection, agent_id: str, now: datetime
) -> List[Request]:
    """Cererile trimise agentului, al căror termen încă nu a trecut."""
    return _open_requests(
        connection,
        "agent_id = ? AND first_sent_at > ?",
        (agent_id, _oldest_valid(now)),
    )


def _first_waiting(
    connection: sqlite3.Connection, agent_id: str, sent: int, now: datetime
) -> List[Request]:
    """
    Cele mai vechi cereri netrimise ale agentului, câte mai au loc.

    Cele cu raportarea prea veche se sar și aici, deși le închide verificarea de la
    heartbeat: ea poate eșua, iar între două heartbeat-uri încă nu a rulat.
    """
    # LIMIT negativ înseamnă în SQLite „fără limită".
    room = max(0, MAX_SENT_PER_AGENT - sent)
    return _open_requests(
        connection,
        f"agent_id = ? AND first_sent_at IS NULL AND NOT {_REPORT_TOO_OLD}",
        (agent_id, stamp(now - REPORT_VALID_FOR)),
        limit=room,
    )


def _open_requests(
    connection: sqlite3.Connection, condition: str, values: tuple, limit: int = -1
) -> List[Request]:
    """Cererile deschise care îndeplinesc condiția, în ordinea deschiderii."""
    rows = connection.execute(
        f"""
        SELECT {_COLUMNS} FROM disclosure_requests
        WHERE closed_at IS NULL AND {condition}
        ORDER BY rowid LIMIT ?
        """,
        (*values, limit),
    )
    return [_request(row) for row in rows]


def _request(columns: Sequence) -> Request:
    """Cererea dintr-un rând citit cu _COLUMNS."""
    request_id, digest, extension_class, tier, agent_id, event_id, confirmation = columns
    return Request(
        request_id=request_id,
        content=Content(digest.hex(), extension_class),
        tier=tier,
        agent_id=agent_id,
        client_event_id=event_id,
        confirmation=bool(confirmation),
    )


def stamp(moment: datetime) -> str:
    """UTC, mereu cu microsecunde: așa, ordinea textelor e ordinea în timp."""
    if moment.tzinfo is None:
        raise ValueError("The moment has no time zone")
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _oldest_valid(now: datetime) -> str:
    """
    O cerere trimisă atunci sau mai devreme a expirat.

    În primele 5 minute de la pornirea serverului nu expiră nimic: cât a fost oprit,
    agentul nu avea cui să răspundă. Textul gol e înaintea oricărui moment.
    """
    oldest = stamp(now - EXPIRES_AFTER)
    return oldest if oldest >= stamp(server_started_at()) else ""
