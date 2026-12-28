"""
Conținuturile sosite cât depozitul de reputație nu răspundea (PROTOCOL.md §5.8).
==============================================================================

Banda le dă `hold`: nu se știe dacă au nevoie de analiză. Un fișier văzut o singură
dată nu mai trimite alt eveniment, deci nu poate aștepta o a doua vedere. La fiecare
heartbeat, serverul întreabă din nou depozitul, iar conținutul trece prin bandă.

Decizia evenimentului rămâne `hold`, cum a fost luată la sosire (METRICS.md §3.7).
Dispoziția aflată mai târziu stă separat, în `held_contents`: fără ea, un fișier
despre care se află că e malițios nu ar lăsa nicio urmă.
"""

import logging
import sqlite3
from datetime import datetime, timezone
from functools import partial
from threading import Lock
from typing import Any, Dict, List, Tuple

from app.services import (
    content_state,
    event_store,
    measurement_run,
    reputation_disposition,
    uncertainty_band,
)
from app.services.agent_service import is_offline
from app.services.disclosure_requests import Content, stamp


logger = logging.getLogger(__name__)

# Câte conținuturi se reiau la un heartbeat. Scrierea lor ține lacătul bazei, iar
# după o pană lungă pot fi mii; restul așteaptă heartbeat-ul următor.
_AT_ONCE = 200

_releasing = Lock()


def hold(connection: sqlite3.Connection, content: Content, now: datetime) -> None:
    """
    Ține minte că despre conținut nu s-a aflat nimic.

    Cât așteaptă, rămâne momentul primei sosiri. După o pană nouă, așteaptă din nou:
    între timp instantaneul se putea schimba.
    """
    connection.execute(
        """
        INSERT INTO held_contents (sha256, extension_class, held_at)
        VALUES (?, ?, ?)
        ON CONFLICT (sha256, extension_class) DO UPDATE SET
            held_at = excluded.held_at, released_at = NULL, disposition = NULL
        WHERE disposition IS NOT NULL
        """,
        (bytes.fromhex(content.sha256), content.extension_class, stamp(now)),
    )


def release_held_contents() -> None:
    """
    Reia conținuturile rămase în `hold`, dacă depozitul de reputație răspunde.

    Nu ridică nicio excepție: ce nu s-a putut relua rămâne pentru heartbeat-ul
    următor.
    """
    # Un singur fir. Celelalte ar aștepta degeaba deschiderea aceluiași instantaneu.
    if not _releasing.acquire(blocking=False):
        return
    try:
        _release()
    except Exception:
        logger.exception("Could not release the held contents")
    finally:
        _releasing.release()


def _release() -> None:
    with event_store.transaction() as connection:
        waiting = connection.execute(
            """
            SELECT sha256, extension_class FROM held_contents
            WHERE disposition IS NULL ORDER BY held_at LIMIT ?
            """,
            (_AT_ONCE,),
        ).fetchall()
    if not waiting:
        return

    # În afara tranzacției: depozitul de reputație poate răspunde greu, iar prima
    # consultare a unei rulări scrie și ea în baza evenimentelor.
    run_id = measurement_run.current_run_id()
    answers: List[Tuple[Content, str]] = []
    for digest, extension_class in waiting:
        disposition = reputation_disposition.for_held_content(digest.hex(), run_id)
        if disposition is None:
            break
        answers.append((Content(digest.hex(), extension_class), disposition))
    if not answers:
        return

    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        for content, disposition in answers:
            _pass_through_band(connection, content, disposition, now)
    logger.info("Released %d held contents.", len(answers))


def _pass_through_band(
    connection: sqlite3.Connection,
    content: Content,
    disposition: str,
    now: datetime,
) -> None:
    key = (bytes.fromhex(content.sha256), content.extension_class)
    connection.execute(
        """
        UPDATE held_contents SET disposition = ?, released_at = ?
        WHERE sha256 = ? AND extension_class = ?
        """,
        (disposition, stamp(now), *key),
    )

    # Registrul îl are deja, deci e o vedere repetată. Că nu l-a analizat nimeni
    # până acum o spune starea lui.
    decision = uncertainty_band.decide(disposition, prior_sighting=True)
    if decision not in uncertainty_band.SENT_TO_ANALYSIS:
        return

    # Toți cei care l-au raportat, nu doar ultimul: după un refuz din politică, numai
    # un agent încă neîntrebat redeschide analiza.
    reporters = connection.execute(
        "SELECT agent_id FROM content_reports WHERE sha256 = ? AND extension_class = ?",
        key,
    ).fetchall()
    for (agent_id,) in reporters:
        content_state.request_evidence(
            connection, content, agent_id, partial(is_offline, now=now), now
        )


def totals() -> Dict[str, Any]:
    """Câte conținuturi mai așteaptă depozitul și ce s-a aflat despre celelalte."""
    with event_store.transaction() as connection:
        counts = dict(
            connection.execute(
                "SELECT disposition, COUNT(*) FROM held_contents GROUP BY disposition"
            ).fetchall()
        )
    waiting = counts.pop(None, 0)
    answered = reputation_disposition.VALID_DISPOSITIONS - {
        reputation_disposition.REPUTATION_UNAVAILABLE
    }
    return {
        "waiting": waiting,
        "released": dict.fromkeys(sorted(answered), 0) | counts,
        "note": (
            "Continuturile sosite cat depozitul de reputatie nu raspundea: cate "
            "asteapta inca si ce dispozitie au primit celelalte dupa aceea. Se "
            "numara continuturi, in toata baza, nu evenimentele rularii."
        ),
    }
