"""
Cererile de dovezi din răspunsul la heartbeat și grăbirea lor
(contracts/PROTOCOL.md §5.3, §5.4, §6.1 și §6.6).

Heartbeat-ul e și semnul că agentul trăiește. De aceea funcțiile de aici nu ridică
nicio excepție: dacă evidența cererilor nu merge, răspunsul pleacă fără ele, iar
cele din bază rămân pentru heartbeat-ul următor. La fel, un eveniment sau o dovadă
deja salvate nu primesc o eroare doar fiindcă nu se știe ce urmează.
"""

import logging
from datetime import datetime, timezone
from functools import partial
from typing import List, Optional

from pydantic import TypeAdapter

import app.services.disclosure_requests as ledger
from app.schemas.disclosure import DisclosureRequest
from app.services import content_state, event_store, measurement_run
from app.services.agent_service import is_offline


logger = logging.getLogger(__name__)

NO_ACTION = "none"
# Agentul trimite un heartbeat imediat, fără să aștepte intervalul.
REQUEST_PENDING = "request_pending"

_REQUEST_LIST = TypeAdapter(List[DisclosureRequest])


def review_open_requests() -> None:
    """
    Încheie cererile care nu mai au rost și întreabă alți agenți.

    Se cheamă înainte ca registrul să noteze că agentul a dat un semn, fie el
    heartbeat sau înregistrare. Altfel, unul întors după o noapte ar părea că a fost
    pornit tot timpul și că a lăsat cererile să expire, deci n-ar mai fi întrebat.
    """
    now = datetime.now(timezone.utc)
    try:
        run_id = measurement_run.current_run_id()
        with event_store.transaction() as connection:
            content_state.review_requests(
                connection, partial(is_offline, now=now), run_id, now
            )
    except Exception:
        logger.exception("Could not review the open disclosure requests")


def requests_for_agent(agent_id: str) -> List[DisclosureRequest]:
    """
    Cererile agentului, de pus în răspuns. Celor noi le pornește acum termenul.

    Costul lor se scrie în aceeași tranzacție: ori pleacă și se numără, ori niciuna.
    """
    now = datetime.now(timezone.utc)
    try:
        run_id = measurement_run.current_run_id()
        with event_store.transaction() as connection:
            requests = [
                DisclosureRequest(
                    request_id=request.request_id,
                    tier=request.tier,
                    sha256=request.content.sha256,
                    client_event_id=request.client_event_id,
                    confirmation=request.confirmation,
                )
                for request in ledger.requests_to_send(connection, agent_id, now)
            ]
            if requests:
                ledger.note_sent(
                    connection, run_id, agent_id, len(requests), _added_bytes(requests)
                )
        return requests
    except Exception:
        logger.exception("Could not list the disclosure requests of agent %r", agent_id)
        return []


def _added_bytes(requests: List[DisclosureRequest]) -> int:
    """Cu cât cresc cererile răspunsul. Parantezele listei sunt acolo și fără ele."""
    return len(_REQUEST_LIST.dump_json(requests)) - len("[]")


def next_action_after_event(agent_id: str, client_event_id: Optional[str]) -> str:
    """Grăbește heartbeat-ul doar dacă el aduce chiar cererea acestui eveniment."""
    named = {request.client_event_id for request in _leaving_next(agent_id)}
    return REQUEST_PENDING if client_event_id in named else NO_ACTION


def next_action_after_answer(agent_id: str) -> str:
    """Un răspuns eliberează un loc, deci poate pleca o cerere care aștepta."""
    return REQUEST_PENDING if _leaving_next(agent_id) else NO_ACTION


def _leaving_next(agent_id: str) -> List[ledger.Request]:
    try:
        with event_store.transaction() as connection:
            return ledger.leaving_next(connection, agent_id, datetime.now(timezone.utc))
    except Exception:
        logger.exception("Could not look up the next requests of agent %r", agent_id)
        return []
