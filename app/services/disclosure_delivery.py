"""
Cererile de dovezi din răspunsul la heartbeat (contracts/PROTOCOL.md §5.3, §5.4, §6.1).

Heartbeat-ul e și semnul că agentul trăiește. De aceea funcțiile de aici nu ridică
nicio excepție: dacă evidența cererilor nu merge, răspunsul pleacă fără ele, iar
cele din bază rămân pentru heartbeat-ul următor.
"""

import logging
from datetime import datetime, timezone
from functools import partial
from typing import List

import app.services.disclosure_requests as ledger
from app.schemas.disclosure import DisclosureRequest
from app.services import content_state, event_store, measurement_run
from app.services.agent_service import is_offline


logger = logging.getLogger(__name__)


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
    """Cererile agentului, de pus în răspuns. Celor noi le pornește acum termenul."""
    now = datetime.now(timezone.utc)
    try:
        with event_store.transaction() as connection:
            return [
                DisclosureRequest(
                    request_id=request.request_id,
                    tier=request.tier,
                    sha256=request.content.sha256,
                    client_event_id=request.client_event_id,
                    confirmation=request.confirmation,
                )
                for request in ledger.requests_to_send(connection, agent_id, now)
            ]
    except Exception:
        logger.exception("Could not list the disclosure requests of agent %r", agent_id)
        return []
