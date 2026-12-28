"""
Răspunsul unui agent la o cerere de dovezi (contracts/PROTOCOL.md §6.3 și §6.4).

Un răspuns greșit la o cerere cunoscută o închide, iar serverul întreabă următorul
agent. De aceea forma lui se judecă aici, nu în schemă: un refuz al schemei ar veni
înainte să se știe ce cerere e de închis.

Vectorul e o afirmație a agentului. Se verifică doar că extractorul l-ar fi putut
produce, nu și că descrie fișierul cerut.
"""

import base64
import logging
import re
from datetime import datetime, timezone
from functools import partial
from typing import Optional

import app.services.disclosure_requests as ledger
from app.analysis import Decision, Judgement
from app.schemas.disclosure import DisclosureAnswer
from app.services import content_state, event_store, measurement_run
from app.services.agent_service import is_offline
from app.services.content_state import Evidence
from app.services.event_service import note_run_observed
from pdp import decode_vector


logger = logging.getLogger(__name__)


class InvalidAnswer(Exception):
    """Răspunsul nu respectă contractul. Cererea lui e deja închisă."""


def receive_answer(answer: DisclosureAnswer, answer_bytes: Optional[int]) -> None:
    """
    Încheie cererea la care răspunde agentul.

    Ridică AlreadyAnswered sau RequestGone dacă nu mai e nimic de încheiat și
    InvalidAnswer dacă răspunsul e greșit.
    """
    now = datetime.now(timezone.utc)
    run_id = measurement_run.current_run_id()
    # Și un răspuns refuzat mai jos a fost numărat pe fir, tot în rularea aceasta.
    note_run_observed(run_id)
    offline = partial(is_offline, now=now)

    evidence: Optional[Evidence] = None
    problem: Optional[InvalidAnswer] = None
    judgement: Optional[Judgement] = None
    try:
        evidence = _read_evidence(answer)
    except InvalidAnswer as error:
        problem = error

    with event_store.transaction() as connection:
        request = ledger.request_answered_by(
            connection, answer.request_id, answer.agent_id, now
        )
        if evidence is not None:
            judgement = content_state.record_evidence(
                connection, request, evidence, run_id, now, answer_bytes
            )
        else:
            outcome = answer.outcome if problem is None else ledger.INVALID_ANSWER
            content_state.fail_request(
                connection, request, outcome, offline, run_id, now, answer_bytes
            )

    if problem is not None:
        logger.warning(
            "Agent %r sent an invalid answer to disclosure request %s: %s.",
            answer.agent_id,
            request.request_id,
            problem,
        )
        # Abia după tranzacție: ridicată înăuntru, ar anula închiderea cererii.
        raise problem

    if judgement is not None and judgement.decision is Decision.MALICIOUS:
        logger.warning(
            "Content %s (%s) judged malicious from the evidence of agent %r: "
            "score %d, indicators %s.",
            request.content.sha256,
            request.content.extension_class,
            answer.agent_id,
            judgement.interval.score,
            ", ".join(judgement.lit),
        )

    if answer.outcome == ledger.REFUSED_UNKNOWN:
        logger.warning(
            "Agent %r does not know the event of disclosure request %s (%r): either "
            "it never reported it, or it no longer remembers it.",
            answer.agent_id,
            request.request_id,
            request.client_event_id,
        )


def _read_evidence(answer: DisclosureAnswer) -> Optional[Evidence]:
    """Dovada dintr-un răspuns `ok`; None la celelalte rezultate."""
    if answer.outcome not in ledger.AGENT_OUTCOMES:
        raise InvalidAnswer("unknown outcome")

    if answer.outcome != ledger.OK:
        if answer.vector is not None or answer.extractor_version is not None:
            raise InvalidAnswer("evidence next to an outcome other than ok")
        return None

    if answer.vector is None or answer.extractor_version is None:
        raise InvalidAnswer("ok without a vector and its extractor version")

    try:
        blob = base64.b64decode(answer.vector, validate=True)
        schema = decode_vector(blob).version
    except ValueError as error:
        raise InvalidAnswer(f"the vector cannot be read: {error}") from error

    # Forma `schemă+cod+biblioteci`; schema e primul octet al vectorului (§6.3.1).
    if not re.fullmatch(
        rf"{schema}\+[0-9a-f]{{12}}\+[0-9a-f]{{12}}", answer.extractor_version
    ):
        raise InvalidAnswer("the extractor version does not have the agreed form")

    return Evidence(blob, answer.extractor_version)
