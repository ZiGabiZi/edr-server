from fastapi import APIRouter, Depends, HTTPException, Request

from app.schemas.disclosure import DisclosureAnswer, DisclosureAnswerResponse
from app.security import authenticated_agent_id, require_identity_match
from app.services.agent_service import agent_exists
from app.services.disclosure_answers import InvalidAnswer, receive_answer
from app.services.disclosure_delivery import next_action_after_answer
from app.services.disclosure_requests import AlreadyAnswered, RequestGone
from app.wire_middleware import declared_body_bytes


router = APIRouter(
    prefix="/api/disclosures",
    tags=["Disclosures"],
)


@router.post("")
def receive_disclosure(
    answer: DisclosureAnswer,
    request: Request,
    caller_agent_id: str = Depends(authenticated_agent_id),
) -> DisclosureAnswerResponse:
    """
    Primește răspunsul unui agent la o cerere de dovezi.

    401, 403 și 404 înseamnă ce înseamnă la evenimente, în aceeași ordine: agentul
    păstrează răspunsul. După 409, 410 și 422 îl aruncă.
    """
    require_identity_match(caller_agent_id, answer.agent_id)

    if not agent_exists(answer.agent_id):
        raise HTTPException(
            status_code=404,
            detail=f"Agent '{answer.agent_id}' is not registered",
        )

    try:
        receive_answer(answer, declared_body_bytes(request))
    except AlreadyAnswered:
        raise HTTPException(status_code=409, detail="Answer already received")
    except RequestGone:
        raise HTTPException(status_code=410, detail="Request no longer open")
    except InvalidAnswer as error:
        raise HTTPException(status_code=422, detail=f"Invalid answer: {error}")

    return DisclosureAnswerResponse(
        next_action=next_action_after_answer(answer.agent_id)
    )
