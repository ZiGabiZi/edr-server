"""
Cererea de dovezi și răspunsul la ea, așa cum trec pe fir (contract v13).

Regulile sunt în contracts/PROTOCOL.md §6, iar numele câmpurilor în
contracts/wire-contract.json. Aici e doar forma.
"""

from typing import Any, Optional

from pydantic import BaseModel, model_validator

from app.schemas.wire import WireModel


class DisclosureRequest(BaseModel):
    """
    O cerere, ca element al listei din răspunsul la heartbeat.

    Nu are cale, deliberat: numește un eveniment și o amprentă, iar agentul
    găsește singur fișierul. O cale venită de la server ar face din canal o
    primitivă de exfiltrare.
    """

    request_id: str
    tier: str
    sha256: str
    client_event_id: str
    confirmation: bool = False


class DisclosureAnswer(WireModel):
    """
    Răspunsul agentului.

    Schema cere doar ce trebuie ca să se știe cine răspunde și la ce cerere.
    `outcome`, vectorul și versiunea se judecă după ce cererea e găsită: un
    refuz al schemei ar da 422 fără ca serverul să știe ce cerere să închidă, iar
    fișierul ar aștepta degeaba expirarea ei.
    """

    agent_id: str
    request_id: str
    outcome: str
    vector: Optional[str] = None
    extractor_version: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _leave_wrong_values_to_the_service(cls, data: Any) -> Any:
        """Un câmp care nu e text devine "", pe care serviciul îl respinge mereu."""
        if not isinstance(data, dict):
            return data

        answer = data | {"outcome": _text_or_empty(data.get("outcome"))}
        for name in ("vector", "extractor_version"):
            if data.get(name) is not None:
                answer[name] = _text_or_empty(data[name])
        return answer


def _text_or_empty(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    return value


class DisclosureAnswerResponse(BaseModel):
    """Corpul lui 200. Verdictul nu pleacă pe fir: agentul nu are ce face cu el."""

    next_action: str
