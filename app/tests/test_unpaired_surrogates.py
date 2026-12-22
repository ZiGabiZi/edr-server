"""
Un text care nu se poate scrie în UTF-8 primește 422, nu 500.

De ce contează codul: agentul renunță la un mesaj refuzat cu 422 și trece mai
departe, dar îl reîncearcă la nesfârșit pe unul care a primit 500. Un singur
eveniment cu "\\ud800" într-un câmp text îi bloca toată coada.

Câmpurile verificate vin din scheme, nu dintr-o listă scrisă aici: un câmp text
adăugat mâine intră singur în test.
"""

import json
from typing import Any, Dict, Optional, Type

import pytest
from fastapi.responses import JSONResponse

import app.services.agent_service as agent_service
from app.main import app
from app.schemas.agent import AgentRegisterRequest
from app.schemas.event import EventCreateRequest
from app.schemas.heartbeat import HeartbeatRequest
from app.schemas.wire import WireModel
from app.services import auth_service
from app.tests.support import AuthenticatingTestClient
from app.validation_response import SurrogateSafeJSONResponse


BAD_TEXT = "C:\\zona\\\ud800.exe"


def _text_fields(schema: Type[WireModel]) -> list:
    return [
        name
        for name, field in schema.model_fields.items()
        if field.annotation in (str, Optional[str])
    ]


def _event(agent_id: str, /, **changes: Any) -> Dict[str, Any]:
    return {
        "agent_id": agent_id,
        "event_type": "file_created",
        "client_event_id": "ev-1",
        "file_path": "C:\\zona\\obisnuit.exe",
        "sha256": "a" * 64,
        "hash_status": "ok",
        "file_size": 3,
        **changes,
    }


def _registration(agent_id: str, /, **changes: Any) -> Dict[str, Any]:
    return {
        "agent_id": agent_id,
        "hostname": "HOST2",
        "operating_system": "windows",
        "architecture": "x64",
        "os_architecture": "x64",
        "machine_id_type": "hash",
        "machine_id_hash": f"hash-{agent_id}",
        **changes,
    }


@pytest.fixture
def post(client, registered_agent_id):
    """
    Trimite corpul cu secvențe \\uXXXX, ca agentul: clientul de test nu poate
    coda el un surogat. O eroare din server devine 500, ca pe rețea.
    """
    sender = AuthenticatingTestClient(app, raise_server_exceptions=False)
    key = client.issued_keys[registered_agent_id]

    def send(url: str, body: Any, agent_key: str = key):
        return sender.post(
            url,
            content=json.dumps(body).encode("ascii"),
            headers={
                "Content-Type": "application/json",
                auth_service.AGENT_KEY_HEADER: agent_key,
            },
        )

    return send


def _stored_events(client) -> list:
    return client.get("/api/events").json()["events"]


@pytest.mark.parametrize("field", _text_fields(EventCreateRequest))
def test_an_event_that_cannot_be_stored_is_refused_for_good(
    client, registered_agent_id, post, field
):
    before = len(_stored_events(client))

    refused = post("/api/events", _event(registered_agent_id, **{field: BAD_TEXT}))
    accepted = post("/api/events", _event(registered_agent_id))

    assert refused.status_code == 422, refused.text
    assert field in refused.json()["detail"][0]["msg"]
    assert accepted.status_code == 200, accepted.text
    assert len(_stored_events(client)) == before + 1


@pytest.mark.parametrize("field", _text_fields(AgentRegisterRequest))
def test_a_registration_that_cannot_be_stored_is_refused(post, field):
    before = dict(agent_service.agents_store)

    response = post("/api/agents/register", _registration("agent-2", **{field: BAD_TEXT}))

    assert response.status_code == 422, response.text
    assert field in response.json()["detail"][0]["msg"]
    assert "agent_key" not in response.text
    assert agent_service.agents_store == before


def test_a_heartbeat_incarnation_that_cannot_be_stored_is_refused(
    registered_agent_id, post
):
    """Încarnarea intră în evenimentul agent_restart, deci ajunge în bază."""
    url = f"/api/agents/{registered_agent_id}/heartbeat"
    body = {"agent_id": registered_agent_id, "sequence": 1, "agent_instance_id": "i-1"}
    assert post(url, body).status_code == 200

    response = post(url, {**body, "agent_instance_id": BAD_TEXT})

    assert response.status_code == 422, response.text
    stored = agent_service.agents_store[registered_agent_id]
    assert stored["agent_instance_id"] == "i-1"


def test_an_unreadable_monitoring_state_does_not_silence_the_agent(
    registered_agent_id, post
):
    """
    422 la heartbeat oprește heartbeat-urile până la repornirea agentului.
    `monitoring` nu se stochează brut, deci nu e nimic de refuzat.
    """
    response = post(
        f"/api/agents/{registered_agent_id}/heartbeat",
        {"agent_id": registered_agent_id, "sequence": 1, "monitoring": BAD_TEXT},
    )

    assert response.status_code == 200, response.text
    stored = agent_service.agents_store[registered_agent_id]
    assert stored["monitoring"] == "unrecognized"


@pytest.mark.parametrize(
    "changes",
    [
        {"file_size": -1, "file_path": BAD_TEXT},
        {"file_size": BAD_TEXT},
        {"disclosure": {"tier": BAD_TEXT}},
        {"disclosure": {"tier": "T0", "\ud800": 1}},
        {"\ud800": 1},
    ],
    ids=["alt-camp-gresit", "tip-gresit", "treapta", "cheie-in-bloc", "cheie"],
)
def test_a_refusal_that_quotes_the_text_still_leaves_as_422(
    registered_agent_id, post, changes
):
    """Răspunsul repetă ce a refuzat; serializarea lui nu are voie să cadă."""
    response = post("/api/events", _event(registered_agent_id, **changes))

    assert response.status_code == 422, response.text
    assert "\ud800" in json.dumps(response.json(), ensure_ascii=False)


def test_a_body_that_is_not_an_object_is_refused(post):
    assert post("/api/events", [BAD_TEXT]).status_code == 422


def test_an_unrecognized_key_is_still_answered_first(registered_agent_id, post):
    response = post(
        "/api/events",
        _event(registered_agent_id, file_path=BAD_TEXT),
        agent_key="cheie-necunoscuta",
    )

    assert response.status_code == 401


def test_an_undeclared_value_is_dropped_not_refused(client, registered_agent_id, post):
    """Ce nu se păstrează nu are de ce să coste evenimentul."""
    response = post("/api/events", _event(registered_agent_id, necunoscut=BAD_TEXT))

    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    "path",
    ["C:\\zona\\<D800>.exe", "C:\\zona\\<003C>D800>.exe", "C:\\ș\\\U0001f4c4.txt"],
)
def test_a_path_in_the_contract_form_is_stored_exactly(
    client, registered_agent_id, post, path
):
    """Un emoji pleacă pe fir ca două secvențe \\uXXXX, dar e o pereche validă."""
    response = post("/api/events", _event(registered_agent_id, file_path=path))

    assert response.status_code == 200, response.text
    assert [event["file_path"] for event in _stored_events(client)] == [path]


def test_an_ordinary_refusal_keeps_the_same_bytes():
    content = {"detail": [{"msg": "câmp greșit", "input": {"cale": "ș\U0001f4c4", "n": 1}}]}

    assert SurrogateSafeJSONResponse(content).body == JSONResponse(content).body


def test_the_checked_fields_are_not_an_empty_list():
    """Parametrii vin din scheme; o listă goală ar face testele să treacă degeaba."""
    assert "file_path" in _text_fields(EventCreateRequest)
    assert "hostname" in _text_fields(AgentRegisterRequest)
    assert "agent_instance_id" in _text_fields(HeartbeatRequest)
