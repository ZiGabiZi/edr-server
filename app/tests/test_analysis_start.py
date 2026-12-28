"""
De la eveniment la cererea de dovezi: ce pornește analiza și ce nu are voie s-o pornească.

Cererea se scrie în tranzacția evenimentului. Scrisă separat, o cădere între cele
două ar lăsa un fișier escaladat pe care nu-l mai cere nimeni.
"""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

import app.services.agent_service as agent_service
import app.services.content_state as content_state
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
import app.services.reputation_disposition as disposition
from app.services.content_state import REQUESTED, UNDECIDED_TECHNICAL
from app.services.disclosure_requests import Content


SHA = hashlib.sha256(b"proba").hexdigest()
FILE = Content(SHA, "pe")
PATH = "C:\\EDR_Test\\proba.exe"


@pytest.fixture
def reputation(monkeypatch):
    """Dispoziția pe care o dă depozitul de reputație; implicit, `unknown`."""
    answer = {"disposition": disposition.UNKNOWN}
    monkeypatch.setattr(disposition, "for_event", lambda sha256, run_id: dict(answer))
    return answer


@pytest.fixture
def park(client, registered_agent_id, reputation):
    for number in (2, 3):
        response = client.post(
            "/api/agents/register",
            json={
                "agent_id": f"agent-{number}",
                "hostname": f"HOST{number}",
                "operating_system": "windows",
                "architecture": "x64",
                "os_architecture": "x64",
                "machine_id_type": "hash",
                "machine_id_hash": f"hash-agent-{number}",
            },
        )
        assert response.status_code == 200, response.text
    return client


def _send(client, client_event_id, agent_id="agent-1", **changes):
    event = {
        "agent_id": agent_id,
        "event_type": "file_created",
        "client_event_id": client_event_id,
        "file_path": PATH,
        "sha256": SHA,
        "hash_status": "ok",
        "file_size": 2048,
        **changes,
    }
    response = client.post(
        "/api/events", json={key: v for key, v in event.items() if v is not None}
    )
    assert response.status_code == 200, response.text
    return response.json()


def _open_requests():
    """Agentul, evenimentul și conținutul fiecărei cereri deschise."""
    with event_store.transaction() as connection:
        return [
            (request.agent_id, request.client_event_id, request.content)
            for agent_id in ledger.agents_with_open_requests(connection)
            for requests in ledger.open_requests_of(connection, agent_id)
            for request in requests
        ]


def _state(content=FILE):
    with event_store.transaction() as connection:
        return content_state.state_of(connection, content)


def _reports():
    with event_store.transaction() as connection:
        return connection.execute(
            "SELECT agent_id, client_event_id, extension_class FROM content_reports"
            " ORDER BY agent_id, extension_class"
        ).fetchall()


def _fail_the_open_request():
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        ((request,),) = (
            ledger.requests_to_send(connection, agent_id, now)
            for agent_id in ledger.agents_with_open_requests(connection)
        )
        content_state.fail_request(
            connection, request, "content_gone", lambda agent_id: False, "rulare", now
        )


# ── Ce pornește analiza ──────────────────────────────────────────────────────


def test_an_unknown_file_is_requested_from_the_agent_that_reported_it(park):
    _send(park, "evt-1", "agent-2")

    assert _open_requests() == [("agent-2", "evt-1", FILE)]
    assert _state() == REQUESTED


def test_the_second_machine_waits_for_the_request_of_the_first(park):
    _send(park, "evt-1", "agent-1")
    _send(park, "evt-2", "agent-2")

    assert _open_requests() == [("agent-1", "evt-1", FILE)]
    assert _reports() == [("agent-1", "evt-1", "pe"), ("agent-2", "evt-2", "pe")]


@pytest.mark.parametrize(
    "known",
    [
        disposition.KNOWN_SOFTWARE,
        disposition.KNOWN_MALICIOUS,
        disposition.BOTH_AXES,
        disposition.REPUTATION_UNAVAILABLE,
        "o dispoziție nouă",
    ],
)
def test_a_file_the_band_does_not_send_to_analysis_is_only_remembered(
    park, reputation, known
):
    reputation["disposition"] = known
    _send(park, "evt-1")

    assert _open_requests() == []
    assert _state() is None
    assert _reports() == [("agent-1", "evt-1", "pe")]


def test_a_file_first_seen_while_reputation_was_down_is_requested_later(
    park, reputation
):
    """Banda dă `inherit`, deși nimeni nu a analizat conținutul (edr-server#16)."""
    reputation["disposition"] = disposition.REPUTATION_UNAVAILABLE
    _send(park, "evt-1", "agent-2")

    reputation["disposition"] = disposition.UNKNOWN
    _send(park, "evt-2", "agent-1")

    assert _open_requests() == [("agent-1", "evt-2", FILE)]


def test_the_same_bytes_under_another_extension_are_another_content(park):
    _send(park, "evt-1")
    _send(park, "evt-2", file_path="C:\\EDR_Test\\proba.PS1")

    script = Content(SHA, "ps1")
    assert _open_requests() == [
        ("agent-1", "evt-1", FILE),
        ("agent-1", "evt-2", script),
    ]
    assert _state(script) == REQUESTED


def test_an_offline_reporter_is_replaced_by_an_agent_that_is_running(
    park, reputation
):
    reputation["disposition"] = disposition.REPUTATION_UNAVAILABLE
    _send(park, "evt-1", "agent-2")
    long_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    agent_service.agents_store["agent-1"]["last_seen"] = long_ago.isoformat()

    reputation["disposition"] = disposition.UNKNOWN
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(agent_service, "_started_at", long_ago)
        _send(park, "evt-2", "agent-1")

    assert _open_requests() == [("agent-2", "evt-1", FILE)]


# ── Retransmisiile ───────────────────────────────────────────────────────────


def test_a_retransmission_does_not_ask_again(park):
    _send(park, "evt-1")
    _fail_the_open_request()
    assert _state() == UNDECIDED_TECHNICAL

    _send(park, "evt-1")
    assert _open_requests() == []

    _send(park, "evt-2")
    assert _open_requests() == [("agent-1", "evt-2", FILE)]


def test_a_known_event_with_another_hash_starts_nothing(park):
    _send(park, "evt-1")
    _send(park, "evt-1", "agent-2", sha256=hashlib.sha256(b"alta").hexdigest())

    assert _open_requests() == [("agent-1", "evt-1", FILE)]
    assert _reports() == [("agent-1", "evt-1", "pe")]


# ── Intrări greșite ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "changes",
    [
        {"file_path": None},
        {"file_path": ""},
        {"client_event_id": None},
        {"client_event_id": ""},
        {"sha256": None, "hash_status": "too_large"},
    ],
)
def test_an_event_that_cannot_be_requested_is_still_stored(park, changes):
    stored = _send(park, **{"client_event_id": "evt-1", **changes})["event"]

    assert stored["event_id"] == 1
    assert _open_requests() == []
    assert _reports() == []


@pytest.mark.parametrize(
    ("path", "extension_class"),
    [
        ("proba", "necunoscută"),
        (".", "necunoscută"),
        ("C:\\", "necunoscută"),
        ("C:\\dir.v2\\proba", "necunoscută"),
        ("proba.", "necunoscută"),
        ("proba.e\u0000e", "necunoscută"),
        ("<D800>proba.exe", "pe"),
        ("proba.<D800>", "necunoscută"),
        ("C:/dir/proba.PS1", "ps1"),
        ("\\\\?\\C:\\" + "a" * 32_000 + ".exe", "pe"),
    ],
)
def test_no_path_can_lose_the_event(park, path, extension_class):
    """Un 500 aici ar bloca pentru totdeauna coada agentului."""
    _send(park, "evt-1", file_path=path)

    assert _open_requests() == [("agent-1", "evt-1", Content(SHA, extension_class))]


# ── O singură tranzacție ─────────────────────────────────────────────────────


def _fail(*arguments):
    raise RuntimeError("oprit")


@pytest.mark.parametrize(
    ("module", "name", "broken"),
    [
        (content_state, "request_evidence", _fail),
        # Cade după ce cererea a fost deja scrisă.
        (event_store, "_INSERT_EVENT_BAND", "nu e SQL"),
    ],
)
def test_the_event_and_its_request_are_stored_together_or_not_at_all(
    park, monkeypatch, module, name, broken
):
    with monkeypatch.context() as patch:
        patch.setattr(module, name, broken)
        with pytest.raises(RuntimeError):
            _send(park, "evt-1")

    assert park.get("/api/events").json()["count"] == 0
    assert _reports() == []
    assert _open_requests() == []

    _send(park, "evt-1")
    assert _open_requests() == [("agent-1", "evt-1", FILE)]
