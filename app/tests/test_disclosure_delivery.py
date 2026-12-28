"""
Cererile de dovezi din răspunsul la heartbeat: ce pleacă, când, ce grăbește
heartbeat-ul și ce nu strică.

Regulile sunt verificate și separat, pe evidența cererilor. Aici se verifică legarea
lor de rute: o ordine greșită nu dă nicio eroare, ci doar pierde fișiere.
"""

import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest

import app.routes.heartbeat as heartbeat_route
import app.services.agent_service as agent_service
import app.services.content_state as content_state
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
import app.services.reputation_disposition as disposition
from app.services.disclosure_delivery import NO_ACTION, REQUEST_PENDING


CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "wire-contract.json"
MINUTE = timedelta(minutes=1)
NIGHT = timedelta(hours=10)
WEEK = timedelta(days=7)


def _sha(name):
    return hashlib.sha256(name.encode()).hexdigest()


def _register(client, agent_id):
    response = client.post(
        "/api/agents/register",
        json={
            "agent_id": agent_id,
            "hostname": f"HOST-{agent_id}",
            "operating_system": "windows",
            "architecture": "x64",
            "os_architecture": "x64",
            "machine_id_type": "hash",
            "machine_id_hash": f"hash-{agent_id}",
        },
    )
    assert response.status_code == 200, response.text


@pytest.fixture
def park(client, monkeypatch):
    """Doi agenți porniți. Depozitul de reputație nu cunoaște niciun fișier."""
    monkeypatch.setattr(
        disposition,
        "for_event",
        lambda sha256, run_id: {"disposition": disposition.UNKNOWN},
    )
    long_ago = datetime.now(timezone.utc) - timedelta(days=30)
    monkeypatch.setattr(agent_service, "_started_at", long_ago)
    for agent_id in ("agent-1", "agent-2"):
        _register(client, agent_id)
    return client


def _send_event(client, event_id, name="a", agent_id="agent-1"):
    """Ce îi spune serverul agentului să facă după eveniment."""
    response = client.post(
        "/api/events",
        json={
            "agent_id": agent_id,
            "event_type": "file_created",
            "client_event_id": event_id,
            "file_path": f"C:\\EDR_Test\\{name}.exe",
            "sha256": _sha(name),
            "hash_status": "ok",
            "file_size": 2048,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["next_action"]


def _report(client, name="a", agent_id="agent-1"):
    """Agentul raportează un fișier necunoscut."""
    event_id = str(uuid4())
    _send_event(client, event_id, name, agent_id)
    return event_id


def _heartbeat(client, agent_id="agent-1", instance_id="pornirea-1"):
    response = client.post(
        f"/api/agents/{agent_id}/heartbeat",
        json={"agent_id": agent_id, "agent_instance_id": instance_id},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _requested(client, agent_id="agent-1"):
    return _heartbeat(client, agent_id)["disclosure_requests"]


def _answer(client, request, agent_id="agent-1"):
    response = client.post(
        "/api/disclosures",
        json={
            "agent_id": agent_id,
            "request_id": request["request_id"],
            "outcome": "content_gone",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["next_action"]


def _rows(query):
    with event_store.transaction() as connection:
        return connection.execute(query).fetchall()


def _outcomes():
    return _rows(
        "SELECT agent_id, outcome FROM disclosure_requests"
        " WHERE closed_at IS NOT NULL ORDER BY rowid"
    )


def _sent():
    """Dacă au plecat, pentru fiecare cerere deschisă."""
    rows = _rows("SELECT first_sent_at FROM disclosure_requests WHERE closed_at IS NULL")
    return [moment is not None for (moment,) in rows]


def _time_passes(delta):
    """Mută în trecut heartbeat-urile, raportările și trimiterile de până acum."""

    def earlier(moment):
        return ledger.stamp(datetime.fromisoformat(moment) - delta)

    for agent in agent_service.agents_store.values():
        agent["last_seen"] = earlier(agent["last_seen"])

    with event_store.transaction() as connection:
        connection.create_function("earlier", 1, earlier)
        connection.execute(
            "UPDATE disclosure_requests SET opened_at = earlier(opened_at)"
        )
        connection.execute(
            "UPDATE disclosure_requests SET first_sent_at = earlier(first_sent_at)"
            " WHERE first_sent_at IS NOT NULL"
        )
        connection.execute("UPDATE content_reports SET reported_at = earlier(reported_at)")


# ── Ce pleacă ────────────────────────────────────────────────────────────────


def test_an_unknown_file_is_requested_at_the_next_heartbeat(park):
    event_id = _report(park)

    (request,) = _requested(park)

    request_id = request.pop("request_id")
    assert str(UUID(request_id)) == request_id
    assert request == {
        "tier": "T1",
        "sha256": _sha("a"),
        "client_event_id": event_id,
        "confirmation": False,
    }


def test_the_request_has_exactly_the_fields_of_the_contract(park):
    shape = json.loads(CONTRACT.read_text(encoding="utf-8"))["models"][
        "disclosure_request"
    ]
    _report(park)

    (request,) = _requested(park)

    assert sorted(request) == sorted(shape["required"] + shape["optional"])


def test_a_confirmation_is_marked_as_one(park):
    content = ledger.Content(_sha("a"), "pe")
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        ledger.open_request(
            connection, content, "agent-1", str(uuid4()), now, confirmation=True
        )

    (request,) = _requested(park)
    assert request["confirmation"] is True


def test_without_unknown_files_the_list_is_empty(park):
    assert _heartbeat(park)["disclosure_requests"] == []


def test_the_request_is_repeated_until_the_answer(park):
    _report(park)
    (request,) = _requested(park)

    assert _requested(park) == [request]
    _answer(park, request)
    assert _requested(park) == []


def test_an_agent_receives_only_its_own_requests(park):
    first = _report(park, "a", "agent-1")
    second = _report(park, "b", "agent-2")

    for agent_id, event_id in (("agent-1", first), ("agent-2", second)):
        (request,) = _requested(park, agent_id)
        assert request["client_event_id"] == event_id


def test_the_ninth_file_waits_for_a_place(park):
    events = [_report(park, f"fisier-{n}") for n in range(9)]

    requests = _requested(park)
    assert [request["client_event_id"] for request in requests] == events[:8]

    _answer(park, requests[0])
    assert [r["client_event_id"] for r in _requested(park)] == events[1:]


# ── Ce se verifică înainte ───────────────────────────────────────────────────


@pytest.mark.parametrize("restarted", [False, True])
def test_an_agent_back_after_a_night_is_asked_again(park, restarted):
    """
    A fost oprit, nu a refuzat. După o repornire se înregistrează înainte de primul
    heartbeat, iar înregistrarea îl arată și ea pornit.
    """
    event_id = _report(park)
    (before,) = _requested(park)

    _time_passes(NIGHT)
    if restarted:
        _register(park, "agent-1")
    (after,) = _requested(park)

    assert after["client_event_id"] == event_id
    assert after["request_id"] != before["request_id"]
    assert _outcomes() == [("agent-1", ledger.AGENT_OFFLINE)]


def test_an_agent_that_does_not_answer_is_replaced(park):
    _report(park, agent_id="agent-2")
    second = _report(park, agent_id="agent-1")
    (request,) = _requested(park, "agent-2")

    for _ in range(4):
        _time_passes(MINUTE)
        assert _requested(park, "agent-2") == [request]
        assert _requested(park, "agent-1") == []

    _time_passes(MINUTE)
    assert _requested(park, "agent-2") == []
    (request,) = _requested(park, "agent-1")
    assert request["client_event_id"] == second
    assert _outcomes() == [("agent-2", ledger.EXPIRED)]


def test_a_stopped_agent_does_not_keep_the_file(park):
    """Heartbeat-ul altcuiva îl descoperă: el nu mai trimite niciunul."""
    _report(park, agent_id="agent-2")
    second = _report(park, agent_id="agent-1")
    _requested(park, "agent-2")

    _time_passes(2 * MINUTE)
    _heartbeat(park, "agent-1")

    (request,) = _requested(park, "agent-1")
    assert request["client_event_id"] == second
    assert _outcomes() == [("agent-2", ledger.AGENT_OFFLINE)]


def test_a_file_reported_seven_days_ago_is_not_requested(park):
    _report(park)
    _time_passes(WEEK)

    assert _requested(park) == []
    assert _outcomes() == [("agent-1", ledger.REPORT_TOO_OLD)]


def test_an_old_request_does_not_leave_even_if_the_review_fails(park, monkeypatch):
    """Nici nu ține locul celor noi: aici cele vechi ar umple tot plafonul."""

    def fail(*arguments):
        raise RuntimeError("oprit")

    for n in range(9):
        _report(park, f"vechi-{n}")
    _time_passes(WEEK)
    event_id = _report(park, "nou")

    with monkeypatch.context() as patch:
        patch.setattr(content_state, "review_requests", fail)
        (request,) = _requested(park)

    assert request["client_event_id"] == event_id
    assert _sent().count(True) == 1
    assert _requested(park) == [request]
    assert _outcomes() == [("agent-1", ledger.REPORT_TOO_OLD)] * 9


# ── Când pornește termenul ───────────────────────────────────────────────────


def test_an_unregistered_agent_receives_no_requests(park):
    event_id = _report(park)
    agent_service.agents_store.clear()

    answer = _heartbeat(park)
    assert answer["status"] == "unregistered"
    assert answer["disclosure_requests"] == []
    assert _sent() == [False]

    _register(park, "agent-1")
    (request,) = _requested(park)
    assert request["client_event_id"] == event_id


def test_a_heartbeat_that_fails_does_not_start_the_time(park, monkeypatch):
    def fail(*arguments):
        raise RuntimeError("oprit")

    _heartbeat(park)
    _report(park)
    monkeypatch.setattr(heartbeat_route, "create_event", fail)

    # O pornire nouă a agentului scrie un eveniment, iar scrierea eșuează.
    with pytest.raises(RuntimeError):
        _heartbeat(park, instance_id="pornirea-2")

    assert _sent() == [False]


# ── Ce grăbește heartbeat-ul ─────────────────────────────────────────────────


def test_only_an_event_whose_request_leaves_next_hurries_the_heartbeat(park):
    """O grăbire pentru al nouălea fișier n-ar aduce nimic: nu mai are loc."""
    hurried = []
    for n in range(10):
        event_id = str(uuid4())
        if _send_event(park, event_id, f"fisier-{n}") == REQUEST_PENDING:
            hurried.append(event_id)

    requests = _requested(park)

    assert len(hurried) == 8
    assert [request["client_event_id"] for request in requests] == hurried
    assert _send_event(park, str(uuid4()), "inca unul") == NO_ACTION


def test_an_event_without_its_own_request_does_not_hurry(park, monkeypatch):
    _report(park, "a", "agent-1")

    # Cererea fișierului e la agent-1, care nu a primit-o încă.
    assert _send_event(park, str(uuid4()), "a", "agent-2") == NO_ACTION

    monkeypatch.setattr(
        disposition,
        "for_event",
        lambda sha256, run_id: {"disposition": disposition.KNOWN_SOFTWARE},
    )
    assert _send_event(park, str(uuid4()), "cunoscut", "agent-1") == NO_ACTION


def test_a_retransmitted_event_hurries_until_the_request_leaves(park):
    """Primul răspuns s-a putut pierde, și grăbirea odată cu el."""
    event_id = str(uuid4())
    assert _send_event(park, event_id) == REQUEST_PENDING
    assert _send_event(park, event_id) == REQUEST_PENDING

    _requested(park)
    assert _send_event(park, event_id) == NO_ACTION


def test_an_answer_hurries_while_other_requests_wait(park):
    for n in range(9):
        _report(park, f"fisier-{n}")
    _report(park, "al altcuiva", "agent-2")
    requests = _requested(park)

    assert _answer(park, requests[0]) == REQUEST_PENDING
    _requested(park)
    assert _answer(park, requests[1]) == NO_ACTION


def test_a_request_that_became_too_old_does_not_hurry(park):
    """Heartbeat-ul următor ar închide-o, nu ar aduce-o."""
    for n in range(9):
        _report(park, f"fisier-{n}")
    _time_passes(WEEK - MINUTE)
    requests = _requested(park)

    _time_passes(MINUTE)

    assert _answer(park, requests[0]) == NO_ACTION
    assert _requested(park) == requests[1:]


# ── Ce nu strică ─────────────────────────────────────────────────────────────


def _errors(caplog):
    return [record for record in caplog.records if record.levelno >= logging.ERROR]


def test_a_broken_ledger_does_not_stop_the_heartbeat(park, caplog):
    """Altfel, o problemă a canalului ar arăta tot parcul ca oprit."""
    _report(park)
    _time_passes(2 * MINUTE)
    with event_store.transaction() as connection:
        connection.execute("DROP TABLE disclosure_requests")

    answer = _heartbeat(park)

    assert answer["status"] == "ok"
    assert answer["disclosure_requests"] == []
    assert not agent_service.is_offline("agent-1", datetime.now(timezone.utc))
    assert len(_errors(caplog)) == 2

    _register(park, "agent-2")
    assert not agent_service.is_offline("agent-2", datetime.now(timezone.utc))


@pytest.mark.parametrize(
    "module, function, listed",
    [(content_state, "review_requests", 1), (ledger, "requests_to_send", 0)],
)
def test_after_a_failure_the_requests_leave_at_the_next_heartbeat(
    park, monkeypatch, caplog, module, function, listed
):
    def fail(*arguments):
        raise RuntimeError("oprit")

    event_id = _report(park)
    with monkeypatch.context() as patch:
        patch.setattr(module, function, fail)
        assert len(_requested(park)) == listed
    assert len(_errors(caplog)) == 1

    (request,) = _requested(park)
    assert request["client_event_id"] == event_id


def test_an_event_and_an_answer_are_kept_even_if_the_next_step_is_unknown(
    park, monkeypatch, caplog
):
    """Sunt deja salvate, iar o eroare l-ar face pe agent să le trimită din nou."""

    def fail(*arguments):
        raise RuntimeError("oprit")

    _report(park, "a")
    (request,) = _requested(park)
    monkeypatch.setattr(ledger, "leaving_next", fail)

    assert _send_event(park, str(uuid4()), "b") == NO_ACTION
    assert _answer(park, request) == NO_ACTION
    assert len(_errors(caplog)) == 2
    assert len(_requested(park)) == 1


def test_a_request_that_cannot_be_written_in_the_answer_is_not_marked_as_sent(
    park, monkeypatch
):
    _report(park)
    with monkeypatch.context() as patch:
        patch.setattr("app.services.disclosure_delivery.DisclosureRequest", None)
        assert _requested(park) == []

    assert _sent() == [False]
    assert len(_requested(park)) == 1
