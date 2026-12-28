"""
Ruta pe care vin dovezile: ce primește serverul, ce refuză și ce urmează după.

Un cod greșit aici costă o dovadă. După 409, 410 și 422 agentul aruncă răspunsul,
iar după 401, 403, 404 și 500 îl păstrează și îl trimite din nou.
"""

import base64
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest

import app.services.agent_service as agent_service
import app.services.content_state as content_state
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
import app.services.measurement_run as measurement_run
from app.services.auth_service import AGENT_KEY_HEADER
from app.services.content_state import REQUESTED, UNDECIDED_BY_POLICY
from app.services.disclosure_requests import AGENT_OUTCOMES, INVALID_ANSWER, Content
from pdp import extract_vector


FILE = Content(hashlib.sha256(b"proba").hexdigest(), "pe")
VECTOR = extract_vector(b"proba", "exe")
VERSION = f"{VECTOR[0]}+a1b2c3d4e5f6+0f9e8d7c6b5a"
FAILURES = sorted(AGENT_OUTCOMES - {"ok"})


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
def park(client):
    """Doi agenți au raportat fișierul."""
    now = datetime.now(timezone.utc)
    for age, agent_id in enumerate(("agent-1", "agent-2")):
        _register(client, agent_id)
        with event_store.transaction() as connection:
            content_state.record_report(
                connection, FILE, agent_id, f"ev-{agent_id}",
                now - timedelta(minutes=age),
            )
    return client


@pytest.fixture
def request_id(park):
    """Cererea trimisă lui agent-1."""
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        content_state.request_evidence(
            connection, FILE, "agent-1", lambda agent_id: False, now
        )
        (request,) = ledger.requests_to_send(connection, "agent-1", now)
    return request.request_id


def _encoded(vector):
    return base64.b64encode(vector).decode("ascii")


def _answer(request_id, outcome="ok", agent_id="agent-1", **changes):
    answer = {"agent_id": agent_id, "request_id": request_id, "outcome": outcome}
    if outcome == "ok":
        answer |= {"vector": _encoded(VECTOR), "extractor_version": VERSION}
    return {key: v for key, v in (answer | changes).items() if v is not None}


def _post_raw(client, body):
    return client.post(
        "/api/disclosures",
        content=body,
        headers={
            AGENT_KEY_HEADER: client.issued_keys["agent-1"],
            "Content-Type": "application/json",
        },
    )


def _first_sent(minutes_ago):
    moment = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    with event_store.transaction() as connection:
        connection.execute(
            "UPDATE disclosure_requests SET first_sent_at = ?", (ledger.stamp(moment),)
        )


def _rows(query):
    with event_store.transaction() as connection:
        return connection.execute(query).fetchall()


def _stored():
    return _rows("SELECT * FROM disclosure_requests") + _rows("SELECT * FROM t1_evidence")


def _closed():
    return _rows(
        "SELECT agent_id, outcome FROM disclosure_requests"
        " WHERE closed_at IS NOT NULL ORDER BY rowid"
    )


def _asked():
    """Agentul întrebat acum."""
    return [
        agent_id
        for (agent_id,) in _rows(
            "SELECT agent_id FROM disclosure_requests WHERE closed_at IS NULL"
        )
    ]


def _state():
    with event_store.transaction() as connection:
        return content_state.state_of(connection, FILE)


# ── Răspunsuri bune ──────────────────────────────────────────────────────────


def test_the_evidence_is_kept_exactly_as_it_came(park, request_id):
    body = json.dumps(_answer(request_id)).encode()
    response = _post_raw(park, body)

    assert response.status_code == 200, response.text
    assert response.json() == {"next_action": "none"}
    assert _state() == UNDECIDED_BY_POLICY
    assert _asked() == []
    assert _rows("SELECT * FROM t1_evidence") == [(request_id, VECTOR, VERSION)]
    assert _rows(
        "SELECT outcome, closed_run_id, answer_bytes FROM disclosure_requests"
    ) == [("ok", measurement_run.current_run_id(), len(body))]


@pytest.mark.parametrize("outcome", FAILURES)
def test_after_a_failure_the_next_agent_is_asked(park, request_id, outcome, caplog):
    response = park.post("/api/disclosures", json=_answer(request_id, outcome))

    assert response.status_code == 200, response.text
    assert _closed() == [("agent-1", outcome)]
    assert _asked() == ["agent-2"]
    assert _state() == REQUESTED
    assert _rows("SELECT * FROM t1_evidence") == []
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == (1 if outcome == "refused_unknown" else 0)


def test_an_offline_agent_is_not_the_next_one(park, request_id, monkeypatch):
    _register(park, "agent-3")
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        content_state.record_report(connection, FILE, "agent-3", "ev-agent-3", now)
    long_ago = now - timedelta(hours=1)
    agent_service.agents_store["agent-3"]["last_seen"] = long_ago.isoformat()
    monkeypatch.setattr(agent_service, "_started_at", long_ago)

    park.post("/api/disclosures", json=_answer(request_id, "content_gone"))

    assert _asked() == ["agent-2"]


def test_a_new_report_does_not_ask_for_evidence_already_received(park, request_id):
    assert park.post("/api/disclosures", json=_answer(request_id)).status_code == 200

    with event_store.transaction() as connection:
        content_state.request_evidence(
            connection, FILE, "agent-2", lambda agent_id: False,
            datetime.now(timezone.utc),
        )
    assert _asked() == []
    assert _state() == UNDECIDED_BY_POLICY


# ── Răspunsuri greșite ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        {"outcome": ""},
        {"outcome": "OK"},
        {"outcome": "malițios"},
        {"outcome": "expired"},
        {"outcome": "agent_offline"},
        {"outcome": "invalid_answer"},
        {"vector": None},
        {"extractor_version": None},
        {"vector": None, "extractor_version": None},
        {"outcome": "content_gone", "vector": _encoded(VECTOR)},
        {"outcome": "content_gone", "vector": ""},
        {"outcome": "content_gone", "extractor_version": VERSION},
        {"vector": ""},
        {"vector": "nu e base64"},
        {"vector": "é" * 32},
        {"vector": _encoded(VECTOR) + "\n"},
        {"vector": _encoded(VECTOR)[:-1]},
        {"vector": _encoded(VECTOR[:-1])},
        {"vector": _encoded(VECTOR + b"\0")},
        {"vector": _encoded(bytes([VECTOR[0] + 1]) + VECTOR[1:])},
        {"vector": _encoded(VECTOR[:2] + b"\xff" + VECTOR[3:])},
        {"vector": "A" * 1_000_000},
        {"extractor_version": ""},
        {"extractor_version": "1"},
        {"extractor_version": VERSION + "\n"},
        {"extractor_version": VERSION.upper()},
        {"extractor_version": VERSION + "0"},
        {"extractor_version": f"{VECTOR[0] + 1}{VERSION[1:]}"},
        # Fără outcome.
        {"outcome": None},
        # Alt tip decât text.
        {"outcome": 7},
        {"outcome": ["ok"]},
        {"vector": 7},
        {"extractor_version": ["1"]},
        {"extractor_version": False},
        {"outcome": "content_gone", "vector": 7},
        {"outcome": "content_gone", "extractor_version": {}},
        # Un surogat nepereche: JSON îl permite, UTF-8 nu.
        {"outcome": "ok\ud800"},
        {"vector": "\ud800"},
        {"extractor_version": VERSION + "\ud800"},
    ],
    ids=lambda answer: ascii(answer)[:40],
)
def test_a_wrong_answer_closes_the_request_and_the_next_agent_is_asked(
    park, request_id, answer, caplog
):
    response = _post_raw(park, json.dumps(_answer(request_id, **answer)))

    assert response.status_code == 422, response.text
    assert len(response.text) < 300
    assert _closed() == [("agent-1", INVALID_ANSWER)]
    assert _asked() == ["agent-2"]
    assert _rows("SELECT * FROM t1_evidence") == []
    assert [r.levelno for r in caplog.records if r.name.endswith("answers")] == [
        logging.WARNING
    ]


@pytest.mark.parametrize("field", ["outcome", "vector", "extractor_version"])
def test_a_null_counts_as_a_missing_field(park, request_id, field):
    response = _post_raw(park, json.dumps(_answer(request_id) | {field: None}))

    assert response.status_code == 422, response.text
    assert _closed() == [("agent-1", INVALID_ANSWER)]
    assert _asked() == ["agent-2"]


def test_a_failure_may_carry_null_instead_of_the_evidence(park, request_id):
    nothing = {"vector": None, "extractor_version": None}
    body = json.dumps(_answer(request_id, "content_gone") | nothing)

    assert _post_raw(park, body).status_code == 200
    assert _closed() == [("agent-1", "content_gone")]


@pytest.mark.parametrize(
    "changes",
    [
        {"request_id": None},
        {"request_id": 7},
        {"request_id": "\ud800"},
        {"agent_id": None},
        {"agent_id": 7},
    ],
    ids=ascii,
)
def test_without_a_readable_request_nothing_is_closed(park, request_id, changes):
    """Serverul nu știe ce cerere să închidă; ea expiră."""
    response = _post_raw(park, json.dumps(_answer(request_id) | changes))

    assert response.status_code == 422, response.text
    assert _closed() == []
    assert _asked() == ["agent-1"]


@pytest.mark.parametrize("body", ["", "[]", "null", "7", "{", '"ok"'])
def test_a_body_that_is_not_an_object_is_refused(park, request_id, body):
    assert _post_raw(park, body).status_code == 422
    assert _asked() == ["agent-1"]


# ── Răspunsuri repetate, târzii sau străine ──────────────────────────────────


@pytest.mark.parametrize(
    "first", [{}, {"outcome": "content_gone"}, {"outcome": "inventat"}]
)
def test_a_repeated_answer_is_recognized_and_changes_nothing(park, request_id, first):
    answer = _answer(request_id, **first)
    park.post("/api/disclosures", json=answer)
    before = _stored()

    for again in (answer, _answer(request_id), _answer(request_id, "agent_error")):
        response = park.post("/api/disclosures", json=again)
        assert response.status_code == 409, response.text

    assert _stored() == before


@pytest.mark.parametrize("answer", [{}, {"outcome": "inventat"}])
def test_a_request_that_is_not_open_for_the_agent_always_looks_the_same(
    park, request_id, monkeypatch, answer
):
    """Un cod diferit i-ar spune unui agent ce cereri au ceilalți."""
    long_ago = datetime.now(timezone.utc) - timedelta(hours=1)
    monkeypatch.setattr(agent_service, "_started_at", long_ago)
    foreign = park.post(
        "/api/disclosures", json=_answer(request_id, agent_id="agent-2", **answer)
    )
    unknown = park.post("/api/disclosures", json=_answer("necunoscut", **answer))
    _first_sent(minutes_ago=5)
    late = park.post("/api/disclosures", json=_answer(request_id, **answer))

    assert [r.status_code for r in (foreign, unknown, late)] == [410] * 3
    assert foreign.text == unknown.text == late.text
    assert _asked() == ["agent-1"]
    assert _rows("SELECT * FROM t1_evidence") == []


# ── Cine are voie ────────────────────────────────────────────────────────────


def test_only_the_agent_itself_can_answer(park, request_id):
    """401 și 403: agentul păstrează răspunsul, iar cererea rămâne deschisă."""
    for key, code in (("cheie-greșită", 401), (park.issued_keys["agent-2"], 403)):
        response = park.post(
            "/api/disclosures",
            json=_answer(request_id),
            headers={AGENT_KEY_HEADER: key.encode()},
        )
        assert response.status_code == code, response.text

    assert _asked() == ["agent-1"]
    assert park.post("/api/disclosures", json=_answer(request_id)).status_code == 200


def test_after_a_server_restart_the_answer_waits_for_the_registration(
    park, request_id, monkeypatch
):
    _first_sent(minutes_ago=10)
    monkeypatch.setattr(agent_service, "_started_at", datetime.now(timezone.utc))
    agent_service.agents_store.clear()
    assert park.post("/api/disclosures", json=_answer(request_id)).status_code == 404
    assert _asked() == ["agent-1"]

    _register(park, "agent-1")
    assert park.post("/api/disclosures", json=_answer(request_id)).status_code == 200


# ── O singură tranzacție ─────────────────────────────────────────────────────


@pytest.mark.parametrize("answer", [{}, {"outcome": "agent_error"}])
def test_a_failure_in_the_middle_keeps_the_request_open(
    park, request_id, monkeypatch, answer
):
    def fail(*arguments):
        raise RuntimeError("oprit")

    with monkeypatch.context() as patch:
        patch.setattr(content_state, "_set_state", fail)
        with pytest.raises(RuntimeError):
            park.post("/api/disclosures", json=_answer(request_id, **answer))

    assert _asked() == ["agent-1"]
    assert _rows("SELECT * FROM t1_evidence") == []
    response = park.post("/api/disclosures", json=_answer(request_id, **answer))
    assert response.status_code == 200, response.text
