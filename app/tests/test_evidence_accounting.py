"""
Octeții răspunsurilor la cererile de dovezi, de la rută până în metrică.

Lipsa lor nu ar da nicio eroare: cifra publicată ar ieși doar mai mică, exact în
direcția care flatează protocolul.
"""

import json

import pytest

import app.services.event_service as event_service
import app.services.measurement_run as measurement_run
import app.services.wire_accounting as wire_accounting
from app.routes.metrics import MEASUREMENT_OTHER_RUNS, MEASUREMENT_PARTIAL
from app.services.auth_service import AGENT_KEY_HEADER
from app.tests.test_disclosure_delivery import _report, _requested, park
from app.wire_middleware import WIRE_INSTANCE_HEADER


__all__ = ["park"]


@pytest.fixture
def measured_park(park):
    """Agenții își declară încarnarea, deci octeții lor se pot atribui."""
    park.headers[WIRE_INSTANCE_HEADER] = "pornirea-1"
    return park


def _answer(client, request, agent_id="agent-1", status=200):
    """Trimite un răspuns și întoarce câți octeți a avut."""
    response = client.post(
        "/api/disclosures",
        json={
            "agent_id": agent_id,
            "request_id": request["request_id"],
            "outcome": "content_gone",
        },
    )
    assert response.status_code == status, response.text
    return len(response.request.content)


def _metrics(client, **params):
    response = client.get("/api/metrics/disclosure", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _open_run(client, label):
    assert client.post(f"/api/runs/{label}").status_code == 200


def test_the_answers_are_part_of_the_published_figure(measured_park):
    """Și cel respins: a plecat de pe endpoint, chiar dacă serverul îl avea deja."""
    _report(measured_park)
    (request,) = _requested(measured_park)
    size = _answer(measured_park, request)
    _answer(measured_park, request, status=409)

    metrics = _metrics(measured_park)
    channels = metrics["measured"]["by_channel"]

    assert channels["evidence"] == {"bytes": 2 * size, "messages": 2}
    assert channels["other"] == {"bytes": 0, "messages": 0}
    assert metrics["progressive"]["numerator_source"] == "measured"
    assert metrics["progressive"]["evidence_bytes"] == 2 * size
    assert metrics["progressive"]["total_bytes"] == channels["events"]["bytes"] + 2 * size
    assert metrics["calibration"]["measured_bytes"] == channels["events"]["bytes"]


def test_each_agent_pays_for_its_own_answers(measured_park):
    _report(measured_park, "a", "agent-1")
    _report(measured_park, "b", "agent-2")
    (request,) = _requested(measured_park, "agent-1")
    size = _answer(measured_park, request)

    def evidence(agent_id):
        return _metrics(measured_park, agent_id=agent_id)["progressive"]["evidence_bytes"]

    assert evidence("agent-1") == size
    assert evidence("agent-2") == 0


@pytest.mark.parametrize("retransmitted", [False, True])
def test_one_answer_without_incarnation_turns_the_figure_into_an_estimate(
    measured_park, retransmitted
):
    """
    Octeții lui lipsesc de pe canal. Comparația cu baza nu ajunge: retransmisia
    altui răspuns poate acoperi exact lipsa.
    """
    _report(measured_park, "a")
    _report(measured_park, "b")
    first, second = _requested(measured_park)
    size = _answer(measured_park, first)
    if retransmitted:
        _answer(measured_park, first, status=409)
    del measured_park.headers[WIRE_INSTANCE_HEADER]
    size += _answer(measured_park, second)

    metrics = _metrics(measured_park)

    assert metrics["measured"]["applies_to_numerator"] is False
    assert metrics["measured"]["attribution"] == MEASUREMENT_PARTIAL
    assert metrics["progressive"]["numerator_source"] == "estimated"
    assert metrics["progressive"]["evidence_bytes"] == size


def test_only_the_agent_with_missing_bytes_loses_the_measurement(measured_park):
    _report(measured_park, "a", "agent-1")
    _report(measured_park, "b", "agent-2")
    del measured_park.headers[WIRE_INSTANCE_HEADER]
    _report(measured_park, "c", "agent-2")

    def applies(**params):
        return _metrics(measured_park, **params)["measured"]["applies_to_numerator"]

    assert applies(agent_id="agent-1") is True
    assert applies(agent_id="agent-2") is False
    assert applies() is False


def test_a_heartbeat_without_incarnation_changes_nothing(measured_park):
    """Nu intră în divulgare, deci nici lipsa lui."""
    _report(measured_park)
    del measured_park.headers[WIRE_INSTANCE_HEADER]
    _requested(measured_park)

    assert _metrics(measured_park)["measured"]["applies_to_numerator"] is True


def test_an_answer_of_unknown_size_turns_the_figure_into_an_estimate(measured_park):
    _report(measured_park)
    (request,) = _requested(measured_park)
    body = json.dumps(
        {
            "agent_id": "agent-1",
            "request_id": request["request_id"],
            "outcome": "content_gone",
        }
    ).encode()

    # Un iterator pleacă pe bucăți, fără Content-Length.
    response = measured_park.post(
        "/api/disclosures",
        content=iter([body]),
        headers={
            "Content-Type": "application/json",
            AGENT_KEY_HEADER: measured_park.issued_keys["agent-1"],
        },
    )
    assert response.status_code == 200, response.text

    metrics = _metrics(measured_park)

    assert metrics["measured"]["attribution"] == MEASUREMENT_PARTIAL
    assert metrics["requests"]["answers_without_size"] == 1


def test_a_stranger_does_not_spoil_the_measurement(measured_park):
    """O cerere cu altă cheie e refuzată, deci nu lipsește din nicio cifră."""
    _report(measured_park)
    response = measured_park.post(
        "/api/disclosures",
        json={"agent_id": "agent-1"},
        headers={AGENT_KEY_HEADER: "cheie-straina"},
    )
    assert response.status_code == 401

    assert _metrics(measured_park)["measured"]["applies_to_numerator"] is True


def test_only_counted_disclosure_ties_the_process_to_a_run(measured_park):
    """
    Un heartbeat sau o cheie străină în altă rulare nu adaugă nimic la divulgare,
    deci nu are de ce să strice măsurătoarea rulării vechi.
    """
    _open_run(measured_park, "proba")
    _report(measured_park)

    _open_run(measured_park, "depanare")
    _requested(measured_park)
    stranger = measured_park.post(
        "/api/events",
        json={"agent_id": "agent-1"},
        headers={AGENT_KEY_HEADER: "cheie-straina"},
    )
    assert stranger.status_code == 401

    metrics = _metrics(measured_park, run_id="proba")

    assert metrics["measured"]["applies_to_numerator"] is True


@pytest.mark.parametrize("path", ["/api/events", "/api/disclosures"])
def test_a_message_rejected_by_the_schema_belongs_to_its_run(measured_park, path):
    """Nu ajunge la rută, dar octeții lui sunt deja numărați."""
    _open_run(measured_park, "proba")
    _report(measured_park)
    assert _metrics(measured_park)["progressive"]["numerator_source"] == "measured"

    _open_run(measured_park, "depanare")
    response = measured_park.post(path, json={"agent_id": "agent-1", "altceva": 1})
    assert response.status_code == 422

    metrics = _metrics(measured_park, run_id="proba")

    assert metrics["measured"]["attribution"] == MEASUREMENT_OTHER_RUNS
    assert metrics["progressive"]["numerator_source"] == "estimated"


def test_the_answers_of_a_run_survive_a_server_restart(measured_park, monkeypatch):
    _open_run(measured_park, "proba")
    _report(measured_park)
    (request,) = _requested(measured_park)
    size = _answer(measured_park, request)

    wire_accounting.reset_for_tests()
    monkeypatch.setattr(event_service, "_runs_observed", set())
    measurement_run.reset_for_tests()
    progressive = _metrics(measured_park, run_id="proba")["progressive"]

    assert progressive["numerator_source"] == "estimated"
    assert progressive["evidence_bytes"] == size
    assert progressive["total_bytes"] == progressive["metadata_bytes"] + size


@pytest.mark.parametrize("answered_before", [False, True])
def test_an_answer_in_another_run_is_not_counted_in_this_one(
    measured_park, answered_before
):
    """
    Octeții de pe fir nu știu din ce rulare sunt, deci nici un răspuns respins,
    sosit după schimbarea rulării, nu are voie să rămână în cifra celei vechi.
    """
    _open_run(measured_park, "proba")
    _report(measured_park)
    (request,) = _requested(measured_park)
    size = _answer(measured_park, request) if answered_before else 0

    _open_run(measured_park, "depanare")
    late = _answer(measured_park, request, status=409 if answered_before else 200)

    old = _metrics(measured_park, run_id="proba")
    new = _metrics(measured_park, run_id="depanare")
    everything = _metrics(measured_park, all_runs=True)

    assert old["measured"]["applies_to_numerator"] is False
    assert old["progressive"]["evidence_bytes"] == size
    assert new["progressive"]["evidence_bytes"] == (0 if answered_before else late)
    assert everything["progressive"]["evidence_bytes"] == (size or late)
