"""
Cum se numără cererile de dovezi în metrică: pe rezultat, pe endpoint și pe rulare.

Două rezultate adunate într-un singur rând nu dau nicio eroare. Se pierde doar
explicația: o politică a operatorului ar arăta la fel ca o pană.
"""

import hashlib
from datetime import datetime, timezone

import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
import app.services.measurement_run as measurement_run
from app.services.disclosure_requests import (
    ANSWERED,
    OUTCOMES,
    ClosedRequests,
    Content,
)
from app.services.request_metrics import compute_request_metrics
from app.tests.test_disclosure_delivery import _report, _requested, park


__all__ = ["park"]


def _requests(client, **params):
    response = client.get("/api/metrics/disclosure", params=params)
    assert response.status_code == 200, response.text
    return response.json()["requests"]


def _answer(client, request, outcome, status=200, agent_id="agent-1", **extra):
    """Trimite un răspuns și întoarce câți octeți a avut."""
    response = client.post(
        "/api/disclosures",
        json={
            "agent_id": agent_id,
            "request_id": request["request_id"],
            "outcome": outcome,
            **extra,
        },
    )
    assert response.status_code == status, response.text
    return len(response.request.content)


def test_every_outcome_has_its_own_row(client):
    """Inclusiv cele pe care nu le-a avut nimeni: un rând lipsă nu spune zero."""
    assert _requests(client)["by_outcome"] == dict.fromkeys(OUTCOMES, 0)

    now = datetime.now(timezone.utc)
    run_id = measurement_run.current_run_id()
    for outcome in OUTCOMES:
        content = Content(hashlib.sha256(outcome.encode()).hexdigest(), "pe")
        with event_store.transaction() as connection:
            request = ledger.open_request(connection, content, "agent-1", "ev-1", now)
            assert request is not None
            ledger.close_request(connection, request.request_id, outcome, run_id, now)

    requests = _requests(client)

    assert requests["by_outcome"] == dict.fromkeys(OUTCOMES, 1)
    assert requests["closed"] == len(OUTCOMES)
    assert requests["by_agent"]["agent-1"]["closed"] == len(OUTCOMES)
    assert requests["by_agent"]["agent-1"]["answers"] == len(ANSWERED)
    assert requests["answers_without_size"] == len(ANSWERED)


def test_the_answers_are_counted_from_the_route(park):
    for name in ("a", "b", "c", "d"):
        _report(park, name)
    _report(park, "e", "agent-2")
    refused, old_agent, wrong, _ = _requested(park)
    (of_second,) = _requested(park, "agent-2")

    size = _answer(park, refused, "refused_policy")
    size += _answer(park, old_agent, "unsupported")
    size += _answer(park, wrong, "inventat", status=422)
    _answer(park, refused, "refused_policy", status=409)
    second_size = _answer(park, of_second, "content_gone", agent_id="agent-2")

    requests = _requests(park)

    assert {k: n for k, n in requests["by_outcome"].items() if n} == {
        "refused_policy": 1,
        "unsupported": 1,
        "invalid_answer": 1,
        "content_gone": 1,
    }
    assert requests["by_agent"] == {
        "agent-1": {"closed": 3, "answers": 3, "answer_bytes": {"T1": size}},
        "agent-2": {"closed": 1, "answers": 1, "answer_bytes": {"T1": second_size}},
    }
    assert requests["answers_without_size"] == 0
    assert requests["open_now"] == {"sent": 1, "waiting": 0}

    only_second = _requests(park, agent_id="agent-2")
    assert list(only_second["by_agent"]) == ["agent-2"]
    assert only_second["closed"] == 1
    assert only_second["open_now"] == {"sent": 0, "waiting": 0}


def test_a_request_counts_in_the_run_that_closed_it(park):
    assert park.post("/api/runs/proba").status_code == 200
    _report(park, "a")
    _report(park, "b")
    first, second = _requested(park)
    _answer(park, first, "content_gone")

    assert park.post("/api/runs/depanare").status_code == 200
    _answer(park, second, "content_changed")

    def closed(**params):
        by_outcome = _requests(park, **params)["by_outcome"]
        return {outcome for outcome, count in by_outcome.items() if count}

    assert closed(run_id="proba") == {"content_gone"}
    assert closed() == closed(run_id="depanare") == {"content_changed"}
    assert closed(all_runs=True) == {"content_gone", "content_changed"}


def test_the_bytes_of_each_tier_stay_apart():
    """Un rezultat scris de o versiune mai nouă se numără, nu dispare."""
    requests = compute_request_metrics(
        [
            ClosedRequests("agent-1", "T1", "ok", 3, 2, 400),
            ClosedRequests("agent-1", "T1", "agent_error", 1, 1, 90),
            ClosedRequests("agent-1", "T1", "expired", 2, 0, 0),
            ClosedRequests("agent-1", "T3", "ok", 1, 1, 7_000),
            ClosedRequests("agent-2", "T1", "nou", 5, 0, 0),
        ],
        open_sent=4,
        open_waiting=6,
    )

    assert requests["by_agent"] == {
        "agent-1": {
            "closed": 7,
            "answers": 5,
            "answer_bytes": {"T1": 490, "T3": 7_000},
        },
        "agent-2": {"closed": 5, "answers": 0, "answer_bytes": {}},
    }
    assert requests["answers_without_size"] == 1
    assert requests["by_outcome"]["nou"] == 5
    assert requests["closed"] == 12
    assert requests["open_now"] == {"sent": 4, "waiting": 6}
