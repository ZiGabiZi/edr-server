"""
Evidența cererilor de dovezi: câte pleacă, când expiră și cine are voie să răspundă.

O greșeală de aici nu dă nicio eroare. O cerere dublă numără de două ori aceiași
octeți, una care expiră prea devreme pierde o dovadă bună, iar una care nu expiră
niciodată ține un fișier nedecis pentru totdeauna.
"""

import hashlib
import json
import logging
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pytest

import app.services.agent_service as agent_service
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
from app.services.disclosure_requests import (
    AGENT_OUTCOMES,
    ClosedRequests,
    EXPIRED,
    INVALID_ANSWER,
    AlreadyAnswered,
    Content,
    Request,
    RequestGone,
)
from app.services.event_store import EventStoreError


NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
FIVE_MINUTES = timedelta(minutes=5)
TICK = timedelta(microseconds=1)
CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "wire-contract.json"


@pytest.fixture(autouse=True)
def empty_store():
    event_store.reset_for_tests()


@pytest.fixture(autouse=True)
def server_running_for_an_hour(monkeypatch):
    monkeypatch.setattr(agent_service, "_started_at", NOW - timedelta(hours=1))


@pytest.fixture
def store_on_disk(tmp_path, monkeypatch):
    monkeypatch.setenv(event_store.DB_PATH_ENV, str(tmp_path / "server.db"))
    event_store.close()
    yield
    event_store.reset_for_tests()


def _content(name, extension_class="pe"):
    return Content(hashlib.sha256(str(name).encode()).hexdigest(), extension_class)


def _try_open(content, agent_id="agent-1", now=NOW, **extra) -> Optional[Request]:
    with event_store.transaction() as connection:
        return ledger.open_request(connection, content, agent_id, "ev-1", now, **extra)


def _open(content, agent_id="agent-1", now=NOW, **extra) -> Request:
    request = _try_open(content, agent_id, now, **extra)
    assert request is not None
    return request


def _heartbeat(agent_id="agent-1", now=NOW):
    with event_store.transaction() as connection:
        return ledger.requests_to_send(connection, agent_id, now)


def _leaving_next(agent_id="agent-1", now=NOW):
    with event_store.transaction() as connection:
        return ledger.leaving_next(connection, agent_id, now)


def _answered_by(request_id, agent_id="agent-1", now=NOW):
    with event_store.transaction() as connection:
        return ledger.request_answered_by(connection, request_id, agent_id, now)


def _close(request, outcome="ok", now=NOW, **extra):
    with event_store.transaction() as connection:
        ledger.close_request(
            connection, request.request_id, outcome, "rulare-1", now, **extra
        )


def _expire(now):
    with event_store.transaction() as connection:
        return ledger.expire_requests(connection, "rulare-1", now)


def _row(request):
    with event_store.transaction() as connection:
        cursor = connection.execute(
            "SELECT * FROM disclosure_requests WHERE request_id = ?",
            (request.request_id,),
        )
        names = [column[0] for column in cursor.description]
        return dict(zip(names, cursor.fetchone()))


def test_the_limits_are_the_ones_in_the_contract():
    assert ledger.MAX_SENT_PER_AGENT == 8
    assert ledger.EXPIRES_AFTER == FIVE_MINUTES


def test_the_outcomes_are_the_ones_in_the_contract():
    notes = json.loads(CONTRACT.read_text(encoding="utf-8"))["models"][
        "disclosure_answer"
    ]["notes"]
    vocabulary = notes.split("vocabular inchis:")[1].split(". ")[0]

    assert AGENT_OUTCOMES == set(re.findall(r"'(\w+)'", vocabulary))


# ── O singură cerere deschisă pe conținut ────────────────────────────────────


def test_a_content_has_one_open_request_in_the_whole_park():
    first = _open(_content("a"), "agent-1")

    assert _try_open(_content("a"), "agent-2") is None
    assert _try_open(_content("a"), "agent-1", confirmation=True) is None
    assert _heartbeat("agent-2") == []
    assert _heartbeat("agent-1") == [first]


def test_the_extension_class_is_part_of_the_content():
    requests = [_open(_content("a", "ps1")), _open(_content("a", "necunoscută"))]

    assert _heartbeat() == requests


def test_a_closed_request_leaves_room_for_another_with_a_new_id():
    first = _open(_content("a"))
    _heartbeat()
    _close(first, "content_gone")

    second = _open(_content("a"), "agent-2", confirmation=True)

    assert second.request_id != first.request_id
    assert _heartbeat("agent-2") == [second]
    assert second.confirmation is True


def test_the_database_itself_refuses_a_second_open_request():
    """Regula nu are voie să depindă de cine scrie în tabel."""
    first = _open(_content("a"))

    with pytest.raises(EventStoreError):
        with event_store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO disclosure_requests
                SELECT 'alt-id', sha256, extension_class, tier, 'agent-2',
                       client_event_id, 0, opened_at, NULL, NULL, NULL, NULL, NULL
                FROM disclosure_requests
                """
            )

    assert _heartbeat() == [first]


def test_agents_that_report_together_produce_one_request():
    start = threading.Barrier(8)
    opened = []

    def report(agent_id):
        start.wait()
        opened.append(_try_open(_content("a"), agent_id))

    threads = [threading.Thread(target=report, args=(f"agent-{n}",)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(opened) == 8
    assert len([request for request in opened if request is not None]) == 1


# ── Ce pleacă la heartbeat ───────────────────────────────────────────────────


def test_an_agent_gets_the_oldest_eight_and_the_rest_wait():
    requests = [_open(_content(n)) for n in range(10)]

    assert _heartbeat() == requests[:8]
    assert _heartbeat() == requests[:8]

    _close(requests[3])
    assert _heartbeat() == requests[:3] + requests[4:9]


def test_the_limit_is_for_each_agent():
    for n in range(9):
        _open(_content(n), "agent-1")
    other = _open(_content("b"), "agent-2")

    assert len(_heartbeat("agent-1")) == 8
    assert _heartbeat("agent-2") == [other]
    assert _heartbeat("agent-3") == []


def test_the_next_requests_are_known_without_being_sent():
    requests = [_open(_content(n)) for n in range(10)]

    assert _leaving_next() == requests[:8]
    assert _leaving_next("agent-2") == []
    assert _heartbeat() == requests[:8]
    assert _leaving_next() == []

    _close(requests[0])
    assert _leaving_next() == requests[8:9]
    assert _leaving_next(now=NOW + FIVE_MINUTES) == requests[8:]


def test_the_closed_requests_are_counted_by_run_and_agent():
    def closed(run_id=None, agent_id=None):
        with event_store.transaction() as connection:
            return ledger.count_closed(connection, run_id, agent_id)

    assert closed() == []

    first, second, unsized, expired = (_open(_content(n)) for n in range(4))
    other = _open(_content(4), "agent-2")
    _open(_content(5))
    _close(first, answer_bytes=400)
    _close(second, answer_bytes=30)
    _close(unsized)
    _close(expired, ledger.EXPIRED)
    with event_store.transaction() as connection:
        ledger.close_request(connection, other.request_id, "ok", "rulare-2", NOW, 5)

    of_first_run = [
        ClosedRequests("agent-1", "T1", "expired", 1, 0, 0),
        ClosedRequests("agent-1", "T1", "ok", 3, 2, 430),
    ]
    of_second_run = [ClosedRequests("agent-2", "T1", "ok", 1, 1, 5)]

    assert closed() == of_first_run + of_second_run
    assert closed("rulare-1") == closed(agent_id="agent-1") == of_first_run
    assert closed("rulare-2", "agent-2") == of_second_run
    assert closed("rulare-1", "agent-2") == closed("alta") == []


def test_the_closed_requests_of_two_tiers_are_not_added_together(monkeypatch):
    _close(_open(_content(1)), answer_bytes=400)
    monkeypatch.setattr(ledger, "_TIER", "T3")
    _close(_open(_content(2)), answer_bytes=7_000)

    with event_store.transaction() as connection:
        assert ledger.count_closed(connection) == [
            ClosedRequests("agent-1", "T1", "ok", 1, 1, 400),
            ClosedRequests("agent-1", "T3", "ok", 1, 1, 7_000),
        ]


def test_the_open_requests_are_counted_by_whether_they_left():
    def opened(agent_id=None):
        with event_store.transaction() as connection:
            return ledger.count_open(connection, agent_id)

    assert opened() == (0, 0)

    requests = [_open(_content(n)) for n in range(10)]
    _open(_content(10), "agent-2")
    _heartbeat()
    _close(requests[0])

    assert opened() == (7, 3)
    assert opened("agent-1") == (7, 2)
    assert opened("agent-2") == (0, 1)


def test_a_lower_limit_does_not_let_the_waiting_ones_out(monkeypatch):
    """Cu mai multe trimise decât limita, locul rămas ar ieși negativ."""
    requests = [_open(_content(n)) for n in range(10)]
    _heartbeat()
    monkeypatch.setattr(ledger, "MAX_SENT_PER_AGENT", 3)

    assert _heartbeat() == requests[:8]


# ── Expirarea ────────────────────────────────────────────────────────────────


def test_the_time_runs_from_the_first_sending():
    request = _open(_content("a"), now=NOW - timedelta(days=1))
    assert _expire(NOW) == []

    _heartbeat(now=NOW)
    _heartbeat(now=NOW + timedelta(minutes=4))

    assert _expire(NOW + FIVE_MINUTES - TICK) == []
    assert _expire(NOW + FIVE_MINUTES) == [request]
    assert _expire(NOW + FIVE_MINUTES) == []
    assert _row(request)["outcome"] == EXPIRED


def test_an_expired_request_is_not_sent_and_does_not_take_a_place():
    requests = [_open(_content(n)) for n in range(9)]
    _heartbeat()

    assert _heartbeat(now=NOW + FIVE_MINUTES) == requests[8:]


def test_the_expired_requests_of_all_agents_are_found():
    """Un agent oprit nu mai trimite heartbeat-uri, deci n-ar curăța nimeni după el."""
    requests = [_open(_content(name), name) for name in ("agent-1", "agent-2")]
    for request in requests:
        _heartbeat(request.agent_id)

    assert _expire(NOW + FIVE_MINUTES) == requests


def test_the_moment_does_not_depend_on_its_time_zone():
    request = _open(_content("a"))
    _heartbeat(now=NOW.astimezone(timezone(timedelta(hours=2))))

    west = timezone(timedelta(hours=-5))
    assert _expire((NOW + FIVE_MINUTES - TICK).astimezone(west)) == []
    assert _expire((NOW + FIVE_MINUTES).astimezone(west)) == [request]


def test_a_moment_without_a_time_zone_is_refused():
    with pytest.raises(ValueError):
        _open(_content("a"), now=NOW.replace(tzinfo=None))
    assert _try_open(_content("a")) is not None


# ── Cine are voie să răspundă ────────────────────────────────────────────────


def test_an_agent_answers_its_own_request():
    request = _open(_content("a", "ps1"), confirmation=True)
    _heartbeat()

    assert _answered_by(request.request_id) == request
    assert _answered_by(request.request_id, now=NOW + FIVE_MINUTES - TICK) == request


@pytest.mark.parametrize("outcome", sorted(AGENT_OUTCOMES | {INVALID_ANSWER}))
def test_a_second_answer_is_recognized(outcome):
    """Și după 5 minute: agentul poate retrimite după o pană."""
    request = _open(_content("a"))
    _heartbeat()
    _close(request, outcome)

    for later in (timedelta(0), FIVE_MINUTES, timedelta(days=2)):
        with pytest.raises(AlreadyAnswered):
            _answered_by(request.request_id, now=NOW + later)


def test_a_late_answer_is_refused_whether_or_not_the_expiry_was_recorded(caplog):
    """Și cât nu e consemnată, expirarea rămâne de găsit pentru cine întreabă alt agent."""
    request = _open(_content("a"))
    _heartbeat()
    late = NOW + FIVE_MINUTES

    with pytest.raises(RequestGone):
        _answered_by(request.request_id, now=late)
    assert _expire(late) == [request]
    # Al doilea moment: ceasul serverului a fost dat înapoi după expirare.
    for moment in (late, NOW):
        with pytest.raises(RequestGone):
            _answered_by(request.request_id, now=moment)

    assert caplog.records == []


def test_an_answer_nobody_asked_for_is_refused_and_logged(caplog):
    sent = _open(_content("a"), "agent-1")
    _heartbeat("agent-1")
    finished = _open(_content("b"), "agent-1")
    _heartbeat("agent-1")
    _close(finished)
    waiting = _open(_content("c"), "agent-2")

    for request_id in (
        sent.request_id,
        finished.request_id,
        waiting.request_id,
        "necunoscut\nlinie falsă",
        "",
    ):
        caplog.clear()
        with pytest.raises(RequestGone):
            _answered_by(request_id, "agent-2")
        (record,) = caplog.records
        assert record.levelno == logging.WARNING
        assert "\n" not in record.getMessage()

    assert _answered_by(sent.request_id, "agent-1") == sent


# ── Încheierea ───────────────────────────────────────────────────────────────


def test_a_closed_request_keeps_the_run_and_the_size_of_the_answer():
    request = _open(_content("a"))
    _heartbeat()
    _close(request, "ok", now=NOW + timedelta(seconds=7), answer_bytes=412)

    row = _row(request)
    assert row["outcome"] == "ok"
    assert row["closed_run_id"] == "rulare-1"
    assert row["answer_bytes"] == 412
    assert row["opened_at"] < row["closed_at"] == "2026-12-28T10:00:07.000000+00:00"


@pytest.mark.parametrize("size", [None, 0])
def test_an_unknown_size_is_not_written_as_zero(size):
    request = _open(_content("a"))
    _close(request, "agent_error", answer_bytes=size)

    assert _row(request)["answer_bytes"] is None


@pytest.mark.parametrize("outcome", ["", "OK", "notat", "None"])
def test_an_outcome_outside_the_vocabulary_closes_nothing(outcome):
    request = _open(_content("a"))

    with pytest.raises(ValueError):
        _close(request, outcome)

    assert _heartbeat() == [request]


def test_a_request_closes_only_once():
    request = _open(_content("a"))
    _close(request, "ok", answer_bytes=412)

    with pytest.raises(EventStoreError):
        _close(request, "agent_error")

    assert _row(request)["outcome"] == "ok"


@pytest.mark.parametrize("sha256", ["", "ab", "g" * 64, "a" * 63, "a" * 66])
def test_a_digest_that_is_not_a_sha256_is_refused(sha256):
    with pytest.raises((ValueError, EventStoreError)):
        _open(Content(sha256, "pe"))


# ── Tranzacția și repornirea ─────────────────────────────────────────────────


@pytest.mark.parametrize("error", [RuntimeError("oprit"), sqlite3.OperationalError("disc")])
def test_a_failed_transaction_leaves_nothing_behind(error):
    """Și lacătul se eliberează: altfel serverul ar îngheța la cererea următoare."""
    with pytest.raises((RuntimeError, EventStoreError)):
        with event_store.transaction() as connection:
            ledger.open_request(connection, _content("a"), "agent-1", "ev-1", NOW)
            raise error

    assert _heartbeat() == []
    assert _try_open(_content("a")) is not None


# ── Repornirea serverului ────────────────────────────────────────────────────


@pytest.fixture
def restart(store_on_disk, monkeypatch):
    """Baza rămâne pe disc, iar serverul pornește la momentul dat."""

    def start_again(moment):
        event_store.close()
        monkeypatch.setattr(agent_service, "_started_at", moment)

    return start_again


def test_the_requests_survive_a_restart(restart):
    sent = _open(_content("a"))
    _heartbeat()
    waiting = _open(_content("b"))

    restart(NOW + TICK)

    assert _try_open(_content("a"), "agent-2") is None
    assert _heartbeat(now=NOW + TICK) == [sent, waiting]


@pytest.mark.parametrize("stopped", [1, 5, 10, 3 * 24 * 60])
def test_after_a_restart_the_agent_has_the_whole_time_again(restart, stopped):
    """Cât serverul a fost oprit, agentul nu avea cui să răspundă."""
    request = _open(_content("a"))
    _heartbeat()
    start = NOW + timedelta(minutes=stopped)
    end = start + FIVE_MINUTES

    restart(start)

    assert _heartbeat(now=start) == [request]
    assert _expire(end - TICK) == []
    assert _answered_by(request.request_id, now=end - TICK) == request

    assert _heartbeat(now=end) == []
    with pytest.raises(RequestGone):
        _answered_by(request.request_id, now=end)
    assert _expire(end) == [request]


def test_a_request_sent_after_the_restart_has_its_own_time(restart):
    before = _open(_content("a"))
    _heartbeat()
    start = NOW + timedelta(minutes=10)
    restart(start)
    after = _open(_content("b"), now=start)
    sent_at = start + timedelta(minutes=1)
    _heartbeat(now=sent_at)

    assert _expire(start + FIVE_MINUTES) == [before]
    assert _expire(sent_at + FIVE_MINUTES - TICK) == []
    assert _expire(sent_at + FIVE_MINUTES) == [after]


def test_the_requests_sent_before_a_restart_keep_their_places(restart):
    requests = [_open(_content(n)) for n in range(9)]
    _heartbeat()
    start = NOW + timedelta(minutes=10)
    restart(start)

    assert _heartbeat(now=start) == requests[:8]


def test_a_restart_does_not_reopen_an_expired_request(restart):
    request = _open(_content("a"))
    _heartbeat()
    assert _expire(NOW + FIVE_MINUTES) == [request]
    start = NOW + timedelta(minutes=10)
    restart(start)

    assert _heartbeat(now=start) == []
    with pytest.raises(RequestGone):
        _answered_by(request.request_id, now=start)
