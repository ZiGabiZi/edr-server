"""
Starea conținutului și alegerea agentului: cine e întrebat, când și de câte ori.

O greșeală de aici nu dă nicio eroare. Un agent întrebat degeaba plătește octeți,
iar un conținut fără cerere și fără verdict așteaptă pentru totdeauna.
"""

import hashlib
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import app.services.agent_service as agent_service
import app.services.content_state as content_state
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
from app.services.content_state import (
    CLOSED,
    REQUESTED,
    UNDECIDED_BY_POLICY,
    UNDECIDED_TECHNICAL,
)
from app.services.disclosure_requests import (
    AGENT_OFFLINE,
    EXPIRED,
    MAX_SENT_PER_AGENT,
    Content,
)
from app.services.event_store import EventStoreError


NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
SECOND = timedelta(seconds=1)
MINUTE = timedelta(minutes=1)
WEEK = timedelta(days=7)
FILE = Content(hashlib.sha256(b"a").hexdigest(), "pe")
RUN = "rulare-1"
PROTOCOL = Path(__file__).resolve().parents[2] / "contracts" / "PROTOCOL.md"


class Park:
    """Parcul văzut de server, cu un ceas mutat de test."""

    def __init__(self):
        self.now = NOW
        self.offline = set()
        self.events = 0

    def _run(self, function, *arguments):
        with event_store.transaction() as connection:
            return function(connection, *arguments)

    def _is_offline(self, agent_id):
        return agent_id in self.offline

    def seen(self, agent_id, content=FILE):
        """Un eveniment pe care banda nu îl trimite la analiză."""
        self.events += 1
        event_id = f"ev-{self.events}"
        self._run(content_state.record_report, content, agent_id, event_id, self.now)
        self.now += SECOND
        return event_id

    def reported(self, agent_id, content=FILE):
        """Un eveniment pe care banda îl trimite la analiză."""
        event_id = self.seen(agent_id, content)
        self._run(
            content_state.request_evidence,
            content, agent_id, self._is_offline, self.now,
        )
        return event_id

    def heartbeat(self, agent_id):
        """Ca în rută: întâi verificarea, apoi agentul devine pornit."""
        self.review()
        self.offline.discard(agent_id)
        return self._run(ledger.requests_to_send, agent_id, self.now)

    def review(self):
        self._run(content_state.review_requests, self._is_offline, RUN, self.now)

    def fails(self, request, outcome="content_gone", answer_bytes=None):
        self._run(
            content_state.fail_request,
            request, outcome, self._is_offline, RUN, self.now, answer_bytes,
        )

    def state(self, content=FILE):
        return self._run(content_state.state_of, content)

    def asked(self, content=FILE):
        """Agentul cererii deschise și evenimentul din ea; None dacă nu e niciuna."""
        found = [
            request
            for agent_id in self._run(ledger.agents_with_open_requests)
            for requests in self._run(ledger.open_requests_of, agent_id)
            for request in requests
            if request.content == content
        ]
        assert len(found) <= 1
        # O confirmare nu schimbă starea: verdictul există deja.
        for request in found:
            assert self.state(content) == (CLOSED if request.confirmation else REQUESTED)
        if not found:
            assert self.state(content) != REQUESTED
            return None
        return found[0].agent_id, found[0].client_event_id

    def outcomes(self, content=FILE):
        closed = self._run(ledger.closed_requests, content)
        return [(request.agent_id, outcome) for request, outcome in closed]


@pytest.fixture
def park(monkeypatch):
    """Serverul e pornit de mai mult decât ține orice termen din teste."""
    event_store.reset_for_tests()
    monkeypatch.setattr(agent_service, "_started_at", NOW - WEEK)
    return Park()


def test_the_states_are_the_ones_in_the_contract():
    table = PROTOCOL.read_text(encoding="utf-8").split("### 5.1 ")[1].split("### 5.2 ")[0]
    states = set(re.findall(r"^\| `(\w+)` \|", table, re.MULTILINE))

    assert {CLOSED, UNDECIDED_TECHNICAL, UNDECIDED_BY_POLICY} <= states
    assert REQUESTED.replace("T1", "Tk") in states


# ── Pe cine întreabă serverul ────────────────────────────────────────────────


def test_the_agent_that_reported_the_file_is_asked(park):
    assert park.state() is None

    event_id = park.reported("agent-1")

    assert park.asked() == ("agent-1", event_id)


def test_a_file_the_band_closed_is_only_remembered(park):
    event_id = park.seen("agent-1")
    assert park.state() is None

    park.offline.add("agent-2")
    park.reported("agent-2")
    assert park.asked() == ("agent-1", event_id)


def test_the_others_wait_for_the_request_in_flight(park):
    first = park.reported("agent-1")
    park.heartbeat("agent-1")
    park.reported("agent-2")
    park.reported("agent-1")

    assert park.asked() == ("agent-1", first)
    assert park.outcomes() == []


def test_after_a_failure_the_most_recent_reporter_is_asked(park):
    park.reported("agent-1")
    park.reported("agent-2")
    third = park.reported("agent-3")
    second = park.reported("agent-2")

    for expected in (("agent-2", second), ("agent-3", third), None):
        (request,) = park.heartbeat(park.asked()[0])
        park.fails(request)
        assert park.asked() == expected

    assert park.state() == UNDECIDED_TECHNICAL
    assert [agent for agent, _ in park.outcomes()] == ["agent-1", "agent-2", "agent-3"]


def test_another_extension_class_is_another_content(park):
    script = Content(FILE.sha256, "ps1")
    park.reported("agent-1")
    event_id = park.reported("agent-2", script)

    assert park.asked(script) == ("agent-2", event_id)
    (request,) = park.heartbeat("agent-1")
    park.fails(request)
    assert park.state() == UNDECIDED_TECHNICAL
    assert park.asked(script) == ("agent-2", event_id)


def test_agents_that_report_together_produce_one_request(park):
    start = threading.Barrier(8)
    errors = []

    def report(agent_id):
        start.wait()
        try:
            park.reported(agent_id)
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=report, args=(f"agent-{n}",)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert park.asked() is not None
    assert park.outcomes() == []


# ── Raportarea ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("outcome", ["content_gone", "invalid_answer", "refused_unknown"])
def test_a_new_report_lets_the_same_agent_be_asked_again(park, outcome):
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    park.fails(request, outcome)
    assert park.state() == UNDECIDED_TECHNICAL

    event_id = park.reported("agent-1")
    assert park.asked() == ("agent-1", event_id)


def test_a_report_made_during_the_request_is_the_next_one_asked(park):
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    second = park.reported("agent-1")

    park.fails(request)
    assert park.asked() == ("agent-1", second)


def test_an_agent_is_not_asked_seven_days_after_its_report(park):
    old = park.seen("agent-1")
    park.reported("agent-2")
    (request,) = park.heartbeat("agent-2")

    park.now = NOW + WEEK - SECOND
    park.fails(request)
    assert park.asked() == ("agent-1", old)

    (request,) = park.heartbeat("agent-1")
    park.seen("agent-3")
    park.now += WEEK
    park.fails(request)
    assert park.asked() is None
    assert park.state() == UNDECIDED_TECHNICAL


# ── Refuzul din politică ─────────────────────────────────────────────────────


def test_one_refusal_does_not_stop_the_others(park):
    park.reported("agent-1")
    second = park.reported("agent-2")
    (request,) = park.heartbeat("agent-1")
    park.fails(request, "refused_policy")

    assert park.asked() == ("agent-2", second)


@pytest.mark.parametrize(
    "order", [("refused_policy", "agent_error"), ("agent_error", "refused_policy")]
)
def test_one_refusal_is_enough_to_blame_the_policy(park, order):
    park.reported("agent-1")
    park.reported("agent-2")
    for agent_id, outcome in zip(("agent-1", "agent-2"), order):
        (request,) = park.heartbeat(agent_id)
        park.fails(request, outcome)

    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY


def test_after_a_refusal_only_an_agent_not_asked_yet_reopens_the_analysis(park):
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    park.fails(request, "refused_policy")

    park.reported("agent-1")
    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY

    event_id = park.reported("agent-2")
    assert park.asked() == ("agent-2", event_id)


def test_who_refused_may_be_asked_again_for_a_newer_report(park):
    """Cât timp nimeni n-a dat dovada; o confirmare refuzată nu se mai cere."""
    park.reported("agent-1")
    park.reported("agent-2")
    (request,) = park.heartbeat("agent-1")
    park.fails(request, "refused_policy")
    (request,) = park.heartbeat("agent-2")
    event_id = park.reported("agent-1")

    park.fails(request)

    assert park.asked() == ("agent-1", event_id)


def test_a_refusal_for_one_class_says_nothing_about_the_other(park):
    script = Content(FILE.sha256, "ps1")
    for content, outcome in ((FILE, "refused_policy"), (script, "content_gone")):
        park.reported("agent-1", content)
        (request,) = park.heartbeat("agent-1")
        park.fails(request, outcome)

    assert park.state(FILE) == UNDECIDED_BY_POLICY
    assert park.state(script) == UNDECIDED_TECHNICAL


# ── Agentul oprit ────────────────────────────────────────────────────────────


def test_an_offline_agent_is_replaced_by_one_that_is_running(park):
    second = park.seen("agent-2")
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")

    park.offline.add("agent-1")
    park.review()

    assert park.asked() == ("agent-2", second)
    assert park.outcomes() == [("agent-1", AGENT_OFFLINE)]
    with pytest.raises(ledger.RequestGone), event_store.transaction() as connection:
        ledger.request_answered_by(
            connection, request.request_id, "agent-1", park.now
        )


def test_a_file_seen_only_on_an_offline_machine_waits_for_it(park):
    event_id = park.reported("agent-1")
    (sent,) = park.heartbeat("agent-1")

    park.offline.add("agent-1")
    for _ in range(3):
        park.now += 60 * MINUTE
        park.review()
    assert park.asked() == ("agent-1", event_id)
    assert park.outcomes() == [("agent-1", AGENT_OFFLINE)]

    (again,) = park.heartbeat("agent-1")
    assert again.request_id != sent.request_id
    assert again.client_event_id == event_id


def test_a_night_without_any_heartbeat_does_not_count_as_a_refusal(park):
    """Singurul agent al parcului: cât a fost oprit, nimeni n-a declanșat verificarea."""
    event_id = park.reported("agent-1")
    park.heartbeat("agent-1")
    park.offline.add("agent-1")
    park.now += timedelta(hours=9)

    (again,) = park.heartbeat("agent-1")

    assert again.client_event_id == event_id
    assert park.outcomes() == [("agent-1", AGENT_OFFLINE)]


def test_a_waiting_request_goes_to_the_first_agent_that_returns(park):
    first = park.seen("agent-1")
    park.offline |= {"agent-1", "agent-2"}
    second = park.reported("agent-2")
    assert park.asked() == ("agent-2", second)

    assert park.heartbeat("agent-1") == []
    (request,) = park.heartbeat("agent-1")
    assert (request.agent_id, request.client_event_id) == ("agent-1", first)


def test_the_wait_ends_seven_days_after_the_report(park):
    park.offline.add("agent-1")
    event_id = park.reported("agent-1")

    park.now = NOW + WEEK - SECOND
    park.review()
    assert park.asked() == ("agent-1", event_id)

    park.now = NOW + WEEK
    park.review()
    assert park.asked() is None
    assert park.state() == UNDECIDED_TECHNICAL


# ── Cereri care așteaptă loc la un agent pornit ──────────────────────────────


@pytest.mark.parametrize(("age", "leaves"), [(WEEK - SECOND, True), (WEEK, False)])
def test_a_request_does_not_leave_seven_days_after_the_report(park, age, leaves):
    reported_at = park.now
    event_id = park.reported("agent-1")

    park.now = reported_at + age
    sent = [request.client_event_id for request in park.heartbeat("agent-1")]

    assert sent == ([event_id] if leaves else [])
    assert park.state() == (REQUESTED if leaves else UNDECIDED_TECHNICAL)
    assert park.outcomes() == ([] if leaves else [("agent-1", "report_too_old")])


def test_a_place_freed_after_seven_days_is_not_given_to_an_old_report(park):
    files = [
        Content(hashlib.sha256(b"%d" % n).hexdigest(), "pe")
        for n in range(MAX_SENT_PER_AGENT + 1)
    ]
    for file in files:
        park.reported("agent-1", file)
    park.offline.add("agent-1")
    park.now = NOW + WEEK - MINUTE
    sent = park.heartbeat("agent-1")
    assert [request.content for request in sent] == files[:-1]

    park.now = NOW + WEEK + MINUTE
    park.fails(sent[0])

    assert park.heartbeat("agent-1") == sent[1:]
    assert park.outcomes(files[-1]) == [("agent-1", "report_too_old")]


def test_a_newer_report_of_another_agent_is_used_instead(park):
    park.reported("agent-1")
    park.now = NOW + WEEK - MINUTE
    second = park.reported("agent-2")

    park.now = NOW + WEEK
    park.review()

    assert park.asked() == ("agent-2", second)


def test_a_newer_report_of_the_same_agent_is_used_instead(park):
    park.reported("agent-1")
    park.now = NOW + WEEK - MINUTE
    second = park.reported("agent-1")

    park.now = NOW + WEEK + SECOND
    (request,) = park.heartbeat("agent-1")

    assert request.client_event_id == second


def test_a_request_opened_late_for_an_old_report_follows_the_new_one(park):
    """Cererea e de acum câteva secunde, dar evenimentul din ea are 7 zile."""
    park.seen("agent-1")
    park.now = NOW + WEEK - 20 * SECOND
    park.reported("agent-2")
    (request,) = park.heartbeat("agent-2")
    park.fails(request)
    newest = park.reported("agent-1")

    park.now = NOW + WEEK + SECOND
    (request,) = park.heartbeat("agent-1")

    assert request.client_event_id == newest


def test_only_its_own_report_can_make_a_request_old(park):
    """Raportări vechi ale altui fișier, ale altei clase și ale altui agent."""
    other_file = Content(hashlib.sha256(b"b").hexdigest(), FILE.extension_class)
    park.seen("agent-1", other_file)
    park.seen("agent-1", Content(FILE.sha256, "script"))
    park.seen("agent-2")
    park.now = NOW + WEEK - MINUTE
    event_id = park.reported("agent-1")

    park.now = NOW + WEEK + MINUTE
    park.review()

    assert park.asked() == ("agent-1", event_id)
    assert park.outcomes() == []


def test_a_new_report_does_not_move_a_waiting_request(park):
    """Altfel, un fișier salvat des și-ar pierde mereu rândul."""
    other = Content(hashlib.sha256(b"b").hexdigest(), "pe")
    park.reported("agent-1")
    park.reported("agent-1", other)
    newest = park.reported("agent-1")

    sent = park.heartbeat("agent-1")

    assert [request.content for request in sent] == [FILE, other]
    assert sent[0].client_event_id == newest
    assert park.outcomes() == []


def test_a_report_changes_only_its_own_waiting_request(park):
    event_id = park.reported("agent-1")

    park.seen("agent-2")
    park.seen("agent-1", Content(FILE.sha256, "script"))
    park.seen("agent-1", Content(hashlib.sha256(b"b").hexdigest(), "pe"))

    assert park.asked() == ("agent-1", event_id)


def test_a_report_does_not_change_requests_already_sent(park):
    """Agentul răspunde la cererea pe care o are, iar cele încheiate sunt istorie."""
    first = park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    second = park.reported("agent-1")
    assert park.asked() == ("agent-1", first)

    park.fails(request)
    park.heartbeat("agent-1")
    park.reported("agent-1")

    assert park.asked() == ("agent-1", second)
    ((closed, _),) = park._run(ledger.closed_requests, FILE)
    assert closed == request


def test_a_request_already_sent_is_left_to_the_agent(park):
    park.reported("agent-1")
    park.now = NOW + WEEK - SECOND
    sent = park.heartbeat("agent-1")

    park.now = NOW + WEEK + MINUTE

    assert park.heartbeat("agent-1") == sent != []


def test_an_agent_whose_report_grew_old_was_not_asked(park):
    """Alt agent a refuzat, dar acesta n-a apucat să răspundă: raportarea nouă contează."""
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    park.seen("agent-2")
    park.fails(request, "refused_policy")
    park.now = NOW + WEEK + MINUTE
    park.review()
    assert park.outcomes()[-1] == ("agent-2", "report_too_old")
    assert park.state() == UNDECIDED_BY_POLICY

    second = park.reported("agent-2")

    assert park.asked() == ("agent-2", second)


def test_a_report_does_not_change_a_request_closed_before_it_left(park):
    first = park.reported("agent-1")
    park.offline.add("agent-1")
    park.reported("agent-2")
    park.review()
    assert park.outcomes() == [("agent-1", AGENT_OFFLINE)]

    park.reported("agent-1")

    ((closed, _),) = park._run(ledger.closed_requests, FILE)
    assert closed.client_event_id == first


def test_a_waiting_request_names_the_latest_report(park):
    """Altfel ar pleca, după zile, cu un eveniment pe care agentul l-a uitat."""
    park.offline.add("agent-1")
    park.reported("agent-1")
    second = park.reported("agent-1")

    park.review()
    assert park.asked() == ("agent-1", second)


def test_a_running_agent_keeps_the_requests_that_wait_for_a_place(park):
    contents = [Content(hashlib.sha256(bytes([n])).hexdigest(), "pe") for n in range(10)]
    for content in contents:
        park.seen("agent-2", content)
        park.reported("agent-1", content)

    assert len(park.heartbeat("agent-1")) == 8
    park.review()

    assert [park.asked(content)[0] for content in contents] == ["agent-1"] * 10


# ── Expirarea ────────────────────────────────────────────────────────────────


def test_an_agent_that_lets_the_request_expire_is_replaced(park):
    second = park.seen("agent-2")
    park.reported("agent-1")
    park.heartbeat("agent-1")
    sent_at = park.now

    park.now = sent_at + 5 * MINUTE - SECOND
    park.review()
    assert park.asked()[0] == "agent-1"

    park.now = sent_at + 5 * MINUTE
    park.review()
    assert park.asked() == ("agent-2", second)
    assert park.outcomes() == [("agent-1", EXPIRED)]


def test_an_agent_that_never_answers_is_not_asked_again_for_the_same_report(park):
    """Un agent mai vechi, care nu cunoaște cererile, ajunge aici."""
    park.reported("agent-1")
    park.heartbeat("agent-1")
    park.now += 5 * MINUTE

    assert park.heartbeat("agent-1") == []
    assert park.state() == UNDECIDED_TECHNICAL


# ── Ce se scrie ──────────────────────────────────────────────────────────────


def _changed_at():
    with event_store.transaction() as connection:
        ((changed_at,),) = connection.execute("SELECT changed_at FROM content_states")
    return changed_at


def test_the_state_keeps_the_moment_it_began(park):
    park.reported("agent-1")
    park.reported("agent-2")
    began = _changed_at()

    (request,) = park.heartbeat("agent-1")
    park.fails(request)
    assert _changed_at() == began

    (request,) = park.heartbeat("agent-2")
    park.now += MINUTE
    park.fails(request)
    assert _changed_at() == ledger.stamp(park.now)


def test_the_size_of_a_failed_answer_is_kept(park):
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    park.fails(request, "content_gone", answer_bytes=187)

    with event_store.transaction() as connection:
        rows = connection.execute(
            "SELECT outcome, closed_run_id, answer_bytes FROM disclosure_requests"
        ).fetchall()
    assert rows == [("content_gone", RUN, 187)]


def test_a_failure_with_a_wrong_outcome_changes_nothing(park):
    event_id = park.reported("agent-1")
    park.reported("agent-2")
    (request,) = park.heartbeat("agent-1")

    with pytest.raises(ValueError):
        park.fails(request, "nu există")
    assert park.asked() == ("agent-1", event_id)

    park.fails(request)
    with pytest.raises(EventStoreError):
        park.fails(request)
    assert park.asked()[0] == "agent-2"


@pytest.mark.parametrize("sha256", ["", "ab", "g" * 64, "a" * 66])
def test_a_digest_that_is_not_a_sha256_is_refused(park, sha256):
    with pytest.raises((ValueError, EventStoreError)):
        park.reported("agent-1", Content(sha256, "pe"))


def test_the_states_and_the_reports_survive_a_restart(tmp_path, monkeypatch, park):
    monkeypatch.setenv(event_store.DB_PATH_ENV, str(tmp_path / "server.db"))
    event_store.close()
    try:
        second = park.seen("agent-2")
        first = park.reported("agent-1")
        event_store.close()

        assert park.asked() == ("agent-1", first)
        (request,) = park.heartbeat("agent-1")
        park.fails(request)
        assert park.asked() == ("agent-2", second)
    finally:
        event_store.reset_for_tests()


# ── Când e un agent oprit ────────────────────────────────────────────────────


@pytest.fixture
def registry(monkeypatch):
    """Serverul a pornit cu o oră înainte de NOW."""
    agents = {}
    monkeypatch.setattr(agent_service, "agents_store", agents)
    monkeypatch.setattr(agent_service, "_started_at", NOW - 60 * MINUTE)
    return agents


def test_an_agent_is_offline_after_ninety_seconds_of_silence(registry):
    registry["agent-1"] = {"last_seen": NOW.isoformat()}

    assert not agent_service.is_offline("agent-1", NOW)
    assert not agent_service.is_offline("agent-1", NOW + 89 * SECOND)
    assert agent_service.is_offline("agent-1", NOW + 90 * SECOND)


def test_after_a_restart_the_silence_starts_with_the_server(registry, monkeypatch):
    assert agent_service.is_offline("necunoscut", NOW)

    monkeypatch.setattr(agent_service, "_started_at", NOW)
    registry["agent-1"] = {"last_seen": (NOW - 60 * MINUTE).isoformat()}
    for agent_id in ("necunoscut", "agent-1"):
        assert not agent_service.is_offline(agent_id, NOW + 89 * SECOND)
        assert agent_service.is_offline(agent_id, NOW + 90 * SECOND)


def test_a_long_stop_of_the_server_does_not_cost_the_agent_its_request(
    park, registry, monkeypatch
):
    """După repornire registrul e gol, iar cererea a plecat acum 10 minute."""
    monkeypatch.setattr(
        park, "_is_offline", lambda agent_id: agent_service.is_offline(agent_id, park.now)
    )
    registry["agent-1"] = {"last_seen": NOW.isoformat()}
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")

    registry.clear()
    park.now += 10 * MINUTE
    monkeypatch.setattr(agent_service, "_started_at", park.now)

    assert park.heartbeat("agent-1") == [request]
    assert park.outcomes() == []


@pytest.mark.parametrize("last_seen", [None, "", "ieri", 7])
def test_an_unreadable_moment_counts_as_silence(registry, last_seen):
    registry["agent-1"] = {"last_seen": last_seen}

    assert agent_service.is_offline("agent-1", NOW)


def test_a_clock_set_back_does_not_stop_an_agent(registry):
    registry["agent-1"] = {"last_seen": (NOW + 60 * MINUTE).isoformat()}

    assert not agent_service.is_offline("agent-1", NOW)
