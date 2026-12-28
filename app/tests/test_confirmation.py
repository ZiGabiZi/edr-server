"""
A doua dovadă: când se cere, cui, și ce se întâmplă când o contrazice pe prima.

Un verdict crezut după un singur agent nu dă nicio eroare. Un agent compromis ar
închide așa un fișier pentru toate celelalte mașini.
"""

import logging

import pytest

import app.services.event_store as event_store
import app.services.evidence as evidence
from app.services.content_state import CLOSED, REQUESTED, UNDECIDED_BY_POLICY
from app.services.disclosure_requests import EVIDENCE_KNOWN, Content
from app.tests.test_content_state import FILE, MINUTE, RUN, WEEK, park    # noqa: F401
from app.tests.test_disclosure_delivery import park as client_park    # noqa: F401
from app.tests.test_disclosure_delivery import _report, _requested
from app.tests.test_disclosure_route import _encoded
from app.tests.test_evidence_reuse import (
    PACKED,
    PACKED_AS_TEXT,
    SCRIPT,
    TEXT,
    UNKNOWN_NAME,
    VERSION,
    _answers,
    _evidence_for,
    _vector,
    _verdicts,
)
from pdp.schema import FLAG_EXTENSION_MISMATCH, PE_SECTION_WX, Family


INJECTION = 7
MALICIOUS = _vector(
    Family.PE, section_flags=PE_SECTION_WX, import_flags=INJECTION
)
MALICIOUS_AS_TEXT = _vector(
    Family.PE,
    FLAG_EXTENSION_MISMATCH,
    section_flags=PE_SECTION_WX,
    import_flags=INJECTION,
)
OTHER_MALICIOUS = _vector(
    Family.PE, section_flags=PE_SECTION_WX, import_flags=INJECTION, import_count=1
)
HARMLESS = _vector(Family.PE)
OTHER_VERSION = "1+ffffffffffff+0f9e8d7c6b5a"


def _compared(run_id=RUN, agent_id=None):
    """Rezultatele care au apărut, cu numărul lor."""
    with event_store.transaction() as connection:
        counts = evidence.count_comparisons(connection, run_id, agent_id)
    return {result: count for result, count in counts.items() if count}


def _confirmation(park, agent_id):    # noqa: F811
    """Cererea de confirmare primită de agent la heartbeat."""
    (request,) = park.heartbeat(agent_id)
    assert request.confirmation
    return request


# ── Când se cere ─────────────────────────────────────────────────────────────


def test_a_verdict_from_one_agent_is_checked_with_the_next_reporter(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    assert park.asked() is None

    event_id = park.reported("agent-2")

    assert park.asked() == ("agent-2", event_id)
    assert park.state() == CLOSED
    _confirmation(park, "agent-2")


def test_an_agent_that_already_reported_the_file_is_asked_at_once(park):    # noqa: F811
    """Raportarea lui a primit `inherit`; altă raportare poate nu mai vine."""
    park.reported("agent-1")
    (request,) = park.heartbeat("agent-1")
    event_id = park.reported("agent-2")

    _answers(park, request, MALICIOUS)

    assert park.asked() == ("agent-2", event_id)


def test_the_same_evidence_from_another_agent_ends_the_questions(park, caplog):    # noqa: F811
    first = _evidence_for(park, FILE, MALICIOUS)
    caplog.clear()
    park.reported("agent-2")
    stored = _verdicts()
    _answers(park, _confirmation(park, "agent-2"), MALICIOUS)

    for agent_id in ("agent-1", "agent-2", "agent-3"):
        park.reported(agent_id)

    assert park.asked() is None
    assert park.state() == CLOSED
    assert _verdicts() == stored
    assert [source for *_, source in stored] == [first.request_id]
    assert _compared() == {"confirmed": 1}
    # Verdictul s-a scris în jurnal o dată, la prima dovadă.
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_the_agent_that_gave_the_evidence_cannot_confirm_it(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)

    park.reported("agent-1")

    assert park.asked() is None
    assert park.state() == CLOSED
    assert _compared() == {}


def test_an_undecided_file_needs_no_second_evidence(park):    # noqa: F811
    _evidence_for(park, FILE, HARMLESS)

    park.reported("agent-2")

    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY


def test_only_one_confirmation_is_in_flight(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    second = park.reported("agent-2")
    _confirmation(park, "agent-2")

    park.reported("agent-3")
    park.reported("agent-1")

    assert park.asked() == ("agent-2", second)
    assert park.outcomes() == [("agent-1", "ok")]


# ── Când confirmarea nu vine ─────────────────────────────────────────────────


@pytest.mark.parametrize("how", ["fails", "refuses", "expires", "goes offline"])
def test_after_a_failure_another_agent_is_asked(park, how):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    third = park.seen("agent-3")
    park.reported("agent-2")
    request = _confirmation(park, "agent-2")

    if how == "fails":
        park.fails(request)
    elif how == "refuses":
        park.fails(request, "refused_policy")
    elif how == "expires":
        park.now += 5 * MINUTE
        park.review()
    else:
        park.offline.add("agent-2")
        park.review()

    assert park.asked() == ("agent-3", third)
    assert _confirmation(park, "agent-3")
    assert park.state() == CLOSED


@pytest.mark.parametrize("outcome", ["content_gone", "refused_policy"])
def test_without_anyone_else_the_verdict_stays(park, outcome):    # noqa: F811
    """Un eșec al confirmării nu spune nimic despre fișier."""
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")

    park.fails(_confirmation(park, "agent-2"), outcome)

    assert park.asked() is None
    assert park.state() == CLOSED


def test_an_agent_that_refused_is_not_asked_at_every_save(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    park.fails(_confirmation(park, "agent-2"), "refused_policy")

    park.reported("agent-2")
    assert park.asked() is None

    event_id = park.reported("agent-3")
    assert park.asked() == ("agent-3", event_id)


def test_a_confirmation_waits_for_an_offline_agent(park):    # noqa: F811
    """Verificarea de la fiecare heartbeat nu o închide și nu o redeschide."""
    _evidence_for(park, FILE, MALICIOUS)
    park.offline.add("agent-2")
    event_id = park.reported("agent-2")
    park.reported("agent-1")

    for _ in range(3):
        park.now += MINUTE
        park.review()

    assert park.asked() == ("agent-2", event_id)
    assert park.outcomes() == [("agent-1", "ok")]


def test_a_confirmation_is_not_asked_for_an_old_report(park):    # noqa: F811
    park.seen("agent-2")
    park.now += WEEK

    _evidence_for(park, FILE, MALICIOUS)

    assert park.asked() is None
    assert park.state() == CLOSED


# ── Dovezi care nu se potrivesc ──────────────────────────────────────────────


@pytest.mark.parametrize("vector", [HARMLESS, OTHER_MALICIOUS])
def test_contradictory_evidence_takes_the_verdict_back(park, caplog, vector):    # noqa: F811
    """Și când al doilea vector ar da tot malițios: unul dintre agenți greșește."""
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    request = _confirmation(park, "agent-2")
    caplog.clear()

    _answers(park, request, vector)

    assert park.state() == UNDECIDED_BY_POLICY
    assert _compared() == {"contradicted": 1}
    (record,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    for detail in ("agent-1", "agent-2", FILE.sha256):
        assert detail in record.getMessage()

    for agent_id in ("agent-1", "agent-2", "agent-3"):
        park.reported(agent_id)
    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY


@pytest.mark.parametrize("vector", [MALICIOUS, HARMLESS])
def test_another_extractor_neither_confirms_nor_contradicts(park, vector):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    third = park.seen("agent-3")

    _answers(park, _confirmation(park, "agent-2"), vector, OTHER_VERSION)
    assert park.asked() == ("agent-3", third)
    assert park.state() == CLOSED

    _answers(park, _confirmation(park, "agent-3"), MALICIOUS)
    park.reported("agent-4")
    assert park.asked() is None
    assert _compared() == {"not_comparable": 1, "confirmed": 1}


def test_an_agent_with_another_extractor_is_asked_once(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), MALICIOUS, OTHER_VERSION)

    park.reported("agent-2")

    assert park.asked() is None


# ── Un parc cu două versiuni de extractor ────────────────────────────────────


def _next_two_answer(park, vector):    # noqa: F811
    """Agenții 2 și 3 trimit aceeași dovadă, cu alt extractor decât primul."""
    for agent_id in ("agent-2", "agent-3"):
        park.reported(agent_id)
        _answers(park, _confirmation(park, agent_id), vector, OTHER_VERSION)


@pytest.mark.parametrize(
    "vector", [MALICIOUS, OTHER_MALICIOUS], ids=["același vector", "alt vector"]
)
def test_two_later_agents_confirm_the_verdict(park, vector):    # noqa: F811
    first = _evidence_for(park, FILE, MALICIOUS)
    stored = _verdicts()

    _next_two_answer(park, vector)

    assert _compared() == {"not_comparable": 1, "confirmed": 1}
    park.reported("agent-4")
    assert park.asked() is None
    assert park.state() == CLOSED
    assert _verdicts() == stored
    assert [source for *_, source in stored] == [first.request_id]


def test_two_agents_that_agree_outweigh_the_first(park, caplog):    # noqa: F811
    """Altfel, un agent cu o versiune inventată ar ține singur verdictul în viață."""
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-1", TEXT)
    assert park.state(TEXT) == CLOSED
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), HARMLESS, OTHER_VERSION)
    assert park.state() == park.state(TEXT) == CLOSED
    park.reported("agent-3")
    request = _confirmation(park, "agent-3")
    caplog.clear()

    _answers(park, request, HARMLESS, OTHER_VERSION)

    assert park.state() == park.state(TEXT) == UNDECIDED_BY_POLICY
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 2
    for message, content in zip(warnings, (FILE, TEXT)):
        for detail in ("withdrawn", "agent-2", FILE.sha256, content.extension_class):
            assert detail in message

    caplog.clear()
    for agent_id in ("agent-1", "agent-2", "agent-3", "agent-4"):
        park.reported(agent_id)
    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_two_agents_may_prove_what_the_first_did_not(park):    # noqa: F811
    contents = {"agent-1": TEXT, "agent-2": FILE, "agent-3": UNKNOWN_NAME}
    for agent_id, content in contents.items():
        park.reported(agent_id, content)
    (first,), (second,), (third,) = [park.heartbeat(agent_id) for agent_id in contents]

    _answers(park, first, HARMLESS)
    _answers(park, second, MALICIOUS, OTHER_VERSION)
    assert park.state() == UNDECIDED_BY_POLICY
    _answers(park, third, MALICIOUS, OTHER_VERSION)

    assert {park.state(content) for content in contents.values()} == {CLOSED}
    assert {source for *_, source in _verdicts()} == {second.request_id}


def test_one_agent_with_a_new_extractor_is_still_one_agent(park):    # noqa: F811
    """Aceeași mașină trimite dovada de două ori, sub două extensii."""
    park.reported("agent-1", TEXT)
    park.reported("agent-2", UNKNOWN_NAME)
    park.reported("agent-2", FILE)
    (first,) = park.heartbeat("agent-1")
    second, third = park.heartbeat("agent-2")

    _answers(park, first, MALICIOUS_AS_TEXT)
    for request in (second, third):
        _answers(park, request, MALICIOUS, OTHER_VERSION)

    assert _compared() == {"not_comparable": 2}
    event_id = park.reported("agent-3")
    assert park.asked() == ("agent-3", event_id)


# ── Aceiași octeți cu altă extensie ──────────────────────────────────────────


def test_a_confirmed_file_is_confirmed_under_every_extension(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), MALICIOUS)

    park.reported("agent-3", TEXT)

    assert park.asked(TEXT) is None
    assert park.state(TEXT) == CLOSED


def test_the_second_evidence_may_come_under_another_extension(park):    # noqa: F811
    """Ca .txt trece pragul; dovada a fost dată pentru .exe."""
    _evidence_for(park, FILE, PACKED)
    park.reported("agent-2", TEXT)
    assert park.state(TEXT) == CLOSED

    _answers(park, _confirmation(park, "agent-2"), PACKED_AS_TEXT)
    park.reported("agent-3", TEXT)

    assert park.asked(TEXT) is None
    assert _compared() == {"confirmed": 1}


def test_a_contradiction_takes_back_every_verdict_of_the_file(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-1", TEXT)
    assert park.state(TEXT) == CLOSED
    park.reported("agent-2")

    _answers(park, _confirmation(park, "agent-2"), HARMLESS)

    assert park.state() == park.state(TEXT) == UNDECIDED_BY_POLICY
    park.reported("agent-3", TEXT)
    assert park.asked(TEXT) is None


def test_two_agents_asked_together_can_contradict_each_other(park):    # noqa: F811
    park.reported("agent-1", FILE)
    park.reported("agent-2", TEXT)
    (first,), (second,) = park.heartbeat("agent-1"), park.heartbeat("agent-2")

    _answers(park, second, MALICIOUS)
    _answers(park, first, HARMLESS)

    assert park.state() == park.state(TEXT) == UNDECIDED_BY_POLICY
    assert _compared() == {"contradicted": 1}


def test_one_agent_with_two_extensions_is_still_one_agent(park):    # noqa: F811
    """O descărcare redenumită: ambele dovezi vin de la aceeași mașină."""
    park.reported("agent-1", UNKNOWN_NAME)
    park.reported("agent-1", FILE)
    first, second = park.heartbeat("agent-1")
    _answers(park, first, MALICIOUS)
    _answers(park, second, MALICIOUS)
    assert _compared() == {}

    event_id = park.reported("agent-2")
    assert park.asked() == ("agent-2", event_id)


def test_a_confirmation_no_longer_needed_is_withdrawn(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-1", UNKNOWN_NAME)
    park.reported("agent-2", FILE)
    park.reported("agent-3", UNKNOWN_NAME)
    assert park.asked(UNKNOWN_NAME) is not None

    _answers(park, _confirmation(park, "agent-2"), MALICIOUS)

    assert park.asked(UNKNOWN_NAME) is None
    assert park.outcomes(UNKNOWN_NAME) == [("agent-3", EVIDENCE_KNOWN)]
    assert park.heartbeat("agent-3") == []


def test_a_script_is_confirmed_only_under_its_own_extension(park):    # noqa: F811
    script = _vector(Family.SCRIPT, download_tokens=1, dynamic_exec_tokens=1)
    _evidence_for(park, SCRIPT, script)
    _evidence_for(park, TEXT, _vector(Family.OTHER), "agent-2")

    event_id = park.reported("agent-2", SCRIPT)

    assert park.asked(SCRIPT) == ("agent-2", event_id)
    assert _compared() == {}


def test_other_files_do_not_confirm_anything(park):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    other = Content("cd" * 32, "pe")

    _evidence_for(park, other, MALICIOUS, "agent-2")

    assert _compared() == {}
    event_id = park.reported("agent-2")
    assert park.asked() == ("agent-2", event_id)
    assert park.state(other) == CLOSED != REQUESTED


# ── Prin rute ────────────────────────────────────────────────────────────────


def _send_evidence(client, request, vector, agent_id):
    response = client.post(
        "/api/disclosures",
        json={
            "agent_id": agent_id,
            "request_id": request["request_id"],
            "outcome": "ok",
            "vector": _encoded(vector),
            "extractor_version": VERSION,
        },
    )
    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    ("vector", "result"), [(MALICIOUS, "confirmed"), (HARMLESS, "contradicted")]
)
def test_the_second_evidence_is_counted_in_its_run(client_park, vector, result):    # noqa: F811
    def compared(**params):
        response = client_park.get("/api/metrics/disclosure", params=params)
        assert response.status_code == 200, response.text
        return response.json()["requests"]["second_evidence"]

    nothing = {"confirmed": 0, "contradicted": 0, "not_comparable": 0}
    assert client_park.post("/api/runs/proba").status_code == 200
    _report(client_park, "a")
    (first,) = _requested(client_park)
    assert "confirmation" not in first or first["confirmation"] is False
    _send_evidence(client_park, first, MALICIOUS, "agent-1")
    assert compared() == nothing

    assert client_park.post("/api/runs/a-doua").status_code == 200
    _report(client_park, "a", "agent-2")
    (second,) = _requested(client_park, "agent-2")
    assert second["confirmation"] is True
    _send_evidence(client_park, second, vector, "agent-2")

    assert compared() == compared(run_id="a-doua") == nothing | {result: 1}
    assert compared(run_id="proba") == nothing
    assert compared(all_runs=True) == nothing | {result: 1}
    assert compared(agent_id="agent-1") == nothing
    assert compared(agent_id="agent-2") == nothing | {result: 1}
