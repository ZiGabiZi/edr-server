"""
Închiderea la T0 printr-un verdict: pentru cine, când se scrie și ce nu schimbă.

O închidere greșită nu dă nicio eroare. Un verdict luat de la un singur agent ar
închide fișierul pe toate mașinile, iar o decizie a benzii schimbată ar muta cifrele.
"""

from uuid import uuid4

import pytest

import app.services.content_state as content_state
import app.services.event_store as event_store
import app.services.reputation_disposition as disposition
from app.analysis.extension_class import extension_class
from app.services.disclosure_requests import Content
from app.services.uncertainty_band import DECISIONS
from app.tests.test_confirmation import (
    HARMLESS,
    MALICIOUS,
    OTHER_VERSION,
    _confirmation,
    _send_evidence,
)
from app.tests.test_content_state import FILE, park    # noqa: F401
from app.tests.test_disclosure_delivery import park as client_park    # noqa: F401
from app.tests.test_disclosure_delivery import (
    _register,
    _report,
    _requested,
    _send_event,
    _sha,
)
from app.tests.test_evidence_reuse import (
    PACKED,
    SCRIPT,
    TEXT,
    _answers,
    _evidence_for,
    _vector,
)
from pdp.schema import Family


AGENTS = ("agent-1", "agent-2", "agent-3")


@pytest.fixture
def server(client_park):    # noqa: F811
    _register(client_park, "agent-3")
    return client_park


def _closed_for(park, content=FILE):    # noqa: F811
    """Agenții pentru care verdictul închide fișierul, cu cererea din care vine."""
    found = {
        agent_id: park._run(content_state.closing_request, content, agent_id)
        for agent_id in AGENTS
    }
    return {agent_id: source for agent_id, source in found.items() if source}


# ── Pentru cine e valabil verdictul ──────────────────────────────────────────


def test_a_file_without_a_verdict_is_closed_for_nobody(park):    # noqa: F811
    assert _closed_for(park) == {}
    park.reported("agent-1")
    assert _closed_for(park) == {}
    (request,) = park.heartbeat("agent-1")
    park.fails(request)
    assert _closed_for(park) == {}


def test_an_undecided_file_is_not_closed(park):    # noqa: F811
    """Dovada a venit, dar nu a dovedit nimic."""
    _evidence_for(park, FILE, HARMLESS)

    assert _closed_for(park) == {}


def test_the_verdict_first_closes_only_for_the_agent_behind_it(park):    # noqa: F811
    request = _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")

    assert _closed_for(park) == {"agent-1": request.request_id}


def test_a_confirmed_verdict_closes_for_everyone(park):    # noqa: F811
    first = _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), MALICIOUS)

    assert _closed_for(park) == dict.fromkeys(AGENTS, first.request_id)


def test_a_failed_confirmation_does_not_extend_the_verdict(park):    # noqa: F811
    first = _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    park.fails(_confirmation(park, "agent-2"))

    assert _closed_for(park) == {"agent-1": first.request_id}


def test_another_extractor_does_not_extend_the_verdict(park):    # noqa: F811
    first = _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), MALICIOUS, OTHER_VERSION)

    assert _closed_for(park) == {"agent-1": first.request_id}


@pytest.mark.parametrize(
    "vector", [MALICIOUS, HARMLESS], ids=["malițios", "nedecis"]
)
def test_two_agents_with_another_extractor_decide_together(park, vector):    # noqa: F811
    """Sursa rămâne cererea din tabelul verdictelor, nu dovada care l-a confirmat."""
    first = _evidence_for(park, FILE, MALICIOUS)
    for agent_id in ("agent-2", "agent-3"):
        park.reported(agent_id)
        _answers(park, _confirmation(park, agent_id), vector, OTHER_VERSION)

    expected = dict.fromkeys(AGENTS, first.request_id) if vector == MALICIOUS else {}
    assert _closed_for(park) == expected


def test_the_source_is_the_latest_verdict(park):    # noqa: F811
    """Un motor nou adaugă alt rând, lângă cel vechi."""
    request = _evidence_for(park, FILE, MALICIOUS)
    with event_store.transaction() as connection:
        for engine, source, day in (("0", "veche", "2020"), ("99", "nouă", "2099")):
            connection.execute(
                "INSERT INTO verdicts SELECT sha256, extension_class, ?, ruleset, tier,"
                " verdict, score, indicators, ?, ? FROM verdicts WHERE request_id = ?",
                (engine, source, f"{day}-01-01T00:00:00+00:00", request.request_id),
            )

    assert _closed_for(park) == {"agent-1": "nouă"}


def test_a_contradicted_verdict_closes_for_nobody(park):    # noqa: F811
    """Nici pentru agentul care a dat prima dovadă: poate că el greșește."""
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), HARMLESS)

    assert _closed_for(park) == {}


def test_the_agent_behind_the_verdict_may_have_used_another_extension(park):    # noqa: F811
    """Ca .exe rămâne nedecis; ca .txt, aceeași dovadă trece pragul."""
    request = _evidence_for(park, FILE, PACKED)
    park.reported("agent-1", TEXT)

    assert _closed_for(park) == {}
    assert _closed_for(park, TEXT) == {"agent-1": request.request_id}


def test_a_script_is_closed_only_under_its_own_extension(park):    # noqa: F811
    script = _vector(Family.SCRIPT, download_tokens=1, dynamic_exec_tokens=1)
    request = _evidence_for(park, SCRIPT, script)
    park.reported("agent-1", TEXT)

    assert _closed_for(park, SCRIPT) == {"agent-1": request.request_id}
    assert _closed_for(park, TEXT) == {}


def test_each_extension_keeps_its_own_source(park):    # noqa: F811
    """Un script se măsoară din nou sub fiecare extensie, deci are două dovezi."""
    script = _vector(Family.SCRIPT, download_tokens=1, dynamic_exec_tokens=1)
    batch = Content(FILE.sha256, extension_class("bat"))
    first = _evidence_for(park, SCRIPT, script)
    second = _evidence_for(park, batch, script)

    assert _closed_for(park, SCRIPT) == {"agent-1": first.request_id}
    assert _closed_for(park, batch) == {"agent-1": second.request_id}


def test_the_verdict_says_nothing_about_other_files(park):    # noqa: F811
    other = Content("cd" * 32, "pe")
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-1", other)

    assert _closed_for(park, other) == {}


def test_evidence_that_cannot_be_read_any_more_closes_nothing(park):    # noqa: F811
    request = _evidence_for(park, FILE, MALICIOUS)
    with event_store.transaction() as connection:
        connection.execute(
            "UPDATE t1_evidence SET vector = ? WHERE request_id = ?",
            (b"\x00" + MALICIOUS[1:], request.request_id),
        )

    assert _closed_for(park) == {}


# ── Ce se scrie la sosire, prin rute ─────────────────────────────────────────


def _band(client, **params):
    response = client.get("/api/metrics/disclosure", params=params)
    assert response.status_code == 200, response.text
    return response.json()["band"]


def _closed(client, **params):
    """Deciziile benzii pentru evenimentele închise de un verdict, fără zerouri."""
    counts = _band(client, **params)["closed_by_verdict"]
    assert set(DECISIONS) <= set(counts)
    return {decision: count for decision, count in counts.items() if count}


def _judged(client):
    """agent-1 raportează un fișier și trimite dovada lui."""
    _report(client, "a")
    (request,) = _requested(client)
    _send_evidence(client, request, MALICIOUS, "agent-1")


def _confirmed(client):
    _judged(client)
    _report(client, "a", "agent-2")
    (request,) = _requested(client, "agent-2")
    _send_evidence(client, request, MALICIOUS, "agent-2")


def test_only_reports_after_the_verdict_are_closed(server):
    _judged(server)
    assert _closed(server) == {}

    _report(server, "a", "agent-2")
    assert _closed(server) == {}

    _report(server, "a")
    assert _closed(server) == {"inherit": 1}


def test_after_the_confirmation_every_machine_closes_the_file(server):
    """Raportarea lui agent-2 de dinaintea confirmării rămâne neînchisă."""
    _confirmed(server)
    assert _closed(server) == {}

    for agent_id in AGENTS:
        _report(server, "a", agent_id)

    assert _closed(server) == {"inherit": 3}


def test_a_later_contradiction_keeps_what_was_written(server):
    _judged(server)
    _report(server, "a")
    _report(server, "a", "agent-2")
    (request,) = _requested(server, "agent-2")
    _send_evidence(server, request, HARMLESS, "agent-2")

    for agent_id in AGENTS:
        _report(server, "a", agent_id)

    assert _closed(server) == {"inherit": 1}


@pytest.mark.parametrize(
    ("answer", "decision"),
    [
        (disposition.UNKNOWN, "inherit"),
        (disposition.KNOWN_SOFTWARE, "close_known"),
        (disposition.KNOWN_MALICIOUS, "close_threat"),
        (disposition.BOTH_AXES, "close_threat"),
        (disposition.REPUTATION_UNAVAILABLE, "hold"),
    ],
)
def test_the_band_decides_as_before(server, monkeypatch, answer, decision):
    """Verdictul se verifică la orice decizie, iar decizia se scrie neschimbată."""
    _confirmed(server)
    before = _band(server)["stored_decisions"]["t0-min-1"]
    monkeypatch.setattr(
        disposition, "for_event", lambda sha256, run_id: {"disposition": answer}
    )

    _report(server, "a", "agent-3")

    band = _band(server)
    assert _closed(server) == {decision: 1}
    assert band["stored_decisions"]["t0-min-1"] == before | {
        decision: before.get(decision, 0) + 1
    }
    assert band["stored_mismatches"] == 0
    assert band["events_with_band"] == band["events_with_hash"] == 3


def test_a_disposition_the_band_does_not_know(server, monkeypatch):
    _confirmed(server)
    monkeypatch.setattr(
        disposition, "for_event", lambda sha256, run_id: {"disposition": "altceva"}
    )

    _report(server, "a", "agent-3")

    assert _closed(server) == {"without_band": 1}
    assert _band(server)["hashed_events_without_band"] == 1


def test_a_retransmission_is_not_another_closure(server):
    """Nici a unui eveniment sosit înaintea verdictului."""
    before = _report(server, "a")
    (request,) = _requested(server)
    _send_evidence(server, request, MALICIOUS, "agent-1")
    after = _report(server, "a")

    for event_id in (before, after, after):
        _send_event(server, event_id)

    assert _closed(server) == {"inherit": 1}


def test_a_closure_belongs_to_the_run_of_its_event(server):
    assert server.post("/api/runs/proba").status_code == 200
    _judged(server)
    _report(server, "a")
    assert server.post("/api/runs/a-doua").status_code == 200
    assert _closed(server) == {}

    for _ in range(2):
        _report(server, "a")

    assert _closed(server) == _closed(server, run_id="a-doua")
    assert _closed(server, run_id="a-doua") == {"inherit": 2}
    assert _closed(server, run_id="proba") == {"inherit": 1}
    assert _closed(server, all_runs=True) == {"inherit": 3}


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"client_event_id": None}, {"inherit": 1}),
        ({"file_path": None}, {}),
        ({"file_path": ""}, {}),
        # Fără extensie e altă clasă, iar dovada pe care o are serverul ajunge.
        ({"file_path": "C:\\EDR_Test\\a"}, {"inherit": 1}),
        ({"sha256": _sha("b")}, {}),
        ({"sha256": _sha("a").upper()}, {"inherit": 1}),
        ({"sha256": None, "hash_status": "unreadable"}, {}),
    ],
)
def test_incomplete_or_unusual_events(server, fields, expected):
    _judged(server)
    event = {
        "agent_id": "agent-1",
        "event_type": "file_created",
        "client_event_id": str(uuid4()),
        "file_path": "C:\\EDR_Test\\a.exe",
        "sha256": _sha("a"),
        "hash_status": "ok",
        "file_size": 2048,
    }

    response = server.post("/api/events", json=event | fields)

    assert response.status_code == 200, response.text
    assert _closed(server) == expected


def test_the_source_of_the_verdict_is_kept(server):
    _confirmed(server)
    _report(server, "a", "agent-3")

    with event_store.transaction() as connection:
        rows = connection.execute(
            "SELECT verdict, agent_id FROM event_close_verdict"
            " JOIN verdicts USING (request_id) JOIN disclosure_requests USING (request_id)"
        ).fetchall()

    assert rows == [("malițios", "agent-1")]


# ── Același fișier, cu altă extensie, pe care banda nu îl trimite la analiză ───


NOT_ANALYSED = [
    (disposition.KNOWN_SOFTWARE, "close_known"),
    (disposition.KNOWN_MALICIOUS, "close_threat"),
    (disposition.BOTH_AXES, "close_threat"),
    (disposition.REPUTATION_UNAVAILABLE, "hold"),
]


def _answers_now(monkeypatch, answer):
    """De acum, depozitul de reputație dă același răspuns pentru orice fișier."""
    monkeypatch.setattr(
        disposition, "for_event", lambda sha256, run_id: {"disposition": answer}
    )


def _renamed(client, agent_id, extension="txt"):
    """Agentul raportează fișierul „a” cu altă extensie."""
    response = client.post(
        "/api/events",
        json={
            "agent_id": agent_id,
            "event_type": "file_created",
            "client_event_id": str(uuid4()),
            "file_path": f"C:\\EDR_Test\\a.{extension}",
            "sha256": _sha("a"),
            "hash_status": "ok",
            "file_size": 2048,
        },
    )
    assert response.status_code == 200, response.text


def _open_requests():
    with event_store.transaction() as connection:
        return connection.execute(
            "SELECT extension_class, agent_id FROM disclosure_requests"
            " WHERE closed_at IS NULL"
        ).fetchall()


@pytest.mark.parametrize(("answer", "decision"), NOT_ANALYSED)
def test_a_renamed_file_is_closed_whatever_the_band_decides(
    server, monkeypatch, answer, decision
):
    _confirmed(server)
    before = _band(server)["stored_decisions"]["t0-min-1"]
    _answers_now(monkeypatch, answer)

    _renamed(server, "agent-3")

    assert _closed(server) == {decision: 1}
    assert _band(server)["stored_decisions"]["t0-min-1"] == before | {
        decision: before.get(decision, 0) + 1
    }
    assert _open_requests() == []


@pytest.mark.parametrize(("answer", "decision"), NOT_ANALYSED)
def test_a_renamed_file_is_first_closed_only_for_the_agent_behind_the_verdict(
    server, monkeypatch, answer, decision
):
    """Nici confirmarea nu se cere: banda n-a trimis fișierul la analiză."""
    _judged(server)
    _answers_now(monkeypatch, answer)

    _renamed(server, "agent-3")
    assert _closed(server) == {}

    _renamed(server, "agent-1")
    assert _closed(server) == {decision: 1}
    assert _open_requests() == []


def test_the_confirmation_is_asked_once_the_band_sends_the_file_to_analysis(
    server, monkeypatch
):
    _judged(server)
    _answers_now(monkeypatch, disposition.REPUTATION_UNAVAILABLE)
    _renamed(server, "agent-1")
    _answers_now(monkeypatch, disposition.UNKNOWN)

    _renamed(server, "agent-3")

    assert _open_requests() == [(TEXT.extension_class, "agent-3")]
