"""
Conținuturile sosite cât depozitul de reputație nu răspundea.

Un fișier văzut o singură dată nu mai trimite alt eveniment. Dacă nimeni nu-l reia,
rămâne nedecis pentru totdeauna, fără nicio eroare.
"""

import logging
from datetime import datetime, timedelta, timezone

import pytest

import app.services.content_state as content_state
import app.services.event_store as event_store
import app.services.held_contents as held_contents
import app.services.measurement_run as measurement_run
import app.services.reputation_disposition as reputation_disposition
import app.services.reputation_store as reputation_store
from app.services.disclosure_requests import Content
from app.tests.test_disclosure_delivery import (
    _heartbeat,
    _register,
    _requested,
    _rows,
)
from app.tests.test_uncertainty_band import (
    AMBELE,
    MALICIOS,
    NECUNOSCUT,
    SOFTWARE,
    instantaneu,
)


__all__ = ["instantaneu"]


class Outage:
    """Depozitul de reputație, oprit și pornit prin calea instantaneului."""

    def __init__(self, monkeypatch, snapshot, missing):
        self._monkeypatch = monkeypatch
        self._snapshot = snapshot
        self._missing = missing

    def begin(self):
        self._use(self._missing)

    def end(self):
        self._use(self._snapshot)

    def _use(self, path):
        self._monkeypatch.setenv(reputation_store.SNAPSHOT_PATH_ENV, str(path))
        reputation_store.close()


@pytest.fixture
def outage(client, instantaneu, monkeypatch, tmp_path):
    """Doi agenți porniți și un depozit care încă nu răspunde."""
    for agent_id in ("agent-1", "agent-2"):
        _register(client, agent_id)
    outage = Outage(monkeypatch, instantaneu, tmp_path / "lipsa.db")
    outage.begin()
    return outage


def _report(client, digest, event_id, agent_id="agent-1", name="a.exe"):
    response = client.post(
        "/api/events",
        json={
            "agent_id": agent_id,
            "event_type": "file_created",
            "client_event_id": event_id,
            "file_path": f"C:\\EDR_Test\\{name}",
            "sha256": digest.hex(),
            "hash_status": "ok",
            "file_size": 2048,
        },
    )
    assert response.status_code == 200, response.text


def _asked():
    return _rows(
        "SELECT agent_id, client_event_id FROM disclosure_requests ORDER BY rowid"
    )


def _held(client):
    """Câte conținuturi așteaptă și ce s-a aflat despre celelalte."""
    held = client.get("/api/metrics/disclosure").json()["band"]["held_contents"]
    # Și cele cu zero: un rând lipsă nu spune zero.
    assert set(held["released"]) == {
        "known_malicious",
        "known_software",
        "both_axes",
        "unknown",
    }
    released = {name: count for name, count in held["released"].items() if count}
    return held["waiting"], released


def test_a_file_seen_once_is_analysed_when_the_store_answers(client, outage):
    _report(client, NECUNOSCUT, "ev-1")
    assert _requested(client) == []
    assert _held(client) == (1, {})

    outage.end()

    # Primul heartbeat îl reia după ce răspunsul a plecat; al doilea aduce cererea.
    assert _requested(client) == []
    (request,) = _requested(client)

    assert request["client_event_id"] == "ev-1"
    assert _held(client) == (0, {"unknown": 1})
    # Decizia de la sosire nu se rescrie.
    assert _rows("SELECT decision FROM event_band") == [("hold",)]


@pytest.mark.parametrize(
    "digest, disposition",
    [
        (MALICIOS, "known_malicious"),
        (AMBELE, "both_axes"),
        (SOFTWARE, "known_software"),
    ],
)
def test_a_known_file_is_only_remembered(client, outage, digest, disposition):
    """Reputația îl închide, deci nu costă nicio cerere, dar se vede ce era."""
    _report(client, digest, "ev-1")
    outage.end()
    _heartbeat(client)
    assert _held(client) == (0, {disposition: 1})

    _report(client, digest, "ev-2")
    assert _asked() == []


def test_while_the_store_is_silent_nothing_changes(client, outage, caplog):
    _report(client, NECUNOSCUT, "ev-1")
    caplog.clear()

    with caplog.at_level(logging.INFO):
        _heartbeat(client)
        _heartbeat(client)

    assert _held(client) == (1, {})
    # Altfel jurnalul ar primi o linie la fiecare heartbeat, cât ține pana.
    assert "held" not in caplog.text
    assert "Reputation" not in caplog.text


def test_a_new_report_does_not_wait_for_the_heartbeat(client, outage):
    """După un hold, raportarea următoare deschide ea prima cerere."""
    _report(client, NECUNOSCUT, "ev-1")
    outage.end()
    _report(client, NECUNOSCUT, "ev-2")
    assert _asked() == [("agent-1", "ev-2")]

    _report(client, NECUNOSCUT, "ev-3", "agent-2")
    _heartbeat(client)

    # O singură cerere, oricâte vederi și oricâte reluări.
    assert _asked() == [("agent-1", "ev-2")]
    assert _held(client) == (0, {"unknown": 1})


def test_each_extension_class_is_released(client, outage):
    _report(client, NECUNOSCUT, "ev-1", name="a.exe")
    _report(client, NECUNOSCUT, "ev-2", name="a.ps1")
    outage.end()
    _heartbeat(client)

    assert _held(client) == (0, {"unknown": 2})
    assert _asked() == [("agent-1", "ev-1"), ("agent-1", "ev-2")]


def test_after_a_refusal_only_an_agent_not_asked_yet_reopens_the_analysis(
    client, outage
):
    outage.end()
    _report(client, NECUNOSCUT, "ev-1")
    (request,) = _requested(client)
    response = client.post(
        "/api/disclosures",
        json={
            "agent_id": "agent-1",
            "request_id": request["request_id"],
            "outcome": "refused_policy",
        },
    )
    assert response.status_code == 200, response.text

    outage.begin()
    _report(client, NECUNOSCUT, "ev-2")
    outage.end()
    _heartbeat(client)
    assert _asked() == [("agent-1", "ev-1")]

    # Cel care a refuzat îl raportează ultimul; celălalt redeschide totuși analiza.
    outage.begin()
    _report(client, NECUNOSCUT, "ev-3", "agent-2")
    _report(client, NECUNOSCUT, "ev-4")
    outage.end()
    _heartbeat(client)
    assert len(_asked()) == 2


def test_a_second_outage_holds_the_file_again(client, outage):
    _report(client, SOFTWARE, "ev-1")
    outage.end()
    _heartbeat(client)
    assert _held(client) == (0, {"known_software": 1})

    outage.begin()
    _report(client, SOFTWARE, "ev-2")
    assert _held(client) == (1, {})

    outage.end()
    _heartbeat(client)
    assert _held(client) == (0, {"known_software": 1})


def test_the_wait_starts_with_the_first_report_of_the_outage(client):
    content = Content(NECUNOSCUT.hex(), "pe")
    now = datetime.now(timezone.utc)

    def held_at():
        ((moment,),) = _rows("SELECT held_at FROM held_contents")
        return moment

    def hold(minutes):
        with event_store.transaction() as connection:
            held_contents.hold(connection, content, now + timedelta(minutes=minutes))
        return held_at()

    first = hold(0)
    assert hold(1) == first

    with event_store.transaction() as connection:
        connection.execute(
            "UPDATE held_contents SET disposition = 'unknown', released_at = held_at"
        )
    assert hold(2) > first


def test_a_long_outage_is_released_in_parts(client, outage, monkeypatch):
    """Cele mai vechi întâi, câte încap la un heartbeat."""
    monkeypatch.setattr(held_contents, "_AT_ONCE", 2)
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        for minutes, digest in enumerate((MALICIOS, SOFTWARE, NECUNOSCUT)):
            content = Content(digest.hex(), "pe")
            held_contents.hold(connection, content, now - timedelta(minutes=minutes))
    outage.end()

    _heartbeat(client)
    assert _held(client) == (1, {"unknown": 1, "known_software": 1})

    _heartbeat(client)
    assert _held(client) == (
        0,
        {"unknown": 1, "known_software": 1, "known_malicious": 1},
    )


def test_what_was_learned_before_the_store_stops_is_kept(client, outage, monkeypatch):
    _report(client, SOFTWARE, "ev-1")
    _report(client, NECUNOSCUT, "ev-2")
    outage.end()
    answers = iter(["known_software", None])
    monkeypatch.setattr(
        reputation_disposition, "for_held_content", lambda *_: next(answers)
    )

    _heartbeat(client)

    assert _held(client) == (1, {"known_software": 1})


def test_a_failure_leaves_the_file_for_the_next_heartbeat(
    client, outage, monkeypatch, caplog
):
    """Nici dispoziția nu rămâne scrisă: altfel cererea nu s-ar mai deschide."""
    _report(client, NECUNOSCUT, "ev-1")
    outage.end()

    def broken(*_):
        raise event_store.EventStoreError("baza e blocată")

    with monkeypatch.context() as broken_store:
        broken_store.setattr(content_state, "request_evidence", broken)
        assert _heartbeat(client)["status"] == "ok"

    assert "Could not release the held contents" in caplog.text
    assert _held(client) == (1, {})

    _heartbeat(client)
    assert _asked() == [("agent-1", "ev-1")]


def test_only_one_heartbeat_at_a_time_releases(client, outage):
    _report(client, NECUNOSCUT, "ev-1")
    outage.end()

    with held_contents._releasing:
        _heartbeat(client)
        assert _held(client) == (1, {})

    _heartbeat(client)
    assert _held(client) == (0, {"unknown": 1})


def test_the_run_declares_the_snapshot_that_answered(client, outage):
    """Rularea l-a folosit, chiar dacă niciun eveniment al ei n-a primit răspuns."""
    _report(client, NECUNOSCUT, "ev-1")
    run_id = measurement_run.current_run_id()
    assert event_store.run_snapshots(run_id) == []

    outage.end()
    _heartbeat(client)

    assert len(event_store.run_snapshots(run_id)) == 1


def test_an_event_that_could_not_be_saved_holds_nothing(client, outage):
    """Conținutul și evenimentul lui se scriu împreună sau deloc."""
    with event_store.transaction() as connection:
        connection.execute(
            "CREATE TEMP TRIGGER pana BEFORE INSERT ON main.event_band"
            " BEGIN SELECT RAISE(ABORT, 'pana simulata'); END"
        )

    with pytest.raises(event_store.EventStoreError, match="pana simulata"):
        _report(client, NECUNOSCUT, "ev-1")

    assert _held(client) == (0, {})
