import logging

import pytest

import app.services.measurement_run as measurement_run


def test_duplicate_client_event_id_is_idempotent(client, registered_agent_id):
    payload = {
        "agent_id": registered_agent_id,
        "event_type": "file_created",
        "file_path": "C:\\monitored\\test.exe",
        "client_event_id": "11111111-1111-4111-8111-111111111111",
    }

    first = client.post("/api/events", json=payload)
    second = client.post("/api/events", json=payload)  # retransmisie simulată

    assert first.status_code == 200
    assert second.status_code == 200
    # Același eveniment, nu unul nou:
    assert second.json()["event"]["event_id"] == first.json()["event"]["event_id"]

    events = client.get("/api/events").json()
    assert events["count"] == 1


def test_event_without_client_id_still_accepted(client, registered_agent_id):
    """Compatibilitate: evenimente vechi din spool, fără client_event_id."""
    payload = {"agent_id": registered_agent_id, "event_type": "agent_startup"}
    response = client.post("/api/events", json=payload)
    assert response.status_code == 200


# ── Același identificator, alt conținut ──────────────────────────────────────

def _trimite(client, agent_id, sha256, client_event_id="evt-refolosit"):
    payload = {
        "agent_id": agent_id,
        "event_type": "file_created",
        "file_path": "C:\\monitored\\test.exe",
        "client_event_id": client_event_id,
    }

    if sha256 is not None:
        payload.update(sha256=sha256, hash_status="ok", file_size=10)

    raspuns = client.post("/api/events", json=payload)
    assert raspuns.status_code == 200, raspuns.text
    return raspuns.json()["event"]


def _conflicte(client, **parametri):
    raspuns = client.get("/api/metrics/disclosure", params=parametri)
    assert raspuns.status_code == 200, raspuns.text
    return raspuns.json()["ingestion"]["client_event_id_conflicts"]


@pytest.mark.parametrize(
    "intai, apoi", [("a" * 64, "b" * 64), (None, "b" * 64), ("a" * 64, None)]
)
def test_a_known_id_with_another_hash_is_logged_and_counted(
    client, registered_agent_id, caplog, intai, apoi
):
    """
    Agentul generează identificatorul odată cu hash-ul, deci perechea nu se poate
    schimba la o retransmisie: e un agent stricat sau unul care minte. Evenimentul
    păstrat rămâne primul, dar sosirea nu mai trece fără urmă.
    """
    prima = _trimite(client, registered_agent_id, intai)

    with caplog.at_level(logging.WARNING):
        a_doua = _trimite(client, registered_agent_id, apoi)

    assert a_doua == prima
    assert client.get("/api/events").json()["count"] == 1
    assert _conflicte(client) == 1

    (linie,) = [r for r in caplog.records if "different sha256" in r.message]
    assert linie.levelno == logging.WARNING
    assert "evt-refolosit" in linie.message
    assert repr(apoi) in linie.message


def test_a_true_retransmission_is_not_a_conflict(client, registered_agent_id, caplog):
    """Nici când hash-ul e scris cu litere mari: e același conținut."""
    with caplog.at_level(logging.WARNING):
        _trimite(client, registered_agent_id, "a" * 64)
        _trimite(client, registered_agent_id, "a" * 64)
        _trimite(client, registered_agent_id, "A" * 64)
        _trimite(client, registered_agent_id, None, "evt-fara-hash")
        _trimite(client, registered_agent_id, None, "evt-fara-hash")

    assert _conflicte(client) == 0
    assert "different sha256" not in caplog.text


def test_a_conflict_belongs_to_the_run_it_arrived_in(client, registered_agent_id):
    """Evenimentul păstrat e al primei rulări; sosirea mincinoasă, al celei de acum."""
    prima = measurement_run.current_run_id()
    _trimite(client, registered_agent_id, "a" * 64)

    measurement_run.start_run("rularea-a-doua")
    _trimite(client, registered_agent_id, "b" * 64)

    assert _conflicte(client) == 1
    assert _conflicte(client, run_id=prima) == 0
    assert _conflicte(client, all_runs=True) == 1


def test_an_id_cannot_forge_a_log_line(client, registered_agent_id, caplog):
    """Identificatorul vine de la agent, deci ajunge în jurnal cu `%r`."""
    fals = "evt\nERROR linie fabricata"
    _trimite(client, registered_agent_id, "a" * 64, fals)

    with caplog.at_level(logging.WARNING):
        _trimite(client, registered_agent_id, "b" * 64, fals)

    (linie,) = [r for r in caplog.records if "different sha256" in r.message]
    assert "\n" not in linie.message
