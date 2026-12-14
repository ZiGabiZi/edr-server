"""
Declarația rulării numără exact evenimentele pe care s-a calculat răspunsul.
===========================================================================

Defectul pe care îl prind testele de aici:
    Rutele de citire luau lista evenimentelor la început, iar blocul `run`, cu
    `events_in_scope`, îl construiau la sfârșit, dintr-un COUNT(*) separat.
    Între cele două citiri nu exista o tranzacție comună. Un eveniment ingerat
    între ele intra în declarație, dar nu și în cifre: `/api/metrics/disclosure`
    declara două evenimente și calcula metrica pe unul singur. Blocul `run`
    există ca o cifră să poarte corpusul pe care îl descrie (METRICS.md §8), iar
    raportul arăta complet, fără niciun semn.

Cum se provoacă sosirea concurentă:
    Citirea listei e înlocuită cu una care citește lista reală și abia apoi
    ingeră un eveniment nou, printr-o cerere adevărată, pe alt fir. Așa,
    evenimentul nou e în bază, dar nu și în lista pe care o folosește ruta.
"""

import threading

import pytest

import app.routes.agents as agents_route
import app.routes.events as events_route
import app.services.event_service as event_service


def _ingest(client, agent_id: str, n: int) -> None:
    payload = {
        "agent_id": agent_id,
        "event_type": "file_created",
        "file_path": f"C:\\monitored\\f{n}.bin",
        "sha256": f"{n:x}".rjust(64, "a"),
        "hash_status": "ok",
        "file_size": 1000,
        "client_event_id": f"evt-{n}",
    }
    response = client.post("/api/events", json=payload)
    assert response.status_code == 200, response.text


def _ingest_after_reading(monkeypatch, module, name, client, agent_id):
    """Lista se citește întâi; un eveniment nou sosește imediat după."""
    original = getattr(module, name)

    def read_then_ingest(*args, **kwargs):
        events = original(*args, **kwargs)
        arrival = threading.Thread(target=_ingest, args=(client, agent_id, 2))
        arrival.start()
        arrival.join()
        return events

    monkeypatch.setattr(module, name, read_then_ingest)


@pytest.mark.parametrize("all_runs", [False, True])
def test_the_disclosure_report_declares_the_events_it_measured(
    client, registered_agent_id, monkeypatch, all_runs
):
    _ingest(client, registered_agent_id, 1)
    name = "get_events_of_all_runs" if all_runs else "get_all_events"
    _ingest_after_reading(monkeypatch, event_service, name, client, registered_agent_id)

    body = client.get(
        "/api/metrics/disclosure", params={"all_runs": "true"} if all_runs else {}
    ).json()

    measured = body["always_upload"]["file_events_with_size"]
    assert measured == 1
    assert body["run"]["events_in_scope"] == measured
    if all_runs:
        assert sum(item["events"] for item in body["run"]["runs_covered"]) == measured


def test_the_event_listing_declares_the_events_it_read(
    client, registered_agent_id, monkeypatch
):
    _ingest(client, registered_agent_id, 1)
    _ingest_after_reading(
        monkeypatch, events_route, "get_all_events", client, registered_agent_id
    )

    body = client.get("/api/events").json()

    assert body["count"] == 1
    assert body["run"]["events_in_scope"] == 1


def test_the_monitoring_view_declares_the_events_it_read(
    client, registered_agent_id, monkeypatch
):
    _ingest(client, registered_agent_id, 1)
    _ingest_after_reading(
        monkeypatch, agents_route, "get_all_events", client, registered_agent_id
    )

    body = client.get("/api/agents/monitoring").json()

    assert body["run"]["events_in_scope"] == 1
