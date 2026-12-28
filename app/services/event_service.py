"""
Traducerea unui eveniment de pe fir în forma stocată.

Depozitul propriu-zis stă în app/services/event_store.py. Separarea e aceeași
ca între agent și coada lui persistentă: aici e forma evenimentului și regula
de vizibilitate, acolo sunt schema, constrângerile și conexiunea. Un modul care
ar face amândouă ar fi imposibil de citit fără să deschizi SQLite.
"""

import sqlite3
from datetime import datetime, timezone
from functools import partial
from threading import Lock
from typing import Any, Dict, List, Optional, Set, Tuple

from app.analysis.extension_class import extension_class
from app.schemas.event import EventCreateRequest
from app.services import (
    content_state,
    event_store,
    held_contents,
    measurement_run,
    prevalence,
    reputation_disposition,
    uncertainty_band,
)
from app.services.agent_service import is_offline
from app.services.disclosure_requests import Content
from pdp import extension_from_path


# Rulările pentru care ACEST proces a primit evenimente.
# ======================================================
#
# De ce e nevoie de mulțimea asta, și de ce e per proces:
#     Contabilizarea de fir (`wire_accounting`) numără octeți de la pornirea
#     procesului încoace, fără să știe nimic despre rulări. Numărătorul MĂSURAT
#     al metricii vine de acolo. Dacă cineva cere metrica unei rulări vechi,
#     cifra măsurată n-are nicio legătură cu ea — dar publicată alături, ar
#     purta autoritatea unei măsurători.
#
#     Măsurătoarea descrie o singură rulare doar dacă procesul n-a primit
#     evenimente sau dovezi în nicio alta. Tipic la o măsurătoare adevărată: pornești
#     serverul, numești rularea, apoi trimiți corpusul — rularea generată de la
#     pornire rămâne goală și nu strică nimic.
#
#     Mulțimea trăiește în memorie DELIBERAT: întrebarea la care răspunde e
#     despre procesul curent, nu despre istoric. Persistată, ar spune altceva
#     decât o întreabă cineva.
_runs_observed_lock = Lock()
_runs_observed: Set[str] = set()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def note_run_observed(run_id: str) -> None:
    """Procesul a primit, în rularea aceasta, octeți care intră în divulgare."""
    with _runs_observed_lock:
        _runs_observed.add(run_id)


def runs_observed_this_process() -> Set[str]:
    """Rulările în care acest proces a primit cel puțin un eveniment sau o dovadă."""
    with _runs_observed_lock:
        return set(_runs_observed)


def find_event_by_client_id(client_event_id: str) -> Optional[dict]:
    return event_store.event_by_client_id(client_event_id)


def create_event(event: EventCreateRequest, body_bytes: Optional[int] = None) -> dict:
    """
    Înregistrează un eveniment primit de la un agent.

    `body_bytes` e plicul de pe fir, adică corpul cererii care a adus
    evenimentul, citit de rută din `Content-Length`. Lipsește pentru
    evenimentele create de server (`agent_restart`, schimbarea supravegherii):
    ele n-au traversat rețeaua, deci n-au plic de pe fir.

    Eticheta rulării se citește AICI, la ingestie, nu la interogarea metricii.
    Un eveniment aparține experimentului în care a sosit; dacă eticheta s-ar
    aplica la citire, toate evenimentele din depozit ar migra spre rularea
    curentă la fiecare schimbare de etichetă, iar experimentele vechi s-ar goli
    pe măsură ce se fac altele noi.

    Un duplicat după `client_event_id` PĂSTREAZĂ rularea primei sosiri și nu
    primește eticheta curentă. Retransmisia e a aceluiași eveniment (§1.3, coada
    e at-least-once), deci o rulare deschisă între cele două plecări n-a
    observat nimic nou — a doua sosire n-are ce adăuga în ea. Garanția nu mai
    stă într-un dicționar de memorie, ci în constrângerea UNIQUE din depozit:
    vezi event_store.py pentru de ce diferența contează odată cu discul.

    `event_id` vine tot din depozit. Contorul de proces de dinainte repornea de
    la 1 la fiecare pornire a serverului, deci ar fi produs coliziuni cu
    rândurile deja scrise.

    Dispoziția de reputație se calculează ÎNAINTE de inserare și intră în
    payload, nu se lipește pe răspuns după. Diferența contează exact la
    retransmisie: `insert_event` întoarce rândul deja existent, deci evenimentul
    păstrează dispoziția PRIMEI sosiri, nu pe cea a instantaneului de acum. Fără
    ordinea asta, aceeași retransmisie sosită după un schimb de instantaneu ar
    raporta altă dispoziție decât cea persistată — același eveniment cu două
    adevăruri, iar „câte s-au închis la T0" n-ar mai putea fi reconstruit.

    Consultarea de la o retransmisie e deci muncă aruncată: duplicatul se caută
    în depozit, sub lacătul scrierii, iar o căutare făcută aici, înainte, ar lăsa
    între ea și inserare loc pentru o a doua cerere.

    Prevalența, banda și închiderea printr-un verdict NU se calculează aici, ci în
    `complete`, pe care depozitul îl cheamă în tranzacția evenimentului. Vederea,
    evenimentul și decizia se confirmă deci împreună sau deloc: o inserare picată
    nu lasă în registru un conținut pe care următoarea sosire să-l moștenească fără
    ca cineva să-l fi escaladat, iar o retransmisie nu atinge registrul. La fel și
    cererea de dovezi: fără ea, un eveniment escaladat ar aștepta la nesfârșit,
    fiindcă retransmisia lui nu mai trece prin bandă.
    """
    run_id = measurement_run.current_run_id()

    reputation = reputation_disposition.for_event(event.sha256, run_id)

    # Poziția de plecare, înaintea oricărei vederi a rulării.
    if event.sha256 is not None:
        prevalence.record_baseline_once(run_id)

    new_event = {
        "agent_id": event.agent_id,
        "agent_instance_id": event.agent_instance_id,
        "event_type": event.event_type,
        "client_event_id": event.client_event_id,
        "file_path": event.file_path,
        "sha256": event.sha256,
        "hash_status": event.hash_status,
        "file_size": event.file_size,
        "measurements": event.measurements.model_dump() if event.measurements else None,
        "disclosure": event.disclosure.model_dump() if event.disclosure else None,
        "reputation": reputation,
        "prevalence": None,
        "description": event.description,
        "occurred_at": event.occurred_at,
        "received_at": utc_now(),
        "run_id": run_id,
        "status": "received",
    }

    def complete(
        connection: sqlite3.Connection, sighting: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], Optional[dict], Optional[str]]:
        # Banda minimă (P2.6): decizia din dispoziția și prevalența PRIMEI
        # sosiri. Stă în `event_band`, nu în payload: payload-ul e răspunsul
        # rutei, iar agentul află prin `next_action` doar că există o cerere.
        band = uncertainty_band.for_event(reputation, sighting["prior_sighting"])
        closed_by = _follow_analysis(connection, event, band)

        return (
            {**new_event, "prevalence": prevalence.block(sighting)},
            band,
            closed_by,
        )

    stored = event_store.insert_event(
        new_event, body_bytes=body_bytes, complete=complete
    )

    # Rularea evenimentului STOCAT, nu cea curentă: la o retransmisie, cele două
    # diferă, iar cea care contează pentru atribuirea măsurătorii e rularea în
    # care octeții au fost efectiv numărați prima dată.
    note_run_observed(stored["run_id"])

    return stored


def _follow_analysis(
    connection: sqlite3.Connection, event: EventCreateRequest, band: Optional[dict]
) -> Optional[str]:
    """
    Ține minte raportarea și, dacă banda n-a închis conținutul, îi cere dovada.

    Și la `inherit`: banda știe doar că parcul a mai văzut conținutul, nu și că
    analiza lui a pornit. Asta o spune starea lui.

    Întoarce cererea care a dat verdictul, dacă unul închide evenimentul.
    """
    # Fără cale nu se știe clasa extensiei, deci nici despre ce conținut e vorba.
    if event.sha256 is None or not event.file_path:
        return None

    content = Content(
        event.sha256, extension_class(extension_from_path(event.file_path))
    )
    now = datetime.now(timezone.utc)
    # Fără identificator, agentul n-ar găsi fișierul: evenimentul se păstrează, dar
    # nu poate fi cerut.
    if event.client_event_id:
        _follow_report(
            connection, content, event.agent_id, event.client_event_id, band, now
        )

    # Verdictul poate fi dat chiar acum, din dovada primită pentru aceiași octeți cu
    # altă extensie, și la un fișier pe care banda nu l-a trimis la analiză.
    content_state.close_from_known_evidence(connection, content, now)
    return content_state.closing_request(connection, content, event.agent_id)


def _follow_report(
    connection: sqlite3.Connection,
    content: Content,
    agent_id: str,
    client_event_id: str,
    band: Optional[dict],
    now: datetime,
) -> None:
    content_state.record_report(connection, content, agent_id, client_event_id, now)

    if band is None:
        return

    if band["decision"] == uncertainty_band.HOLD:
        held_contents.hold(connection, content, now)
    elif band["decision"] in uncertainty_band.SENT_TO_ANALYSIS:
        content_state.request_evidence(
            connection, content, agent_id, partial(is_offline, now=now), now
        )


# Emis de server la schimbarea câmpului monitoring din heartbeat.
MONITORING_CHANGED_EVENT_TYPE = "agent_monitoring_changed"

# Tipuri care NU apar pe rutele de citire publice (GET /api/events). Lista
# endpoint-urilor oarbe e o hartă de țintire: spune unde poate lucra un atacator
# fără să fie văzut. Evenimentele rămân în depozit, cu eticheta rulării, și se
# citesc prin GET /api/agents/monitoring, cu secretul de operator.
OPERATOR_ONLY_EVENT_TYPES = frozenset({MONITORING_CHANGED_EVENT_TYPE})


def without_operator_only_events(events: List[dict]) -> List[dict]:
    """Filtrul rutelor publice. Metrica și măsurătoarea citesc depozitul întreg."""
    return [e for e in events if e.get("event_type") not in OPERATOR_ONLY_EVENT_TYPES]


def get_all_events(run_id: Optional[str] = None) -> List[dict]:
    """
    Evenimentele vizibile acum. Implicit, cele ale rulării CURENTE.

    De ce implicitul nu e tot depozitul:
        Înainte de persistență, depozitul conținea prin construcție doar
        evenimentele pornirii curente — cifrele descriau exact experimentul
        tocmai făcut. Persistența desființează accidentul, iar un implicit care
        ar întoarce tot ar schimba tăcut înțelesul fiecărui apelant existent:
        `GET /api/events` ar amesteca zile de depanare cu proba de măsurătoare,
        iar metrica de divulgare ar publica o medie care nu descrie niciun
        experiment.

        Implicitul de aici păstrează deci comportamentul de dinainte, octet cu
        octet. Interogarea altei rulări e o cerere explicită — vezi 1.4.3, unde
        parametrul urcă până în rută și răspunsul declară ce rulare descrie.

    `run_id=""` nu e un caz special: numai `None` înseamnă rularea curentă, iar
    o etichetă goală nu poate exista (alfabetul din measurement_run o refuză).
    """
    return event_store.all_events(
        run_id if run_id is not None else measurement_run.current_run_id()
    )


def get_events_of_all_runs() -> List[dict]:
    """
    Tot depozitul, peste toate rulările. Se cere explicit, niciodată implicit.

    Numele e lung dinadins. Un `get_all_events()` care ar întoarce tot ar fi
    fost citit din reflex ca „toate evenimentele", iar cifra calculată din el ar
    fi amestecat experimente diferite fără ca nimeni să bănuiască. Aici,
    apelantul nu poate ajunge din greșeală.
    """
    return event_store.all_events()


def reset_for_tests() -> None:
    """Aruncă depozitul și repornește pe o bază din memorie. Vezi event_store."""
    with _runs_observed_lock:
        _runs_observed.clear()

    event_store.reset_for_tests()
