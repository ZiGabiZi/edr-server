from typing import Optional

from fastapi import APIRouter, Query

from app.routes.scope import RunScope, RunScopeDependency
from app.services import (
    disclosure_requests,
    event_service,
    event_store,
    evidence,
    held_contents,
    wire_accounting,
)
from app.services.disclosure_metrics import compute_disclosure_metrics
from app.services.band_metrics import compute_band_metrics
from app.services.prevalence_metrics import compute_prevalence_metrics
from app.services.reputation_metrics import compute_reputation_metrics
from app.services.request_metrics import compute_request_metrics


router = APIRouter(
    prefix="/api/metrics",
    tags=["Metrics"],
)


# De ce măsurătoarea de fir nu se poate atribui oricărei rulări.
# =============================================================
#
# `wire_accounting` numără octeți de la pornirea procesului încoace și nu știe
# nimic despre rulări: middleware-ul cântărește corpuri, nu experimente. Cifra
# lui descrie deci o singură rulare doar dacă procesul n-a primit evenimente sau
# dovezi în nicio alta.
#
# Cazul tipic al unei măsurători adevărate îndeplinește condiția fără efort:
# pornești serverul, numești rularea, apoi trimiți corpusul — rularea generată
# la pornire rămâne goală. Cazul în care NU o îndeplinește e la fel de tipic:
# ceri metrica unei rulări de acum trei zile, iar procesul curent n-a numărat
# niciun octet din ea.
#
# Publicată totuși ca `measured`, cifra ar purta autoritatea unei măsurători
# peste date cu care n-are nicio legătură. Aceeași familie cu regula deja
# scrisă la §7.5: zero măsurat nu e o măsurătoare. Aici e mai rău — nu e zero,
# e numărul altcuiva.
MEASUREMENT_APPLIES = "numaratorul masurat descrie chiar aceasta rulare"

MEASUREMENT_OTHER_RUNS = (
    "procesul a primit evenimente sau dovezi si in alte rulari, deci octetii "
    "masurati de el nu descriu doar rularea ceruta; numaratorul revine la estimare"
)

MEASUREMENT_PAST_RUN = (
    "octetii se numara de la pornirea procesului, iar rularea ceruta nu e "
    "printre cele observate de el; numaratorul revine la estimare"
)

MEASUREMENT_PARTIAL = (
    "o parte din evenimente sau din dovezi au venit fara incarnare ori fara marime, "
    "deci lipsesc din octetii masurati; numaratorul revine la estimare"
)

MEASUREMENT_EMPTY = (
    "procesul n-a masurat niciun octet de eveniment, iar zero masurat nu e o "
    "masuratoare; numaratorul revine la estimare"
)

MEASUREMENT_ALL_RUNS = (
    "agregatul acopera rulari dinainte de pornirea procesului, pe care "
    "contabilizarea de fir nu le-a vazut; numaratorul revine la estimare"
)


def _measurement_verdict(
    scope: RunScope, agent_id: Optional[str], measured_event_bytes: int
) -> tuple:
    """
    Spune dacă octeții măsurați de proces pot fi numărătorul acestei cifre.

    Întoarce perechea (se aplică, motivul). Motivul se publică și când
    răspunsul e da, pentru că o afirmație despre proveniența unei cifre e la
    fel de importantă în ambele sensuri.
    """
    if scope.covers_all_runs:
        return False, MEASUREMENT_ALL_RUNS

    observed = event_service.runs_observed_this_process()

    if observed - {scope.run_id}:
        return False, MEASUREMENT_OTHER_RUNS

    if not scope.is_current and scope.run_id not in observed:
        return False, MEASUREMENT_PAST_RUN

    if wire_accounting.is_partly_measured(agent_id):
        return False, MEASUREMENT_PARTIAL

    if not measured_event_bytes:
        return False, MEASUREMENT_EMPTY

    return True, MEASUREMENT_APPLIES


@router.get("/disclosure")
def disclosure_metrics(
    agent_id: Optional[str] = Query(default=None),
    scope: RunScope = RunScopeDependency,
) -> dict:
    """
    Costul divulgării progresive față de alternativa always-upload.

    Ce descrie cifra, și de unde se știe:
        Implicit, rularea de măsurătoare CURENTĂ. `run_id` cere alta,
        `all_runs=true` cere agregatul peste tot depozitul. Răspunsul poartă
        întotdeauna blocul `run`, cu eticheta, sursa ei și câte evenimente are —
        altfel METRICS.md §8, care cere ca orice cifră publicată să vină cu
        corpusul declarat, ar rămâne o obligație pe hârtie.

        Implicitul nu e o comoditate, e decizia D2. Tot istoricul e mai util
        operațional și mai periculos pentru teză: o medie peste experimente cu
        distribuții diferite de fișiere nu descrie niciunul dintre ele. Se poate
        cere, dar se cere.

    De ce ruta rămâne, deși evenimentele sunt acum pe disc:
        Motivul inițial a fost că `events_store` trăia în memoria procesului,
        deci un script separat n-avea cum să îl vadă. Din 1.4.2 motivul acela nu
        mai e adevărat — evenimentele se pot citi din SQLite din afara
        serverului. Rămân însă două care nu se pot muta:

        Contabilizarea de fir (`wire_accounting`) e stare de proces, alimentată
        de middleware la fiecare cerere. Numărătorul MĂSURAT al metricii vine de
        acolo, iar un script din afară nu are de unde să îl ia; ar putea calcula
        doar varianta estimată, adică exact cifra pe care METRICS.md §7 o
        declară insuficientă.

        Și, mai important, definițiile. Numitorul, atribuirea pe trepte, golurile
        declarate — toate stau într-un singur loc, aici. Un script care le-ar
        reimplementa ar putea da o cifră diferită pentru aceleași date, fără ca
        vreuna dintre ele să fie vizibil greșită.

    GAURĂ CUNOSCUTĂ, ACEEAȘI CU CEA DE LA RUTELE DE CITIRE (edr-server#9):
        nu cere nicio credențială. NU o lărgește însă: agregatul de aici e
        strict mai puțin decât ce expune deja `GET /api/events`, care întoarce
        fluxul brut, cu tot cu căi de fișiere și amprente. Cine poate citi
        evenimentele poate calcula singur metrica.

        Când analistul primește un secret propriu, ruta asta se închide odată cu
        celelalte două, în aceeași schimbare.
    """
    events = (
        event_service.get_events_of_all_runs()
        if scope.covers_all_runs
        else event_service.get_all_events(scope.run_id)
    )

    # Cererile de dovezi, și din ele partea dovezilor când numărătorul e estimat.
    # Citite înaintea canalelor: un răspuns se numără pe fir înainte să ajungă în
    # bază, deci unul găsit aici e sigur și acolo.
    with event_store.transaction() as connection:
        closed_requests = disclosure_requests.count_closed(
            connection, scope.run_id, agent_id
        )
        open_requests = disclosure_requests.count_open(connection, agent_id)
        sent_requests = disclosure_requests.sent_totals(
            connection, scope.run_id, agent_id
        )
        second_evidence = evidence.count_comparisons(
            connection, scope.run_id, agent_id
        )

    # Măsurătoarea pe canale, luată ÎNAINTE de calcul: numărătorul afirmației
    # centrale sunt evenimentele și dovezile, și doar ele. Controlul e prag
    # separat (METRICS.md §1.4), înrolarea e proporțională cu repornirile, iar
    # `other` e plasa pentru rute care n-au fost clasificate — niciunul n-are ce
    # căuta în cifra publicată ca divulgare.
    measured = wire_accounting.measured_by_channel(agent_id=agent_id)
    measured_events = measured[wire_accounting.CHANNEL_EVENTS]
    measured_evidence = measured[wire_accounting.CHANNEL_EVIDENCE]

    # ...dar numai dacă octeții aceia descriu chiar rularea cerută. Altfel se
    # raportează mai jos ca diagnostic al procesului, fără să intre în cifră.
    applies, verdict = _measurement_verdict(scope, agent_id, measured_events["bytes"])

    # Plicurile de pe fir, per eveniment, pentru numitor (edr-server#14). Citite
    # pe aceeași rulare ca evenimentele și date funcției doar când numărătorul
    # e măsurat: rigla numitorului urmează rigla numărătorului. Spre deosebire
    # de contabilizarea de proces, ele stau în depozit și supraviețuiesc
    # repornirii, dar fără măsurătoarea care le cere n-au ce căuta în cifră.
    envelopes = (
        event_store.envelope_bytes_by_event(
            None if scope.covers_all_runs else scope.run_id
        )
        if applies
        else None
    )

    metrics = compute_disclosure_metrics(
        events,
        agent_id=agent_id,
        measured_channel_bytes=measured_events["bytes"] if applies else None,
        measured_channel_messages=measured_events["messages"] if applies else None,
        measured_envelope_bytes=envelopes,
        measured_evidence_bytes=measured_evidence["bytes"] if applies else 0,
        stored_evidence_bytes=sum(row.answer_bytes for row in closed_requests),
    )

    # Canalele întregi, alături de numărător. Podeaua din §1.4 nu se mai
    # estimează pe hârtie: e aici, măsurată, lângă cifra pe care o mărginește.
    metrics["measured"] = {
        "scope": agent_id or "toti agentii",
        "by_channel": measured,
        "applies_to_numerator": applies,
        "attribution": verdict,
        "note": (
            "Octetii de corp masurati de server, despartiti dupa calea cererii. "
            "Numai canalele events si evidence intra in numaratorul divulgarii, si "
            "numai cand applies_to_numerator e adevarat; control e pragul din §1.4, "
            "enrollment creste cu repornirile, iar other aduna rutele "
            "neclasificate, ca o ruta noua sa nu creasca tacut cifra afirmatiei "
            "principale. Cifrele de aici descriu PROCESUL de la pornire incoace, "
            "nu rularea: cand cele doua nu coincid, raman diagnostic. Octetii "
            "neatribuibili nu sunt aici: vezi reconciliation.unattributable."
        ),
    }

    # Reconcilierea se compune AICI, nu înăuntrul lui compute_disclosure_metrics.
    #
    # Funcția aceea e pură: primește evenimente, întoarce cifre, și se poate
    # testa fără proces, fără server și fără stare globală. Contabilizarea de
    # fir e exact opusul — stare vie de proces, alimentată de middleware la
    # fiecare cerere, inclusiv de cererile care n-au produs niciun eveniment.
    # Împletite, o metrică peste evenimente stocate ar depinde de starea
    # transportului, iar testele ei ar avea nevoie de un server pornit.
    #
    # Ele răspund și la întrebări diferite: prima spune cât a costat observarea,
    # a doua spune dacă cifra aceea poate fi crezută. Al doilea răspuns nu are
    # sens topit în primul.
    #
    # La fel ca `measured`, descrie procesul, nu rularea — și din același motiv:
    # o discrepanță agent-server e o proprietate a transportului dintre două
    # porniri, nu a experimentului care se întâmpla atunci.
    metrics["reconciliation"] = wire_accounting.reconciliation(agent_id=agent_id)

    # Distribuția dispozițiilor, compusă tot AICI și din același motiv ca
    # reconcilierea: funcția care o calculează e pură, iar instantaneele
    # consemnate se citesc din depozit, care e stare.
    #
    # Secțiune proprie, nu un rând în `by_tier`. Cele două tabele au numitori
    # diferiți — ce a divulgat agentul față de ce a conchis serverul — iar
    # contopite, procentele s-ar aduna peste mulțimi diferite. Vezi
    # reputation_metrics pentru argumentul întreg.
    metrics["reputation"] = compute_reputation_metrics(
        events,
        event_store.run_snapshots(None if scope.covers_all_runs else scope.run_id),
    )

    # A treia cifră, și a treia oară aceeași grijă: numitorul ei e altul.
    # `by_tier` și `reputation` numără evenimente; histograma de mai jos numără
    # conținuturi distincte. Publicate ca un singur tabel, procentele s-ar aduna
    # peste mulțimi diferite și n-ar descrie niciuna.
    #
    # „Prima vedere" se citește din rândurile benzii când există (P2.6, B5):
    # `agents == 1` numără și a doua vedere pe aceeași mașină.
    band_rows = event_store.band_by_event(
        None if scope.covers_all_runs else scope.run_id
    )
    metrics["prevalence"] = compute_prevalence_metrics(
        events,
        event_store.prevalence_counts(),
        event_store.run_prevalences(None if scope.covers_all_runs else scope.run_id),
        event_store.park_agents(),
        prior_sightings={
            event_id: row["prior_sighting"] for event_id, row in band_rows.items()
        },
    )

    # A patra cifră: banda minimă (P2.6, METRICS.md §3.7). Numitorul e cel de la
    # `reputation` — evenimente cu hash —, dar tabelul nu se contopește cu el:
    # aici fiecare celulă poartă și „văzut înainte", care e intrarea benzii.
    # Escaladările se citesc GLOBAL, nu pe rulare: un `inherit` moștenește
    # escaladarea parcului, care poate fi dintr-o rulare anterioară.
    #
    # Evenimentele, rândurile de bandă și escaladările se citesc în trei
    # interogări, nu într-o singură tranzacție. Rândul de bandă se scrie în
    # aceeași tranzacție cu evenimentul, deci fiecare eveniment din `events` își
    # are rândul; rândurile sosite între timp nu se caută. Escaladările, citite
    # ultimele, pot include evenimente mai noi decât lista, deci
    # `inherited_without_escalation` poate ieși mai mic, cât ține ingestia
    # concurentă. O escaladare nu poate însă lipsi din cauza ordinii: vederea se
    # scrie în aceeași tranzacție cu decizia, deci un `inherit` găsește mereu în
    # bază evenimentul care i-a adus conținutul.
    metrics["band"] = compute_band_metrics(
        events,
        band_rows,
        event_store.escalated_hashes(),
        event_store.events_closed_by_verdict(
            None if scope.covers_all_runs else scope.run_id
        ),
    )

    # Ce s-a aflat după `hold`. Deciziile de mai sus rămân cele de la sosire.
    metrics["band"]["held_contents"] = held_contents.totals()

    metrics["requests"] = compute_request_metrics(
        closed_requests, *open_requests, *sent_requests, second_evidence
    )

    # Retransmisiile care nu sunt retransmisii (METRICS.md §1.3). Se citesc din
    # depozit, pe rularea în care au sosit, deci supraviețuiesc repornirii.
    metrics["ingestion"] = {
        "client_event_id_conflicts": event_store.event_id_conflicts(
            None if scope.covers_all_runs else scope.run_id
        ),
        "note": (
            "Sosirile cu un client_event_id deja stocat, dar cu alt sha256. "
            "Agentul genereaza identificatorul odata cu hash-ul, deci o valoare "
            "peste zero inseamna un agent stricat sau unul care minte. Evenimentul "
            "pastrat e primul, iar hash-ul primit nu intra in registrul de "
            "prevalenta. Se numara sosirile tuturor agentilor, nu perechile."
        ),
    }

    # Declarația de corpus stă PRIMA în răspuns, nu ultima. Cine deschide
    # rezultatul trebuie să vadă despre ce experiment e înainte să vadă cifrele;
    # invers, ar citi numerele și abia apoi ar afla dacă îl privesc.
    return {"run": scope.declaration(events), **metrics}
