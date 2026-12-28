"""
Banda minimă la T0, publicată ca tabel — nu ca rată (`METRICS.md` §3.7).
=========================================================================

De ce celulele și nu doar deciziile:
    O rată de închidere descrie o singură politică. Tabelul dispoziție ×
    (văzut înainte, prevalența la sosire) descrie RULAREA: orice politică de
    forma „decizie = f(dispoziție, văzut înainte)" se citește din el fără altă
    rulare, iar `agents` brut păstrează și politicile pe prevalență, nedeclarate
    azi. Cele două politici pre-înregistrate (B10) se calculează amândouă aici,
    din aceleași celule.

De ce deciziile stocate se compară cu cele recalculate:
    Decizia declarată e scrisă la ingestie, în `event_band`. Recalculată cu
    același tabel, trebuie să iasă identic. Dacă nu iese, tabelul din cod s-a
    schimbat sub o rulare deja făcută, iar cifra publicată ar descrie altă
    politică decât cea care a decis — `stored_matches_table` o spune.

De ce comparația se face eveniment cu eveniment, nu pe totaluri:
    Totalurile pe decizie pot coincide și când deciziile nu coincid: o primă
    vedere stocată `inherit` și o a doua stocată `escalate` dau aceleași
    totaluri ca ordinea corectă, deși amândouă sunt greșite. Fiecare rând se
    compară deci cu decizia tabelului declarat pentru dispoziția evenimentului
    și `prior_sighting`-ul rândului, iar `stored_mismatches` numără rândurile
    care nu se potrivesc. Un rând scris sub altă politică e și el o
    nepotrivire: decizia lui nu vine din tabelul declarat.

    Verificarea ia `prior_sighting` din rând, deci nu-l poate verifica pe el.
    Dacă registrul de prevalență a dat un `prior_sighting` greșit, decizia
    iese „corectă" pentru o intrare greșită; asta se verifică doar față de
    registru, nu de aici.

Golurile, ca la §2.1:
    `hashed_events_without_band` — evenimente cu hash fără rând de bandă: scrise
    înainte de P2.6 sau cu o dispoziție pe care tabelul n-o cunoaște (numărate
    sub numele ei). `inherited_without_escalation` — `inherit` al cărui conținut
    n-are niciun `escalate` în toată baza: prima vedere a fost `hold`, s-a
    închis la T0 sub alt instantaneu de reputație, a fost scrisă înainte de
    bandă, sau registrul e murdar. O inserare picată nu mai e printre cauze:
    vederea se scrie în tranzacția evenimentului (`event_store.insert_event`),
    deci nu rămâne fără el. Moștenire fără de la cine.

De ce închiderile printr-un verdict stau alături, nu în tabel:
    Banda nu știe de verdicte. `closed_by_verdict` numără, pe decizia benzii,
    evenimentele care aveau deja unul, iar celulele și deciziile rămân cele ale
    politicii declarate.

Ce NU se poate citi de aici:
    Criteriile de infirmare 1 (fișiere ajunse la T2) și 5 (abținerea) au aici
    doar o margine superioară: ce escaladează la T0 e plafonul pentru ce ajunge
    la T2 și pentru ce se poate abține mai sus pe scară.
"""

from typing import AbstractSet, Any, Dict, Iterable, Mapping, Optional, Set, Tuple

from app.services import uncertainty_band
from app.services.reputation_disposition import VALID_DISPOSITIONS


# Cheia evenimentelor cu hash care n-au deloc dispoziție — scrise înainte ca
# serverul să consulte depozitul (P2.3). Fără ea, `str(None)` ar da cheia
# "None", care se citește ca o valoare de vocabular. Numele repetă golul de la
# §3.5, `hashed_events_without_disposition`: același fapt, același nume.
NO_DISPOSITION = "without_disposition"

# Cheia evenimentelor închise de un verdict pentru care banda n-a decis nimic.
NO_BAND = "without_band"

assert NO_DISPOSITION not in VALID_DISPOSITIONS


def compute_band_metrics(
    events: Iterable[Dict[str, Any]],
    band_rows: Mapping[int, Dict[str, Any]],
    escalated: Set[str],
    closed_by_verdict: AbstractSet[int] = frozenset(),
) -> Dict[str, Any]:
    """
    Tabelul benzii peste evenimentele date. Pură: depozitul dă rândurile.

    `band_rows` e `event_id → {policy, decision, prior_sighting}`, iar
    `escalated` conținuturile (hex) cu cel puțin un `escalate` în toată baza.
    `closed_by_verdict` sunt evenimentele cu un verdict valabil la sosire.
    """
    declared = uncertainty_band.POLICY
    events_with_hash = 0
    without_band: Dict[str, int] = {}
    cells: Dict[Tuple[str, bool, Optional[int]], int] = {}
    stored: Dict[str, Dict[str, int]] = {}
    stored_mismatches = 0
    inherited_without_escalation = 0
    closed = dict.fromkeys(uncertainty_band.DECISIONS, 0)

    for event in events:
        digest = event.get("sha256")

        if not digest:
            continue

        events_with_hash += 1
        raw = (event.get("reputation") or {}).get("disposition")
        disposition = NO_DISPOSITION if raw is None else str(raw)
        event_id = event.get("event_id")
        row = band_rows.get(event_id) if event_id is not None else None

        if event_id in closed_by_verdict:
            decision = row["decision"] if row is not None else NO_BAND
            closed[decision] = closed.get(decision, 0) + 1

        if row is None:
            without_band[disposition] = without_band.get(disposition, 0) + 1
            continue

        agents = (event.get("prevalence") or {}).get("agents")
        key = (disposition, bool(row["prior_sighting"]), agents)
        cells[key] = cells.get(key, 0) + 1

        by_decision = stored.setdefault(row["policy"], {})
        by_decision[row["decision"]] = by_decision.get(row["decision"], 0) + 1

        if row["policy"] != declared or row["decision"] != uncertainty_band.decide(
            disposition, bool(row["prior_sighting"]), declared
        ):
            stored_mismatches += 1

        if (
            row["decision"] == uncertainty_band.INHERIT
            and digest.lower() not in escalated
        ):
            inherited_without_escalation += 1

    computed = {
        policy: _decisions_from_cells(cells, policy)
        for policy in uncertainty_band.POLICIES
    }

    return {
        "events_with_hash": events_with_hash,
        "events_with_band": sum(cells.values()),
        "declared_policy": declared,
        "policies": {
            policy: uncertainty_band.describe_policy(policy)
            for policy in uncertainty_band.POLICIES
        },
        "cells": [
            {
                "disposition": disposition,
                "prior_sighting": prior,
                "agents_at_arrival": agents,
                "events": count,
            }
            for (disposition, prior, agents), count in sorted(
                cells.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or 0)
            )
        ],
        "decisions": computed,
        "stored_decisions": stored,
        "stored_matches_table": stored_mismatches == 0,
        "stored_mismatches": stored_mismatches,
        "hashed_events_without_band": sum(without_band.values()),
        "without_band_by_disposition": dict(sorted(without_band.items())),
        "inherited_without_escalation": inherited_without_escalation,
        "closed_by_verdict": closed,
        "note": (
            "Banda minima la T0 (P2.6): decizia sta in depozit, nu pe fir. Ce "
            "cereri de dovezi au urmat nu se vede aici. Se publica TABELUL, nu o "
            "rata: cells numara evenimentele pe dispozitie x prior_sighting x "
            "agents_at_arrival, numitorul e events_with_hash, ca la reputation, deci "
            "orice politica de forma f(dispozitie, vazut inainte) se citeste fara "
            "alta rulare. decisions da ambele politici pre-inregistrate, calculate "
            "din celule; stored_decisions da ce s-a scris la ingestie, iar "
            "stored_mismatches cate evenimente au decizia stocata diferita de "
            "tabelul declarat, comparate unul cate unul, nu pe totaluri. Nicio "
            "decizie nu spune ca fisierul e bun: close_known spune doar ca nu "
            "escaladeaza din motiv de noutate (CORPUS.md 5.4), iar inherit ca "
            "parcul a platit deja escaladarea continutului. Pentru criteriile 1 si "
            "5, escalate e doar o margine superioara. O rulare cu hold > 0 nu e "
            "comparabila cu una fara. closed_by_verdict numara, pe decizia benzii, "
            "evenimentele care aveau la sosire un verdict valabil pentru agentul lor "
            "(PROTOCOL.md 5.2); decizia benzii nu se schimba, deci ele sunt numarate "
            "si in cells."
        ),
    }


def _decisions_from_cells(
    cells: Mapping[Tuple[str, bool, Optional[int]], int], policy: str
) -> Dict[str, int]:
    """Deciziile unei politici, numărate din celule. Toate cele cinci, și zero."""
    counts: Dict[str, int] = {decision: 0 for decision in uncertainty_band.DECISIONS}
    undecided = 0

    for (disposition, prior, _), count in cells.items():
        decision = uncertainty_band.decide(disposition, prior, policy)

        if decision is None:
            undecided += count
        else:
            counts[decision] += count

    if undecided:
        counts["undecided"] = undecided

    return counts
