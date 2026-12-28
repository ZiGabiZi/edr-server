"""
Starea fiecărui conținut trimis la analiză și agentul căruia i se cere dovada.
=============================================================================

Banda de la T0 spune dacă un conținut are nevoie de analiză. Modulul acesta ține
minte dacă analiza e deja în lucru și pe cine să întrebe (contracts/PROTOCOL.md
§5.1, §5.3 și §5.8):
    - e întrebat agentul pornit care a raportat conținutul cel mai recent;
    - dacă nu poate, următorul;
    - dacă toți cei rămași sunt opriți, cererea așteaptă întoarcerea lor;
    - dacă nu mai e nimeni, conținutul rămâne nedecis.

Înainte de toate, serverul folosește ce are deja: dovada dată pentru aceiași octeți
cu altă extensie poate ajunge (§3.7). Un fișier descărcat sub un nume provizoriu și
apoi redenumit e același fișier.

Stările `esuat` și `notat_T1` din contract nu apar în bază: eșecul unui agent sau
sosirea dovezii și ce urmează după ele se scriu în aceeași tranzacție.

Ce nu face modulul: nu verifică forma dovezilor. Ca la evidența cererilor,
funcțiile primesc conexiunea din event_store.transaction().
"""

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, List, Optional, Tuple

import app.services.disclosure_requests as ledger
from app.analysis import Decision, Judgement
from app.services.disclosure_requests import Content, Request, stamp
from app.services.verdicts import judge_vector, record_verdict, vector_for_class


logger = logging.getLogger(__name__)

REQUESTED = "cerut_T1"
CLOSED = "inchis"
UNDECIDED_TECHNICAL = "nedecis_tehnic"
UNDECIDED_BY_POLICY = "nedecis_sub_politica"

# Spune despre un agent dacă e oprit. Vine din afară: registrul agenților trăiește
# în memorie, nu în bază.
IsOffline = Callable[[str], bool]


@dataclass(frozen=True)
class Evidence:
    """Vectorul T1 și versiunea extractorului care l-a calculat."""

    vector: bytes
    extractor_version: str


def record_report(
    connection: sqlite3.Connection,
    content: Content,
    agent_id: str,
    client_event_id: str,
    now: datetime,
) -> None:
    """
    Ține minte ultimul eveniment prin care agentul a raportat conținutul.

    Se cheamă pentru orice eveniment cu amprentă, nu doar pentru cele escaladate:
    un conținut închis azi de reputație poate cere analiză mai târziu.
    """
    connection.execute(
        """
        INSERT INTO content_reports
            (sha256, extension_class, agent_id, client_event_id, reported_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (sha256, extension_class, agent_id) DO UPDATE SET
            client_event_id = excluded.client_event_id,
            reported_at = excluded.reported_at
        """,
        (*_key(content), agent_id, client_event_id, stamp(now)),
    )
    ledger.name_latest_event(connection, content, agent_id, client_event_id)


def state_of(connection: sqlite3.Connection, content: Content) -> Optional[str]:
    """Starea conținutului; None dacă nu a cerut niciodată analiză."""
    row = connection.execute(
        "SELECT state FROM content_states WHERE sha256 = ? AND extension_class = ?",
        _key(content),
    ).fetchone()
    return row[0] if row is not None else None


def request_evidence(
    connection: sqlite3.Connection,
    content: Content,
    agent_id: str,
    is_offline: IsOffline,
    now: datetime,
) -> None:
    """
    Banda a trimis la analiză conținutul raportat acum de `agent_id`.

    Raportarea trebuie să fie deja scrisă cu record_report.
    """
    state = state_of(connection, content)
    if state in (REQUESTED, CLOSED):
        return
    asked = _asked(connection, content)
    # Dovada e deja aici, iar pe fișier îl oprește plafonul serverului.
    if any(outcome == ledger.OK for _, outcome in asked):
        return
    # După un refuz, doar un agent încă neîntrebat redeschide analiza. Altfel, cel
    # care refuză ar fi întrebat din nou la fiecare salvare a fișierului.
    if state == UNDECIDED_BY_POLICY and any(
        request.agent_id == agent_id for request, _ in asked
    ):
        return

    _ask_next(connection, content, is_offline, now)


def record_evidence(
    connection: sqlite3.Connection,
    request: Request,
    evidence: Evidence,
    run_id: str,
    now: datetime,
    answer_bytes: Optional[int] = None,
) -> Judgement:
    """Încheie cererea cu dovada primită și judecă fișierul după ea."""
    ledger.close_request(
        connection, request.request_id, ledger.OK, run_id, now, answer_bytes
    )
    connection.execute(
        "INSERT INTO t1_evidence (request_id, vector, extractor_version)"
        " VALUES (?, ?, ?)",
        (request.request_id, evidence.vector, evidence.extractor_version),
    )

    judgement = _judge(
        connection,
        request.content,
        evidence.vector,
        request.tier,
        request.request_id,
        now,
    )
    _settle_other_classes(connection, request.content, run_id, now)
    return judgement


def fail_request(
    connection: sqlite3.Connection,
    request: Request,
    outcome: str,
    is_offline: IsOffline,
    run_id: str,
    now: datetime,
    answer_bytes: Optional[int] = None,
) -> None:
    """Încheie cererea fără dovadă și întreabă următorul agent."""
    ledger.close_request(
        connection, request.request_id, outcome, run_id, now, answer_bytes
    )
    _ask_next(connection, request.content, is_offline, now)


def review_requests(
    connection: sqlite3.Connection, is_offline: IsOffline, run_id: str, now: datetime
) -> None:
    """
    Trece la alt agent cererile celor opriți, pe cele expirate și pe cele care au
    așteptat până când raportarea lor a devenit prea veche.

    Se cheamă la fiecare heartbeat, înainte ca el să fie notat și înainte să plece
    cereri. Un agent care se întoarce după o noapte trebuie văzut întâi ca oprit;
    altfel cererile lui ar părea expirate, iar el n-ar mai fi întrebat.
    """
    for request in ledger.waiting_on_old_reports(connection, now):
        fail_request(
            connection, request, ledger.REPORT_TOO_OLD, is_offline, run_id, now
        )

    for agent_id in filter(is_offline, ledger.agents_with_open_requests(connection)):
        sent, waiting = ledger.open_requests_of(connection, agent_id)

        for request in waiting:
            # Cât nu e altcineva mai potrivit, cererea îl așteaptă.
            best = _next_report(connection, request.content, is_offline, now)
            if best != (request.agent_id, request.client_event_id):
                fail_request(
                    connection, request, ledger.AGENT_OFFLINE, is_offline, run_id, now
                )

        for request in sent:
            fail_request(
                connection, request, ledger.AGENT_OFFLINE, is_offline, run_id, now
            )

    for request in ledger.expire_requests(connection, run_id, now):
        _ask_next(connection, request.content, is_offline, now)


def _ask_next(
    connection: sqlite3.Connection,
    content: Content,
    is_offline: IsOffline,
    now: datetime,
) -> None:
    """Deschide o cerere pentru următorul agent sau lasă conținutul nedecis."""
    if _settle_from_known_evidence(connection, content, now):
        return

    report = _next_report(connection, content, is_offline, now)

    if report is not None:
        ledger.open_request(connection, content, *report, now)
        state = REQUESTED
    elif any(
        outcome == ledger.REFUSED_POLICY for _, outcome in _asked(connection, content)
    ):
        state = UNDECIDED_BY_POLICY
    else:
        state = UNDECIDED_TECHNICAL

    _set_state(connection, content, state, now)


def _judge(
    connection: sqlite3.Connection,
    content: Content,
    vector: bytes,
    tier: str,
    request_id: str,
    now: datetime,
) -> Judgement:
    """Judecă fișierul după vector. `request_id` e cererea care a adus dovada."""
    judgement = judge_vector(vector)
    if judgement.decision is Decision.UNDECIDED_UNDER_POLICY:
        state = UNDECIDED_BY_POLICY
    else:
        record_verdict(connection, content, tier, request_id, judgement, now)
        state = CLOSED
    _set_state(connection, content, state, now)
    return judgement


def _settle_from_known_evidence(
    connection: sqlite3.Connection, content: Content, now: datetime
) -> bool:
    """Judecă fișierul din dovada dată pentru aceiași octeți cu altă extensie."""
    known = connection.execute(
        """
        SELECT vector, tier, request_id, agent_id
        FROM disclosure_requests JOIN t1_evidence USING (request_id)
        WHERE sha256 = ? AND closed_at IS NOT NULL
        ORDER BY closed_at, request_id
        """,
        (bytes.fromhex(content.sha256),),
    ).fetchall()

    for blob, tier, request_id, agent_id in known:
        vector = vector_for_class(blob, content.extension_class)
        if vector is None:
            continue

        judgement = _judge(connection, content, vector, tier, request_id, now)
        if judgement.decision is Decision.MALICIOUS:
            logger.warning(
                "Content %s (%s) judged malicious from the evidence agent %r gave for "
                "the same bytes under another extension: score %d, indicators %s.",
                content.sha256,
                content.extension_class,
                agent_id,
                judgement.interval.score,
                ", ".join(judgement.lit),
            )
        return True

    return False


def _settle_other_classes(
    connection: sqlite3.Connection, content: Content, run_id: str, now: datetime
) -> None:
    """
    Dovada abia sosită poate decide și fișierul raportat cu altă extensie.

    Fără asta, numele provizoriu al unei descărcări ar rămâne nedecis: fișierul nu
    mai e la calea aceea, deci nimeni nu-l mai raportează sub ea.
    """
    waiting = {
        request.content: request.request_id
        for request in ledger.waiting_for_bytes(connection, content.sha256)
    }
    rows = connection.execute(
        "SELECT extension_class, state FROM content_states WHERE sha256 = ?",
        (bytes.fromhex(content.sha256),),
    ).fetchall()

    for extension_class, state in rows:
        other = Content(content.sha256, extension_class)
        # O cerere trimisă rămâne a agentului: poate că a început deja calculul.
        if state == CLOSED or (state == REQUESTED and other not in waiting):
            continue
        # Dovada proprie, dacă există, a fost judecată la sosire.
        if any(outcome == ledger.OK for _, outcome in _asked(connection, other)):
            continue

        if _settle_from_known_evidence(connection, other, now) and other in waiting:
            ledger.close_request(
                connection, waiting[other], ledger.EVIDENCE_KNOWN, run_id, now
            )


def _set_state(
    connection: sqlite3.Connection, content: Content, state: str, now: datetime
) -> None:
    connection.execute(
        """
        INSERT INTO content_states (sha256, extension_class, state, changed_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (sha256, extension_class) DO UPDATE SET
            state = excluded.state, changed_at = excluded.changed_at
        WHERE state <> excluded.state
        """,
        (*_key(content), state, stamp(now)),
    )


def _asked(
    connection: sqlite3.Connection, content: Content
) -> List[Tuple[Request, str]]:
    """Cererile încheiate de agent sau de termen, deci cele la care putea răspunde."""
    return [
        (request, outcome)
        for request, outcome in ledger.closed_requests(connection, content)
        if outcome not in ledger.NEVER_ASKED
    ]


def _next_report(
    connection: sqlite3.Connection,
    content: Content,
    is_offline: IsOffline,
    now: datetime,
) -> Optional[Tuple[str, str]]:
    """
    Agentul de întrebat și evenimentul lui: cel mai recent dintre cei porniți, iar
    dacă toți sunt opriți, cel mai recent dintre ei.
    """
    tried = {
        (request.agent_id, request.client_event_id)
        for request, _ in _asked(connection, content)
    }
    rows = connection.execute(
        """
        SELECT agent_id, client_event_id FROM content_reports
        WHERE sha256 = ? AND extension_class = ? AND reported_at > ?
        ORDER BY reported_at DESC, agent_id
        """,
        (*_key(content), stamp(now - ledger.REPORT_VALID_FOR)),
    )
    # sorted e stabil, deci în fiecare grup rămâne ordinea recenței.
    reports = sorted(
        (row for row in rows if row not in tried), key=lambda row: is_offline(row[0])
    )
    return reports[0] if reports else None


def _key(content: Content) -> Tuple[bytes, str]:
    return bytes.fromhex(content.sha256), content.extension_class
