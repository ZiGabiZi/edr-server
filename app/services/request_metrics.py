"""
Cererile de dovezi, numărate pe rezultat și pe endpoint (contracts/PROTOCOL.md §6.8).

Fiecare rezultat are rândul lui, și cu zero. Un refuz din politică, un tip de cerere
necunoscut și o expirare lasă toate fișierul nedecis, dar spun lucruri diferite:
primul e alegerea operatorului, al doilea un agent vechi, al treilea o pană.

Octeții pe endpoint se publică lângă criteriul principal (METRICS.md §3.1): costul
marginal al unui endpoint ar putea scădea doar fiindcă are mai puține fișiere ale lui.

Cererile trimise au linia lor. Merg de la server la agent, deci sunt un cost al
protocolului, nu divulgare (METRICS.md §1.2).
"""

from typing import Any, Dict, Iterable

from app.services.disclosure_requests import ANSWERED, OUTCOMES, ClosedRequests


def compute_request_metrics(
    closed: Iterable[ClosedRequests],
    open_sent: int,
    open_waiting: int,
    times_sent: int,
    sent_bytes: int,
    second_evidence: Dict[str, int],
) -> Dict[str, Any]:
    """Tabelul cererilor încheiate, câte mai sunt deschise și cât a costat trimiterea."""
    by_outcome = dict.fromkeys(sorted(OUTCOMES), 0)
    by_agent: Dict[str, Dict[str, Any]] = {}
    without_size = 0

    for row in closed:
        by_outcome[row.outcome] = by_outcome.get(row.outcome, 0) + row.count

        agent = by_agent.setdefault(
            row.agent_id, {"closed": 0, "answers": 0, "answer_bytes": {}}
        )
        agent["closed"] += row.count
        if row.outcome in ANSWERED:
            agent["answers"] += row.count
            without_size += row.count - row.sized_answers
            tiers = agent["answer_bytes"]
            tiers[row.tier] = tiers.get(row.tier, 0) + row.answer_bytes

    return {
        "closed": sum(by_outcome.values()),
        "by_outcome": by_outcome,
        "by_agent": by_agent,
        "answers_without_size": without_size,
        "open_now": {"sent": open_sent, "waiting": open_waiting},
        "sent_in_heartbeats": {"requests": times_sent, "bytes": sent_bytes},
        "second_evidence": second_evidence,
        "note": (
            "Cererile de dovezi incheiate in rularea ceruta, pe rezultat. O cerere "
            "se numara in rularea in care s-a incheiat, nu in cea in care a fost "
            "deschisa. Un continut poate avea mai multe: dupa un esec e intrebat "
            "alt agent. answer_bytes sunt corpurile raspunsurilor care au incheiat o "
            "cerere, pe treapta. Un raspuns gresit e aici, la invalid_answer; o "
            "retransmisie sau un raspuns intarziat (409, 410) nu e. "
            "answers_without_size numara raspunsurile fara Content-Length, ai caror "
            "octeti lipsesc. open_now e starea de acum, nu a rularii: cat nu e zero, "
            "cifrele rularii curente se mai pot schimba. sent_in_heartbeats e "
            "traficul de la server la agent, in rularea in care a plecat: o cerere se "
            "repeta la fiecare heartbeat pana la raspuns si se numara de fiecare "
            "data. Nu intra in divulgare. second_evidence spune ce au aratat "
            "dovezile venite dupa prima, pentru acelasi fisier: confirmed e aceeasi "
            "dovada de la alt agent, contradicted e alta dovada din acelasi "
            "extractor, not_comparable e o dovada din alta versiune a lui. Intre "
            "agenti cinstiti, contradicted e zero; orice alta valoare se explica."
        ),
    }
