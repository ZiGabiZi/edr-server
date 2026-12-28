from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from app.schemas.heartbeat import HeartbeatRequest, HeartbeatDirective, HeartbeatResponse
from app.schemas.event import EventCreateRequest
from app.security import authenticated_agent_id, require_identity_match
from app.services.agent_service import record_heartbeat, HEARTBEAT_INTERVAL_SECONDS
from app.services.disclosure_delivery import requests_for_agent, review_open_requests
from app.services.event_service import (
    MONITORING_CHANGED_EVENT_TYPE,
    create_event,
    utc_now,
)
from app.services.held_contents import release_held_contents

router = APIRouter(prefix="/api/agents", tags=["Heartbeat"])

@router.post("/{agent_id}/heartbeat")
def receive_heartbeat(
    agent_id: str,
    body: HeartbeatRequest,
    background: BackgroundTasks,
    caller_agent_id: str = Depends(authenticated_agent_id),
) -> HeartbeatResponse:
    if agent_id != body.agent_id:
        raise HTTPException(status_code=400, detail="agent_id mismatch")

    # Autentificarea spune cine e apelantul; asta spune că are voie să fie
    # chiar agentul pe care îl raportează. Fără verificarea de aici, orice
    # agent cu o cheie validă ar putea trimite heartbeat-uri în numele altei
    # mașini — adică ar putea ține „online" un endpoint care de fapt tace, sau
    # ar putea fabrica o repornire pe el prin agent_instance_id.
    #
    # Cheia rămâne validă și când agentul NU mai e în registru (restart de
    # server cu store volatil): depozitul de chei e persistat separat, tocmai
    # ca răspunsul 'unregistered' + directiva 'reregister' să rămână accesibil.
    require_identity_match(caller_agent_id, agent_id)

    review_open_requests()
    # După ce pleacă răspunsul: deschiderea instantaneului de reputație citește tot
    # fișierul, iar agentul nu trebuie să aștepte după ea.
    background.add_task(release_held_contents)

    result = record_heartbeat(
        agent_id, body.sequence, body.agent_instance_id, body.monitoring
    )

    if result.agent is None:
        # Agentul a pierdut înregistrarea (ex: server restartat, store șters).
        # Îi spunem să se re-înregistreze — fără să-l blocăm brutal.
        return HeartbeatResponse(
            status="unregistered",
            agent_id=agent_id,
            directive=HeartbeatDirective(action="reregister"),
            next_heartbeat_seconds=HEARTBEAT_INTERVAL_SECONDS,
        )

    if result.restart_detected:
        # Repornire detectată prin schimbarea incarnării raportate de agent
        # (agent_instance_id), nu prin regresia secvenței. Prinde inclusiv
        # terminările necurate — crash, kill, tampering — când agentul nu apucă
        # să trimită agent_shutdown.
        create_event(
            EventCreateRequest(
                agent_id=agent_id,
                event_type="agent_restart",
                agent_instance_id=result.instance_id,
                occurred_at=utc_now(),
                description=(
                    f"Agent restart detected server-side: new instance "
                    f"{result.instance_id} began at sequence {result.sequence}."
                ),
            )
        )

    if result.continuity_lost:
        # Lacună de acoperire, nu constatare de securitate: serverul spune explicit
        # că nu poate garanta continuitatea pentru acest agent. Deliberat NU e
        # agent_restart — nu avem dovada unei reporniri, iar un verdict inventat ar
        # fi un fals pozitiv într-un sistem al cărui rost e să nu producă așa ceva.
        create_event(
            EventCreateRequest(
                agent_id=agent_id,
                event_type="agent_continuity_lost",
                agent_instance_id=None,
                occurred_at=utc_now(),
                description=(
                    f"Heartbeat sequence regressed to {result.sequence} from an agent "
                    f"that does not report its process incarnation. A restart cannot "
                    f"be distinguished from a reordered packet; the sequence baseline "
                    f"was reset so continuity tracking can resume. Upgrade the agent "
                    f"to a build that sends agent_instance_id."
                ),
            )
        )

    if result.monitoring_changed:
        # Emis de server, ca agent_restart, și nu de agent: când supravegherea
        # cade din cauza spool-ului, spool-ul e chiar canalul care lipsește.
        # Evenimentul intră în depozitul persistent cu eticheta rulării
        # curente, deci o rulare de măsurătoare își poate afla endpoint-urile
        # oarbe și după ce registrul volatil de agenți s-a golit. Un endpoint
        # orb produce zero evenimente de fișier și arată exact ca unul liniștit.
        create_event(
            EventCreateRequest(
                agent_id=agent_id,
                event_type=MONITORING_CHANGED_EVENT_TYPE,
                agent_instance_id=result.instance_id,
                occurred_at=utc_now(),
                description=(
                    f"Agent monitoring changed: "
                    f"{result.monitoring_previous or 'not_reported'} -> "
                    f"{result.monitoring or 'not_reported'}."
                ),
            )
        )

    return HeartbeatResponse(
        status="ok",
        agent_id=agent_id,
        directive=HeartbeatDirective(action="none"),
        next_heartbeat_seconds=HEARTBEAT_INTERVAL_SECONDS,
        restart_detected=result.restart_detected,
        missed_heartbeats=result.missed_heartbeats,
        failed_attempts=result.failed_attempts,
        silence_seconds=result.silence_seconds,
        continuity_lost=result.continuity_lost,
        # Ultimul pas: cererile se notează aici ca trimise, iar un eșec de mai sus
        # le-ar porni termenul fără ca agentul să le fi primit.
        disclosure_requests=requests_for_agent(agent_id),
    )
