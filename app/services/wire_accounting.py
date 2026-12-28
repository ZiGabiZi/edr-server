"""
Contabilizarea octeților primiți, pe încarnare, și reconcilierea cu ce declară agentul.
=======================================================================================

Ce măsoară:
    Câți octeți de corp a primit efectiv serverul de la fiecare încarnare a
    fiecărui agent, și cât declară agentul însuși că a pus pe fir. Cele două
    cifre nu vin din aceeași sursă și tocmai de aceea au valoare împreună:
    contractul (contracts/METRICS.md §7) cere ca numărătorul afirmației
    centrale să fie **măsurat**, iar reconcilierea să fie o proprietate
    verificabilă, nu o verificare internă.

De ce pe încarnare, nu pe agent:
    Contoarele agentului repornesc de la zero la fiecare pornire, prin
    construcție — registrul lui e per încarnare. Cu o cheie doar pe `agent_id`,
    fiecare restart ar arăta ca un total raportat prăbușit la zero lângă un
    total măsurat care crește: exact direcția gravă din §7.2, declanșată de o
    repornire perfect normală. Cheia `(agent_id, agent_instance_id)` face
    resetul așteptat și atribuibil, la fel ca detecția de repornire prin
    schimbarea încarnării de la heartbeat.

De ce nimic nu se pierde:
    Un octet primit și necontabilizat e mai rău decât unul contabilizat greșit,
    pentru că nu se vede. Orice cerere cu corp intră undeva:

        - atribuită unei încarnări, când cheia e cunoscută și antetul de
          încarnare e prezent;
        - în găleata de neatribuibil, cu MOTIVUL păstrat, altfel;
        - la mesaje fără dimensiune declarată, când nu există `Content-Length`.

    Motivul contează cel puțin cât cifra. `unknown_key` e traficul unui agent cu
    cheie greșită sau revocată — cel mai interesant din tot ce trece pe aici, și
    singurul care nu ajunge niciodată la o rută. Contopit cu `no_instance` —
    un agent cunoscut care nu-și declară încarnarea, adică azi doar un agent
    de dinainte de edr-agent#19, când înregistrarea pleca fără antet —, n-ar
    mai spune nimic despre niciunul.
"""

from dataclasses import dataclass, field, replace
from threading import Lock
from typing import Any, Dict, Mapping, Optional, Set, Tuple


# Motivele pentru care octeții primiți nu pot fi puși pe seama unei încarnări.
#
# Sunt patru stări diferite ale lumii, nu patru fațete ale aceleiași:
UNATTRIBUTABLE_NO_KEY = "no_key"              # cerere fără antet de cheie
UNATTRIBUTABLE_UNKNOWN_KEY = "unknown_key"    # cheie prezentă, nerecunoscută
UNATTRIBUTABLE_NO_INSTANCE = "no_instance"    # agent cunoscut, încarnare nedeclarată
UNATTRIBUTABLE_UNSIZED = "unsized"            # corp fără Content-Length

UNATTRIBUTABLE_REASONS = (
    UNATTRIBUTABLE_NO_KEY,
    UNATTRIBUTABLE_UNKNOWN_KEY,
    UNATTRIBUTABLE_NO_INSTANCE,
    UNATTRIBUTABLE_UNSIZED,
)


# Canalele, cu aceleași nume ca în edr-agent/services/wire_ledger.py.
#
# De ce măsurăm pe canale, când reconcilierea compară totaluri:
#     Reconcilierea are nevoie de un singur număr, pentru că anteturile
#     agentului poartă totalul peste canale. Dar numărătorul afirmației
#     centrale NU e totalul: METRICS.md §1.4 cere ca heartbeat-urile să fie
#     raportate ca prag separat, nu topite în divulgare. Un numărător măsurat
#     care le-ar include ar fi măsurat și greșit — mai rău decât o estimare
#     onestă, pentru că poartă autoritatea unei măsurători.
#
# `other` există pentru că serverul deduce canalul din CALE, nu din declarația
# agentului. O rută nouă adăugată mâine, sau un POST către o cale inexistentă,
# n-are voie să aterizeze tăcut peste evenimente — adică exact peste cifra
# afirmației principale. Aceeași regulă ca la găleata de neatribuibil: dacă nu
# știm unde se pun, se pun undeva unde se văd.
CHANNEL_EVENTS = "events"
CHANNEL_CONTROL = "control"
CHANNEL_ENROLLMENT = "enrollment"
# Răspunsurile la cererile de dovezi, cu sau fără vector. Sunt divulgare, ca
# evenimentele, dar au linia lor, ca să se vadă cât costă (PROTOCOL.md §6.8).
CHANNEL_EVIDENCE = "evidence"
CHANNEL_OTHER = "other"

CHANNELS = (
    CHANNEL_EVENTS,
    CHANNEL_CONTROL,
    CHANNEL_ENROLLMENT,
    CHANNEL_EVIDENCE,
    CHANNEL_OTHER,
)

# Canalele care intră în cifra de divulgare (METRICS.md §7.5).
DISCLOSURE_CHANNELS = frozenset({CHANNEL_EVENTS, CHANNEL_EVIDENCE})


@dataclass(frozen=True)
class ChannelTotals:
    bytes: int = 0
    messages: int = 0


@dataclass(frozen=True)
class IncarnationAccount:
    """
    Ce știe serverul despre o încarnare: ce a măsurat și ce i s-a declarat.

    `received_bytes_at_last_report` e câmpul care face reconcilierea posibilă și
    e ușor de omis. Anteturile agentului poartă totalul de dinaintea cererii
    curente (§7.1, ruperea circularității), deci raportul sosit odată cu mesajul
    N descrie mesajele 1..N-1. Comparat cu totalul măsurat DUPĂ ce s-a adunat
    mesajul N, ar ieși mereu o diferență egală cu mesajul curent — o discrepanță
    fabricată de propria noastră ordine de operații.

    Câmpul reține deci cât măsurase serverul exact în clipa în care raportul a
    sosit, adică perechea corectă de comparat.
    """

    received_bytes: int = 0
    received_messages: int = 0
    reported_attempted_bytes: Optional[int] = None
    reported_delivered_bytes: Optional[int] = None
    received_bytes_at_last_report: Optional[int] = None
    malformed_reports: int = 0
    # Defalcarea pe canale a lui received_bytes. Totalul rămâne separat pentru
    # că el e cel comparabil cu anteturile agentului, care nu despart canalele.
    by_channel: Mapping[str, ChannelTotals] = field(default_factory=dict)

    # Linia de bază, când serverul prinde o încarnare din mers.
    #
    # Cazul care le-a impus: serverul repornește, agentul nu. Contabilitatea
    # trăiește în memoria procesului, deci încarnarea dispare de pe server — dar
    # contoarele agentului sunt per încarnare, nu per conexiune, și cresc mai
    # departe. Prima cerere de după repornire aduce un total mare lângă un cont
    # cu zero măsurat.
    #
    # Comparat direct, golul ar fi tot ce a trimis agentul până atunci, iar
    # alarma ar suna pentru fiecare agent care rulează, după fiecare deploy.
    # Or, aceea nu e o discrepanță: nu se poate reconcilia ce n-ai apucat să
    # măsori. E o linie de bază.
    #
    # Adopția e oglinda tratamentului pentru repornirea AGENTULUI. Acolo,
    # încarnarea nouă face contoarele să pornească de la zero pe ambele părți
    # simultan. Aici doar o parte s-a resetat, deci diferența trebuie scoasă din
    # comparație explicit.
    adopted_attempted_bytes: Optional[int] = None
    adopted_delivered_bytes: Optional[int] = None
    received_bytes_at_adoption: Optional[int] = None

    @property
    def was_adopted(self) -> bool:
        """True dacă serverul a prins încarnarea din mers, nu de la începutul ei."""
        return self.adopted_attempted_bytes is not None


@dataclass(frozen=True)
class UnattributableCounters:
    messages: int = 0
    bytes: int = 0


@dataclass
class _Store:
    incarnations: Dict[Tuple[str, str], IncarnationAccount] = field(default_factory=dict)
    unattributable: Dict[str, UnattributableCounters] = field(default_factory=dict)
    # Agenții cunoscuți din a căror divulgare o parte nu s-a putut atribui.
    partly_measured: Set[str] = field(default_factory=set)


_store = _Store()
_lock = Lock()


def parse_reported_bytes(raw: Optional[str]) -> Optional[int]:
    """
    Traduce un antet de raportare în număr, sau None dacă nu e unul.

    Antetele vin de la un client, deci pot lipsi, pot fi goale sau pot conține
    orice. Un raport nedescifrabil NU face cererea neatribuibilă: octeții ei tot
    au fost primiți și tot aparțin încarnării. Se pierde doar raportul, iar
    faptul că s-a pierdut se numără separat (`malformed_reports`), ca un client
    stricat să se vadă ca atare, nu ca o discrepanță inexplicabilă.

    Negativele se refuză: un total raportat negativ n-are interpretare, iar
    acceptat ar putea trage discrepanța în direcția care flatează agentul.
    """
    if raw is None:
        return None

    try:
        value = int(raw.strip())
    except (ValueError, AttributeError):
        return None

    if value < 0:
        return None

    return value


def record_attributed(
    agent_id: str,
    agent_instance_id: str,
    byte_count: int,
    channel: str = CHANNEL_OTHER,
    reported_attempted: Optional[int] = None,
    reported_delivered: Optional[int] = None,
    report_present: bool = False,
) -> None:
    """
    Contabilizează o cerere pusă pe seama unei încarnări.

    ORDINEA din interior e partea care contează: raportul se reține împreună cu
    totalul măsurat **de dinaintea** acestei cereri, iar abia apoi se adaugă
    octeții ei. Invers, fiecare comparație ar arăta o diferență egală cu mesajul
    curent (vezi IncarnationAccount).

    `report_present` spune că agentul a trimis anteturi de raportare, chiar dacă
    nu s-au putut citi. Fără el, un client care trimite gunoi n-ar fi deosebit de
    unul care nu raportează deloc — primul e un bug de reparat, al doilea e un
    agent vechi.
    """
    key = (agent_id, agent_instance_id)

    with _lock:
        account = _store.incarnations.get(key, IncarnationAccount())

        if reported_attempted is not None or reported_delivered is not None:
            # Adopția: primul raport lizibil al unei încarnări pe care serverul
            # n-a văzut-o niciodată, dacă vine deja cu totaluri nenule.
            #
            # Nenule e condiția care desparte cele două cazuri. Un agent care
            # tocmai a pornit raportează zerouri, iar acolo comparația cu zero
            # măsurat e CORECTĂ — e chiar începutul încarnării. Totaluri mari la
            # prima vedere înseamnă că încarnarea trăiește de dinainte, deci
            # serverul a pierdut începutul.
            #
            # Se reține și cât măsurase serverul în clipa adopției: dacă au
            # sosit cereri înainte de primul raport lizibil, octeții lor sunt
            # deja în totalul raportat de agent, iar scăderea trebuie făcută pe
            # ambele părți ca să rămână comparabile.
            is_first_report = (
                account.reported_attempted_bytes is None
                and account.reported_delivered_bytes is None
                and not account.was_adopted
            )
            arrives_mid_flight = bool(reported_attempted) or bool(reported_delivered)

            if is_first_report and arrives_mid_flight:
                account = replace(
                    account,
                    adopted_attempted_bytes=reported_attempted or 0,
                    adopted_delivered_bytes=reported_delivered or 0,
                    received_bytes_at_adoption=account.received_bytes,
                )
            elif (
                account.was_adopted
                and reported_attempted is not None
                and reported_attempted < (account.adopted_attempted_bytes or 0)
            ):
                # Linia de bază coboară la cea mai veche plecare. Două cereri
                # pot pleca într-o ordine și ajunge în alta (METRICS.md §7.3):
                # dacă prima sosită n-a fost prima plecată, raportul ei numără
                # deja o cerere încă în zbor, pe care serverul o va măsura.
                # Agentul numără în ordinea plecării, deci raportul cel mai mic
                # e al cererii plecate prima dintre cele primite, iar tot ce a
                # plecat înaintea ei chiar n-a ajuns aici.
                #
                # Doar în jos. Urcarea ar șterge istoria la fiecare cerere;
                # coborârea doar readuce în comparație octeți raportați de
                # agent, deci nu poate acoperi trafic măsurat pe care el nu-l
                # numără.
                if reported_attempted == 0 and not reported_delivered:
                    # Zerouri: serverul vede încarnarea de la capăt. Adopția
                    # fusese o cursă la pornire, nu o încarnare prinsă din mers.
                    account = replace(
                        account,
                        adopted_attempted_bytes=None,
                        adopted_delivered_bytes=None,
                        received_bytes_at_adoption=None,
                    )
                else:
                    account = replace(
                        account,
                        adopted_attempted_bytes=reported_attempted,
                        adopted_delivered_bytes=reported_delivered or 0,
                    )

            account = replace(
                account,
                reported_attempted_bytes=(
                    reported_attempted
                    if reported_attempted is not None
                    else account.reported_attempted_bytes
                ),
                reported_delivered_bytes=(
                    reported_delivered
                    if reported_delivered is not None
                    else account.reported_delivered_bytes
                ),
                received_bytes_at_last_report=account.received_bytes,
            )
        elif report_present:
            account = replace(
                account, malformed_reports=account.malformed_reports + 1
            )

        if channel not in CHANNELS:
            raise ValueError(
                f"Canal necunoscut: {channel!r}. Canalele valide sunt {CHANNELS}."
            )

        by_channel = dict(account.by_channel)
        current_channel = by_channel.get(channel, ChannelTotals())
        by_channel[channel] = ChannelTotals(
            bytes=current_channel.bytes + byte_count,
            messages=current_channel.messages + 1,
        )

        _store.incarnations[key] = replace(
            account,
            received_bytes=account.received_bytes + byte_count,
            received_messages=account.received_messages + 1,
            by_channel=by_channel,
        )


def record_unattributable(
    reason: str,
    byte_count: int = 0,
    agent_id: Optional[str] = None,
    channel: str = CHANNEL_OTHER,
) -> None:
    """
    Contabilizează octeți primiți care nu se pot pune pe seama nimănui.

    Un motiv necunoscut ridică ValueError în loc să deschidă tăcut o găleată
    nouă: motivele sunt alese din cod, dintr-o mulțime închisă, deci o valoare
    nouă e un bug, nu o stare de rulare. Aceeași regulă ca la canalele
    registrului de pe agent.

    La `unsized`, `byte_count` e zero pentru că dimensiunea nu e cunoscută — NU
    pentru că ar fi zero. De asta are motiv propriu: numărul de mesaje se vede,
    iar cine citește raportul știe că acolo lipsesc octeți, în loc să creadă că
    nu erau.

    `agent_id` se dă când cheia e cunoscută. Octeții lui lipsesc atunci de pe canal,
    deci suma canalului nu mai e tot ce a divulgat.
    """
    if reason not in UNATTRIBUTABLE_REASONS:
        raise ValueError(
            f"Motiv de neatribuire necunoscut: {reason!r}. "
            f"Motivele valide sunt {UNATTRIBUTABLE_REASONS}."
        )

    if byte_count < 0:
        raise ValueError(f"Numar de octeti negativ la neatribuit: {byte_count}.")

    with _lock:
        if agent_id is not None and channel in DISCLOSURE_CHANNELS:
            _store.partly_measured.add(agent_id)

        current = _store.unattributable.get(reason, UnattributableCounters())
        _store.unattributable[reason] = UnattributableCounters(
            messages=current.messages + 1,
            bytes=current.bytes + byte_count,
        )


def snapshot() -> Dict[str, Any]:
    """
    Fotografie coerentă a contabilității, luată sub lacăt.

    Toate motivele de neatribuire apar, inclusiv cele cu zero. Un zero afirmat e
    verificabil; o cheie lipsă nu se distinge de un motiv care n-a fost niciodată
    implementat.
    """
    with _lock:
        incarnations = dict(_store.incarnations)
        unattributable = dict(_store.unattributable)

    return {
        "incarnations": [
            {
                "agent_id": agent_id,
                "agent_instance_id": agent_instance_id,
                "received_bytes": account.received_bytes,
                "received_messages": account.received_messages,
                "reported_attempted_bytes": account.reported_attempted_bytes,
                "reported_delivered_bytes": account.reported_delivered_bytes,
                "received_bytes_at_last_report": account.received_bytes_at_last_report,
                "malformed_reports": account.malformed_reports,
            }
            for (agent_id, agent_instance_id), account in sorted(incarnations.items())
        ],
        "unattributable": {
            reason: {
                "messages": unattributable.get(reason, UnattributableCounters()).messages,
                "bytes": unattributable.get(reason, UnattributableCounters()).bytes,
            }
            for reason in UNATTRIBUTABLE_REASONS
        },
    }


# Verdictele reconcilierii, câte unul pentru fiecare stare a încadrării din
# METRICS.md §7.2. Sunt patru, nu două, pentru că „nu s-a comparat" nu e același
# lucru cu „s-a comparat și e bine": un agent care nu raportează încă e o stare
# de tranziție, unul care raportează greșit e o problemă.
VERDICT_WITHIN = "within_bounds"
VERDICT_BELOW = "below_lower_bound"
VERDICT_ABOVE = "above_upper_bound"
VERDICT_UNREPORTED = "unreported"

VERDICTS = (VERDICT_WITHIN, VERDICT_BELOW, VERDICT_ABOVE, VERDICT_UNREPORTED)


def reconcile(account: IncarnationAccount) -> Dict[str, Any]:
    """
    Compară un raport cu măsurătoarea care îi corespunde.

    Încadrarea din §7.2, cu numele scrise ca aritmetica lor:

        delivered_over_received   = raportat livrat − măsurat
        received_over_attempted   = măsurat − raportat plecat

    Pozitiv înseamnă margine ruptă, negativ înseamnă joc rămas. Direcțiile NU se
    contopesc într-o diferență absolută, pentru că descriu lucruri diferite:

        - `below_lower_bound` — serverul a primit mai puțin decât știe agentul că
          i-a fost livrat. Contabilitate stricată de o parte sau de alta.
        - `above_upper_bound` — serverul a primit mai mult decât a trimis
          agentul. Ori cineva trimite în numele lui, ori există un canal
          necontabilizat. Prima e o problemă de securitate, a doua invalidează
          numărătorul afirmației centrale. E direcția care trebuie tratată mult
          mai sever.

    Măsurătoarea comparată e cea de la momentul raportului, nu totalul de acum:
    anteturile poartă cifrele de dinaintea cererii care le-a adus.
    """
    measured = account.received_bytes_at_last_report
    attempted = account.reported_attempted_bytes
    delivered = account.reported_delivered_bytes

    if measured is None or attempted is None or delivered is None:
        return {
            "verdict": VERDICT_UNREPORTED,
            "compared_against_received_bytes": measured,
            "delivered_over_received": None,
            "received_over_attempted": None,
            "reported_undelivered_bytes": None,
        }

    # Când încarnarea a fost prinsă din mers, comparația se face pe CREȘTEREA de
    # la adopție încoace, pe ambele părți. Ce a fost înainte nu e o nepotrivire,
    # e o parte a încarnării pe care serverul n-a măsurat-o — și se raportează
    # ca atare, la `adoption`, nu se ascunde în verdict.
    if account.was_adopted:
        attempted -= account.adopted_attempted_bytes or 0
        delivered -= account.adopted_delivered_bytes or 0
        measured -= account.received_bytes_at_adoption or 0

    delivered_over_received = delivered - measured
    received_over_attempted = measured - attempted

    if received_over_attempted > 0:
        verdict = VERDICT_ABOVE
    elif delivered_over_received > 0:
        verdict = VERDICT_BELOW
    else:
        verdict = VERDICT_WITHIN

    return {
        "verdict": verdict,
        "compared_against_received_bytes": measured,
        "delivered_over_received": delivered_over_received,
        "received_over_attempted": received_over_attempted,
        # Ce a plecat de pe endpoint fără să primească vreun răspuns, după
        # propriile contoare ale agentului. Nu e o discrepanță: e volumul plecat
        # în gol, iar el explică o parte din jocul dintre cele două margini.
        "reported_undelivered_bytes": attempted - delivered,
    }


# Pragurile discrepanței (METRICS.md §7.3).
#
# Pragul e RELATIV, cu două condiții care trebuie îndeplinite simultan. Unul
# absolut, în octeți, ar fi zgomotos pentru un agent liniștit și complet orb
# pentru unul care trimite gigaocteți.
#
# Condiția întâi — peste câteva dimensiuni tipice de mesaj:
#     O cerere în zbor produce mereu o diferență mică și legitimă. Toleranța nu
#     e „un mesaj", ci câte mesaje pot fi simultan în zbor: azi dispecerul plus
#     bucla de heartbeat, plus decalajul de un mesaj al raportului. Trei.
#     Dimensiunea tipică o calculează serverul din propriile lui măsurători, NU
#     din ce declară agentul — un prag calibrat pe cifre raportate s-ar putea
#     lărgi singur exact când raportarea e stricată.
#
# Condiția a doua — peste o fracțiune din totalul livrat:
#     Face pragul să scaleze cu volumul, altfel un parc mare l-ar depăși din
#     zgomot iar unul mic n-ar ajunge la el niciodată.
#
# Fracțiunile diferă pe direcții, și asta e partea importantă:
#     `above_upper_bound` — serverul a primit mai mult decât a trimis agentul —
#     înseamnă ori trafic în numele lui, ori un canal necontabilizat. Prima e o
#     problemă de securitate, a doua invalidează numărătorul afirmației
#     centrale. E de cinci ori mai sensibilă decât cealaltă, deliberat.
IN_FLIGHT_MESSAGE_ALLOWANCE = 3
LOWER_BOUND_FRACTION = 0.05
UPPER_BOUND_FRACTION = 0.01


def typical_message_bytes(account: IncarnationAccount) -> Optional[float]:
    """
    Dimensiunea tipică a unui mesaj al acestei încarnări, din măsurători proprii.

    None când n-a sosit încă niciun mesaj: fără el nu există „tipic", iar o
    valoare implicită ghicită ar deveni pragul, adică exact ce încercăm să
    evităm.
    """
    if not account.received_messages:
        return None

    return account.received_bytes / account.received_messages


def threshold_breach(account: IncarnationAccount) -> Optional[Dict[str, Any]]:
    """
    Discrepanța acestei încarnări, dacă trece de prag. None altfel.

    Întoarce direcția, mărimea golului și pragul care a fost depășit, ca cel
    care citește să nu fie nevoit să recalculeze — și ca alarma și metrica să
    spună exact același lucru, din același loc.
    """
    comparison = reconcile(account)

    if comparison["verdict"] == VERDICT_WITHIN:
        return None
    if comparison["verdict"] == VERDICT_UNREPORTED:
        return None

    typical = typical_message_bytes(account)

    if typical is None:
        return None

    if comparison["verdict"] == VERDICT_ABOVE:
        gap = comparison["received_over_attempted"]
        fraction = UPPER_BOUND_FRACTION
    else:
        gap = comparison["delivered_over_received"]
        fraction = LOWER_BOUND_FRACTION

    # Baza fracțiunii e ce a măsurat serverul, nu ce raportează agentul. Într-o
    # discrepanță, cifra raportată e tocmai cea de care ne îndoim.
    volume_threshold = fraction * account.received_bytes
    message_threshold = IN_FLIGHT_MESSAGE_ALLOWANCE * typical

    if gap <= message_threshold or gap <= volume_threshold:
        return None

    return {
        "verdict": comparison["verdict"],
        "gap_bytes": gap,
        "message_threshold_bytes": round(message_threshold, 3),
        "volume_threshold_bytes": round(volume_threshold, 3),
        "typical_message_bytes": round(typical, 3),
    }


def reconciliation(agent_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Raportul de reconciliere: ce a măsurat serverul, față de ce declară agenții.

    Găleata de neatribuibil apare ÎNTOTDEAUNA întreagă, chiar și când raportul e
    filtrat pe un agent. Nu e o scăpare: octeții de acolo n-au proprietar prin
    definiție — dacă i-am putea filtra pe agent, n-ar mai fi neatribuibili. Un
    raport filtrat care i-ar ascunde ar sugera că pentru agentul acela nu există
    trafic necontabilizat, ceea ce nu se poate ști.
    """
    with _lock:
        incarnations = dict(_store.incarnations)
        unattributable = dict(_store.unattributable)

    rows = []
    verdict_counts = {verdict: 0 for verdict in VERDICTS}

    for (row_agent_id, instance_id), account in sorted(incarnations.items()):
        if agent_id is not None and row_agent_id != agent_id:
            continue

        comparison = reconcile(account)
        verdict_counts[comparison["verdict"]] += 1

        rows.append(
            {
                "agent_id": row_agent_id,
                "agent_instance_id": instance_id,
                "received_bytes": account.received_bytes,
                "received_messages": account.received_messages,
                "reported_attempted_bytes": account.reported_attempted_bytes,
                "reported_delivered_bytes": account.reported_delivered_bytes,
                "malformed_reports": account.malformed_reports,
                # Adoptia, declarata. Fara ea, „am prins incarnarea tarziu" si
                # „totul se potriveste" ar arata identic — am fi inlocuit o
                # alarma falsa cu o tacere falsa.
                #
                # unmeasured_before_adoption_bytes e divulgare reala pe care
                # ACEST server n-a masurat-o. Cifra vine de la agent, deci e
                # raportata, nu masurata; sta aici tocmai ca sa nu dispara din
                # numaratorul masurat fara sa spuna nimeni.
                "adoption": {
                    "adopted_mid_flight": account.was_adopted,
                    "unmeasured_before_adoption_bytes": (
                        account.adopted_attempted_bytes
                        if account.was_adopted
                        else None
                    ),
                },
                # Depasirea de prag, langa verdict. Verdictul spune daca
                # incadrarea e rupta; asta spune daca ruptura e mai mare decat
                # zgomotul cererilor in zbor. Alarma foloseste exact aceeasi
                # functie, ca log-ul si metrica sa nu poata spune lucruri
                # diferite despre aceeasi incarnare.
                "threshold_breach": threshold_breach(account),
                "received_bytes_by_channel": {
                    channel: account.by_channel.get(channel, ChannelTotals()).bytes
                    for channel in CHANNELS
                },
                **comparison,
            }
        )

    return {
        "scope": agent_id or "all_agents",
        "incarnations": rows,
        "verdicts": verdict_counts,
        "threshold_breaches": sum(1 for row in rows if row["threshold_breach"]),
        "adopted_mid_flight": sum(
            1 for row in rows if row["adoption"]["adopted_mid_flight"]
        ),
        # Cat a divulgat parcul inainte ca ACEST server sa apuce sa masoare.
        # Tipic: traficul de dinaintea ultimei reporniri de server. Zero
        # inseamna ca numaratorul masurat acopera tot ce s-a trimis.
        "unmeasured_before_adoption_bytes": sum(
            row["adoption"]["unmeasured_before_adoption_bytes"] or 0 for row in rows
        ),
        "unattributable": {
            "scope": "all_agents",
            "reasons": {
                reason: {
                    "messages": unattributable.get(
                        reason, UnattributableCounters()
                    ).messages,
                    "bytes": unattributable.get(reason, UnattributableCounters()).bytes,
                }
                for reason in UNATTRIBUTABLE_REASONS
            },
        },
    }


def measured_by_channel(agent_id: Optional[str] = None) -> Dict[str, Dict[str, int]]:
    """
    Octeții măsurați, adunați pe canale peste toate încarnările.

    E cifra pe care o cere METRICS.md §7: numărătorul afirmației centrale,
    **măsurat** — dar numai evenimentele și dovezile (§7.5). Controlul se
    raportează alături, ca prag (§1.4), iar înrolarea separat, pentru că e
    proporțională cu numărul de reporniri, nu cu fișierele.

    Adună peste încarnări, nu peste agenți: un agent care a repornit de zece ori
    a divulgat suma celor zece încarnări, iar cifra pe care o publicăm e cât a
    părăsit endpoint-ul, nu cât a părăsit ultima lui pornire.

    Ce NU intră aici: octeții din găleata de neatribuibil. Ei au fost primiți,
    dar nu se pot pune pe seama unui canal — serverul deduce canalul din cale, și
    o cerere neatribuită unei încarnări nu are cui să fie adăugată fără să strice
    o cheie. Se raportează separat, la §7.4, ca să nu dispară.
    """
    with _lock:
        incarnations = dict(_store.incarnations)

    totals = {channel: {"bytes": 0, "messages": 0} for channel in CHANNELS}

    for (row_agent_id, _instance), account in incarnations.items():
        if agent_id is not None and row_agent_id != agent_id:
            continue

        for channel in CHANNELS:
            channel_totals = account.by_channel.get(channel, ChannelTotals())
            totals[channel]["bytes"] += channel_totals.bytes
            totals[channel]["messages"] += channel_totals.messages

    return totals


def is_partly_measured(agent_id: Optional[str] = None) -> bool:
    """Dacă din divulgarea agentului, sau a oricăruia, lipsesc octeți de pe canale."""
    with _lock:
        if agent_id is None:
            return bool(_store.partly_measured)
        return agent_id in _store.partly_measured


def account_for(agent_id: str, agent_instance_id: str) -> Optional[IncarnationAccount]:
    """Contul unei încarnări, sau None dacă n-a trimis niciodată nimic."""
    with _lock:
        return _store.incarnations.get((agent_id, agent_instance_id))


def reset_for_tests() -> None:
    """
    Golește contabilitatea între teste.

    Contabilitatea e stare de proces, ca `agents_store`: fără
    golire, cifrele unei rulări de test s-ar aduna peste ale următoarei, iar
    testele ar trece sau ar cădea în funcție de ordinea în care rulează.
    """
    with _lock:
        _store.incarnations.clear()
        _store.unattributable.clear()
        _store.partly_measured.clear()
