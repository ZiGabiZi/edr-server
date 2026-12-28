"""
Depozitul persistent: evenimentele și registrul rulărilor, în aceeași bază.
===========================================================================

Ce se schimbă față de lista din memorie:
    `events_store` era o listă Python, iar deduplicarea un dicționar lângă ea.
    Amândouă mureau la repornire, ceea ce ținea ascunse trei probleme care
    devin, odată cu discul, cerințe de corectitudine — nu opțiuni:

    1. DEDUPLICAREA TREBUIE SĂ VINĂ DIN BAZĂ.
       `_events_by_client_id` se golea la repornire. Un agent care retransmite
       după un restart de server ar fi produs un al doilea rând pentru același
       eveniment, iar rândul acela ar fi dublat `file_size` în NUMITORUL
       metricii de divulgare. Retransmisiile se numără pe fir (METRICS.md §1.3,
       registrul le prinde) și acolo e locul lor — dar în depozit un eveniment
       are voie să existe o singură dată. Cele două cifre măsoară lucruri
       diferite, iar confuzia dintre ele umflă exact numitorul.

       De aici constrângerea UNIQUE pe `client_event_id`: nu o optimizare, ci
       invarianta pe care se sprijină o cifră publicată. Un eveniment fără
       `client_event_id` rămâne nededuplicat, prin construcție — NULL nu intră
       în coliziune cu NULL în SQLite, exact ca la garda `if event.client_event_id`
       de dinainte.

    2. `event_id` TREBUIE SĂ VINĂ DIN BAZĂ.
       `itertools.count(1)` repornea de la 1 la fiecare pornire a serverului,
       deci ar fi produs identificatori care se ciocnesc cu rândurile deja
       existente. AUTOINCREMENT, nu doar INTEGER PRIMARY KEY: al doilea reciclează
       rowid-uri după ștergerea rândului maxim, iar un identificator refolosit
       într-un depozit de măsurători e mai rău decât unul lipsă.

    3. REGISTRUL ETICHETELOR DE RULARE TRĂIEȘTE AICI, lângă evenimente.
       În memorie s-ar fi golit exact la repornirea care face refolosirea unei
       etichete probabilă și periculoasă. Vezi app/services/measurement_run.py
       pentru ce apără refuzul de refolosire.

Un singur proces — declarat, nu presupus (decizia D3):
    Conexiunea e una singură, deschisă leneș, partajată între thread-uri
    (`check_same_thread=False`) și serializată de un `threading.Lock` propriu.
    Lock-ul acela serializează THREAD-URI, nu procese. Serverul FastAPI rulează
    azi cu un singur worker, iar restul contabilității depinde de asta mai tare
    decât depozitul:

        - `wire_accounting` ține contoarele în memoria procesului. Cu doi
          workeri, aceeași încarnare ar fi numărată în două locuri, iar
          reconcilierea de la §7.4 ar raporta două jumătăți ca și cum ar fi
          două întreguri.
        - rularea curentă din `measurement_run` e tot per proces, deci doi
          workeri porniți în aceeași secundă ar eticheta evenimente cu două
          nume diferite.

    Ce garantează totuși SQLite peste procese, ca să nu se creadă mai mult sau
    mai puțin decât e: WAL permite mai mulți cititori simultan cu un scriitor,
    iar scrierile concurente se serializează prin blocajele lui proprii — deci
    baza nu se corupe dacă cineva pornește un al doilea proces. Ce NU rezultă de
    aici e că sistemul ar funcționa: partea stricată e contabilitatea din
    memorie, nu fișierul.

    WAL e ales pentru cititor-care-nu-blochează-scriitorul, nu pentru
    concurență între procese. `GET /api/metrics/disclosure` citește tot tabelul;
    fără WAL, citirea aceea ar bloca ingestia de evenimente exact în timpul unei
    măsurători.

De ce synchronous=FULL aici, ca și în coada agentului:
    Oglinda cu edr-agent/services/event_spool.py e deliberată, dar nu oarbă.
    În modul WAL, NORMAL sincronizează jurnalul pe disc doar la checkpoint, nu
    la fiecare commit: baza rămâne întreagă, dar după o pană de curent sau un
    crash al sistemului de operare ultimele tranzacții confirmate se pot anula.
    Coada agentului a folosit inițial NORMAL și a trecut pe FULL din cauza
    asta: o ștergere anulată doar retrimite evenimentul, iar `client_event_id
    UNIQUE` refuză dublura, dar o adăugare anulată e o pierdere tăcută.
    Detecția s-a încheiat deja, iar `client_event_id` e un UUID aleator, deci
    serverul nu poate vedea golul. Aici nu mai
    există a doua copie — agentul șterge după confirmare, deci serverul e
    singurul loc unde mai stă. Coada tăiată de o cădere de curent ar micșora
    tăcut numărătorul unei măsurători, adică exact felul de eroare împotriva
    căruia e construit tot traseul. Un fsync per eveniment e ieftin la debitul
    de aici.

Ce NU persistă, și de ce:
    - `agents_store` rămâne volatil. Motivul e scris în auth_service.py: cheile
      au fost scoase din el tocmai pentru că se golește la repornire, iar
      agenții se re-înregistrează singuri prin directiva reregister. Persistat
      acum, ar contrazice o decizie deja luată și ar readuce cheile în raza
      rutei publice GET /api/agents.
    - `wire_accounting` rămâne per încarnare, în memorie (decizia D3).

Forma rândului — coloane promovate peste un payload JSON:
    Adevărul e `payload`: dicționarul evenimentului, serializat întreg.
    Coloanele `run_id`, `agent_id`, `client_event_id`, `received_at` sunt copii
    derivate din el la inserare, ca filtrarea să se facă în SQL, nu în Python.
    Ordinea contează: un depozit care poate întoarce doar tot tabelul ar obliga
    metrica să filtreze în memorie, adică ar anula motivul pentru care datele au
    ajuns pe disc.

    Schema NU e normalizată complet, și e o alegere: forma evenimentului urmează
    contractul de fir, care crește (blocul `disclosure` a apărut în v5). Un tabel
    cu o coloană per câmp ar cere o migrare la fiecare creștere a contractului,
    iar migrarea aceea ar atinge date de măsurătoare deja publicate.
"""

import json
import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


_BASE_DIR = Path(__file__).resolve().parent.parent.parent

DEFAULT_DB_PATH = _BASE_DIR / "edr_server.db"

# Calea se poate muta din mediu. Util pentru o măsurătoare care vrea o bază
# curată, fără să șteargă istoricul: o rulare nouă separă logic datele, un
# fișier separat le separă fizic. Prima e regula, a doua e pentru cazul în care
# vrei să poți arhiva un experiment ca fișier.
DB_PATH_ENV = "EDR_SERVER_DB"

# Baza pe care o folosesc testele. Nu atinge discul deloc, deci suita nu poate
# lăsa în urmă un fișier în rădăcina repo-ului și nu poate duce evenimente
# dintr-o rulare a suitei în următoarea.
IN_MEMORY = ":memory:"


_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS events (
        event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id          TEXT NOT NULL,
        agent_id        TEXT NOT NULL,
        client_event_id TEXT UNIQUE,
        received_at     TEXT NOT NULL,
        payload         TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_events_run_id ON events (run_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_events_agent_id ON events (agent_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS measurement_runs (
        run_id    TEXT PRIMARY KEY,
        source    TEXT NOT NULL,
        opened_at TEXT NOT NULL
    )
    """,
    # Instantaneul de reputație pe care a rulat fiecare rulare (`METRICS.md` §8).
    #
    # De ce un tabel NOU și nu o coloană în `measurement_runs`: nu există niciun
    # mecanism de migrare aici, iar `CREATE TABLE IF NOT EXISTS` e aditiv pe o
    # bază deja scrisă — `ALTER TABLE` n-ar fi. O bază de evenimente existentă
    # capătă tabelul gol la prima deschidere și nimic nu se pierde.
    #
    # De ce pe RULARE și nu pe eveniment: identitatea instantaneului nu e o
    # proprietate a evenimentului. Conexiunea la depozit se deschide o dată per
    # proces, `immutable=1` e promisiunea că fișierul nu se schimbă dedesubt, iar
    # o etichetă de rulare nu poate fi redeschisă (cheia primară de mai sus o
    # refuză) — deci o rulare vede exact un instantaneu. Repetată pe fiecare
    # eveniment, lista surselor ar fi aceeași repetiție pe care schema de
    # reputație a refuzat-o stocând sursa ca întreg.
    #
    # `fingerprint` are coloana lui, deși apare și în `identity`: e singura
    # întrebare pusă des — „ce a citit serverul când a produs cifra asta" — și
    # singura pe care o divergență o poate semnala fără să despacheteze JSON.
    """
    CREATE TABLE IF NOT EXISTS run_reputation (
        run_id      TEXT NOT NULL PRIMARY KEY,
        recorded_at TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        identity    TEXT NOT NULL
    )
    """,
    # Memoria parcului: pe ce mașini s-a văzut fiecare conținut (decizia M2).
    #
    # De ce PERECHI și nu un contor pe hash: un contor incrementat nu se poate
    # reconstrui ca „agenți distincți", iar a doua atingere a aceluiași fișier pe
    # aceeași mașină l-ar umfla — o mașină care rescrie un fișier de 500 de ori ar
    # arăta ca un parc. Cu cheia primară pe pereche, numărul e corect prin
    # construcție, nu prin grija apelantului: aceeași apărare ca `ON CONFLICT` pe
    # `client_event_id`.
    #
    # `WITHOUT ROWID` din același motiv ca la tabelul de reputație: cheia primară
    # E identitatea rândului, deci un rowid separat ar fi un al doilea index peste
    # aceleași date.
    #
    # `first_seen` și `last_seen` există de la început, deși niciun scor nu le
    # folosește azi (M3). Vechimea intră în scor împreună cu prevalența — prezent
    # pe 400 de mașini de trei luni nu înseamnă același lucru cu apărut pe 50 în
    # zece minute. Costul unei coloane nefolosite e spațiu; costul uneia lipsă e
    # un istoric care nu se poate reface retroactiv.
    """
    CREATE TABLE IF NOT EXISTS prevalence (
        sha256     BLOB NOT NULL,
        agent_id   TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen  TEXT NOT NULL,

        CHECK (length(sha256) = 32),

        PRIMARY KEY (sha256, agent_id)
    ) WITHOUT ROWID
    """,
    # Numitorul lui `agents` — câte mașini au raportat vreodată un fișier cu hash.
    #
    # Indexul e pe coloana de cardinalitate MICĂ, deci e mic el însuși, și
    # transformă `COUNT(DISTINCT agent_id)` dintr-o scanare a tabelului într-una a
    # index-ului. Fără el, numitorul ar costa O(rânduri) la fiecare eveniment,
    # adică exact forma respinsă la M1 — doar mutată de pe hash pe agent.
    """
    CREATE INDEX IF NOT EXISTS idx_prevalence_agent ON prevalence (agent_id)
    """,
    # Starea memoriei la DESCHIDEREA unei rulări (M5).
    #
    # Registrul de prevalență nu se amprentează: se schimbă în timpul rulării,
    # deci o amprentă ar fi falsă înainte ca rularea să se termine. Ce se poate
    # declara e poziția de plecare. Fără ea, două rulări cu aceleași evenimente și
    # memorii de plecare diferite ar publica cifre incomparabile, fără ca nimic să
    # spună de ce.
    """
    CREATE TABLE IF NOT EXISTS run_prevalence (
        run_id          TEXT NOT NULL PRIMARY KEY,
        recorded_at     TEXT NOT NULL,
        distinct_hashes INTEGER NOT NULL,
        agents          INTEGER NOT NULL
    )
    """,
    # Plicul de pe fir al fiecărui eveniment: octeții corpului cererii care l-a
    # CREAT, consemnați de server la primire (edr-server#14).
    #
    # De ce există: numărătorul publicat e măsurat pe fir, iar numitorul
    # always-upload are nevoie de același plic, măsurat cu aceeași riglă. Fără
    # tabelul acesta, singurul plic per eveniment era reserializarea celui
    # STOCAT — mai lungă cu tot ce adaugă serverul — iar numitorul ieșea umflat,
    # exact în direcția care flatează protocolul.
    #
    # De ce un tabel și nu o coloană: același motiv ca la `run_reputation`, nu
    # există mecanism de migrare, iar `CREATE TABLE IF NOT EXISTS` e aditiv pe o
    # bază deja scrisă. Evenimentele de dinainte rămân fără rând, iar metrica le
    # raportează ca gol, nu le inventează un plic.
    #
    # De ce nu un câmp în payload: ar intra în reserializare, deci ar umfla
    # tocmai plicul estimat, și în răspunsul rutei, care e contract.
    #
    # Nu e circularitatea de la METRICS.md §7.6: acolo valoarea ar fi trebuit să
    # călătorească ÎN mesaj; aici serverul o observă din afara lui.
    """
    CREATE TABLE IF NOT EXISTS event_wire (
        event_id   INTEGER NOT NULL PRIMARY KEY,
        body_bytes INTEGER NOT NULL,

        CHECK (body_bytes > 0)
    )
    """,
    # Decizia benzii minime la T0, pentru fiecare eveniment cu hash (P2.6, B6).
    #
    # De ce un tabel și nu un bloc în payload: evenimentul stocat se întoarce în
    # răspunsul rutei, care e contract (`event_create_response.event`). Un bloc
    # `band` acolo ar urca pe fir și ar cere o versiune nouă de contract, deși
    # agentul are nevoie doar de `next_action`. Același precedent ca `event_wire`:
    # ajunge în depozit, nu în răspuns.
    #
    # `prior_sighting` stă aici și nu în blocul `prevalence` din același motiv:
    # blocul acela e pe fir (v9). E intrarea benzii, nu dovadă pentru agent.
    #
    # `CHECK` pe vocabular: o decizie scrisă greșit ar intra tăcut într-o
    # celulă pe care tabelul publicat n-o cunoaște.
    """
    CREATE TABLE IF NOT EXISTS event_band (
        event_id       INTEGER NOT NULL PRIMARY KEY,
        policy         TEXT NOT NULL,
        decision       TEXT NOT NULL,
        prior_sighting INTEGER NOT NULL,

        CHECK (decision IN
            ('close_threat', 'hold', 'escalate', 'inherit', 'close_known')),
        CHECK (prior_sighting IN (0, 1))
    )
    """,
    # Evenimentele care aveau la sosire un verdict valabil pentru agentul lor
    # (`close_verdict`, contracts/PROTOCOL.md §5.2). `request_id` e cererea a cărei
    # dovadă a dat verdictul.
    #
    # Tabel separat, nu o decizie nouă în `event_band`: politica benzii și pragurile
    # fixate pe tabelul ei rămân neschimbate.
    """
    CREATE TABLE IF NOT EXISTS event_close_verdict (
        event_id   INTEGER NOT NULL PRIMARY KEY,
        request_id TEXT NOT NULL
    )
    """,
    # Sosirile cu un `client_event_id` cunoscut, dar cu alt `sha256`.
    #
    # Deduplicarea păstrează rândul vechi, deci fără tabelul acesta hash-ul al
    # doilea n-ar lăsa nicio urmă: agentul primește 200 cu evenimentul dintâi.
    # `event_id` e al evenimentului păstrat, `run_id` și `agent_id` sunt ale
    # sosirii, iar `sha256` e cel primit (NULL dacă a venit fără hash).
    """
    CREATE TABLE IF NOT EXISTS event_id_conflicts (
        conflict_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id          TEXT NOT NULL,
        received_at     TEXT NOT NULL,
        client_event_id TEXT NOT NULL,
        event_id        INTEGER NOT NULL,
        agent_id        TEXT NOT NULL,
        sha256          TEXT
    )
    """,
    # Cererile de dovezi trimise agenților. Regulile sunt în disclosure_requests.py.
    #
    # `opened_at` e momentul în care cererea a intrat la rând, `first_sent_at` cel
    # în care a plecat prima oară, iar `closed_at` cel în care s-a încheiat.
    # `closed_run_id` și `answer_bytes` țin rularea și corpul răspunsului: din ele
    # se pot reface octeții T1 ai fiecărui endpoint după o repornire.
    #
    # `outcome` nu are CHECK pe vocabular, spre deosebire de `event_band`. Lista
    # crește odată cu treptele, iar un CHECK nu se poate schimba pe o bază deja
    # scrisă; o verifică modulul, la scriere.
    """
    CREATE TABLE IF NOT EXISTS disclosure_requests (
        request_id      TEXT NOT NULL PRIMARY KEY,
        sha256          BLOB NOT NULL,
        extension_class TEXT NOT NULL,
        tier            TEXT NOT NULL,
        agent_id        TEXT NOT NULL,
        client_event_id TEXT NOT NULL,
        confirmation    INTEGER NOT NULL,
        opened_at       TEXT NOT NULL,
        first_sent_at   TEXT,
        closed_at       TEXT,
        outcome         TEXT,
        closed_run_id   TEXT,
        answer_bytes    INTEGER,

        CHECK (length(sha256) = 32),
        CHECK (confirmation IN (0, 1)),
        CHECK ((closed_at IS NULL) = (outcome IS NULL)),
        CHECK ((closed_at IS NULL) = (closed_run_id IS NULL)),
        CHECK (answer_bytes > 0)
    )
    """,
    # O singură cerere deschisă pe conținut. Regula stă în bază, nu doar în cod:
    # doi agenți care raportează același fișier în aceeași secundă produc una.
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_disclosure_requests_open
    ON disclosure_requests (sha256, extension_class) WHERE closed_at IS NULL
    """,
    # Cererile încheiate ale unui conținut, citite la fiecare alegere a agentului.
    """
    CREATE INDEX IF NOT EXISTS idx_disclosure_requests_closed
    ON disclosure_requests (sha256, extension_class) WHERE closed_at IS NOT NULL
    """,
    # Cât au costat cererile puse în răspunsurile la heartbeat, pe rularea în care au
    # plecat. Tabel separat, nu coloane pe cerere: una se repetă la fiecare heartbeat
    # până la răspuns, iar între timp rularea se poate schimba.
    """
    CREATE TABLE IF NOT EXISTS sent_requests (
        run_id   TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        requests INTEGER NOT NULL,
        bytes    INTEGER NOT NULL,

        PRIMARY KEY (run_id, agent_id),
        CHECK (requests > 0),
        CHECK (bytes > 0)
    )
    """,
    # Ultimul eveniment prin care fiecare agent a raportat un conținut. Regulile
    # sunt în content_state.py.
    #
    # `prevalence` nu ajunge: cererea numește un eveniment, iar același sha256 cu
    # altă clasă de extensie e alt conținut.
    """
    CREATE TABLE IF NOT EXISTS content_reports (
        sha256          BLOB NOT NULL,
        extension_class TEXT NOT NULL,
        agent_id        TEXT NOT NULL,
        client_event_id TEXT NOT NULL,
        reported_at     TEXT NOT NULL,

        CHECK (length(sha256) = 32),

        PRIMARY KEY (sha256, extension_class, agent_id)
    ) WITHOUT ROWID
    """,
    # Conținuturile sosite cât depozitul de reputație nu răspundea. Regulile sunt în
    # held_contents.py. `event_band` păstrează decizia `hold` a fiecărui eveniment;
    # aici stă ce s-a aflat după aceea despre conținut.
    """
    CREATE TABLE IF NOT EXISTS held_contents (
        sha256          BLOB NOT NULL,
        extension_class TEXT NOT NULL,
        held_at         TEXT NOT NULL,
        released_at     TEXT,
        disposition     TEXT,

        CHECK (length(sha256) = 32),
        CHECK ((released_at IS NULL) = (disposition IS NULL)),

        PRIMARY KEY (sha256, extension_class)
    ) WITHOUT ROWID
    """,
    # Vectorii T1 primiți. Agentul, conținutul și momentul se citesc din cerere.
    #
    # Se păstrează octeții, nu vectorul decodat: din ei se poate recalcula verdictul
    # cu alte reguli, iar doi agenți se compară octet cu octet.
    """
    CREATE TABLE IF NOT EXISTS t1_evidence (
        request_id        TEXT NOT NULL PRIMARY KEY,
        vector            BLOB NOT NULL,
        extractor_version TEXT NOT NULL,

        CHECK (length(vector) BETWEEN 1 AND 128)
    )
    """,
    # Ce a arătat fiecare dovadă venită după prima, pentru același fișier. Regulile
    # sunt în evidence.py; rularea și agentul se citesc din cerere.
    """
    CREATE TABLE IF NOT EXISTS evidence_comparisons (
        request_id TEXT NOT NULL PRIMARY KEY,
        result     TEXT NOT NULL
    ) WITHOUT ROWID
    """,
    # Verdictele motorului. Cheia e cea din contracts/PROTOCOL.md §3.6: aceeași
    # dovadă, judecată de alt motor sau cu alte reguli, dă alt rând.
    #
    # request_id spune din dovada cui vine verdictul.
    """
    CREATE TABLE IF NOT EXISTS verdicts (
        sha256          BLOB NOT NULL,
        extension_class TEXT NOT NULL,
        engine          TEXT NOT NULL,
        ruleset         TEXT NOT NULL,
        tier            TEXT NOT NULL,
        verdict         TEXT NOT NULL,
        score           INTEGER NOT NULL,
        indicators      TEXT NOT NULL,
        request_id      TEXT NOT NULL,
        decided_at      TEXT NOT NULL,

        PRIMARY KEY (sha256, extension_class, engine, ruleset, tier),
        CHECK (length(sha256) = 32)
    ) WITHOUT ROWID
    """,
    # Starea fiecărui conținut trimis la analiză, una pentru tot parcul.
    # Vocabularul nu are CHECK din același motiv ca la cereri: crește cu treptele.
    """
    CREATE TABLE IF NOT EXISTS content_states (
        sha256          BLOB NOT NULL,
        extension_class TEXT NOT NULL,
        state           TEXT NOT NULL,
        changed_at      TEXT NOT NULL,

        CHECK (length(sha256) = 32),

        PRIMARY KEY (sha256, extension_class)
    ) WITHOUT ROWID
    """,
)


_INSERT_EVENT = """
    INSERT INTO events (run_id, agent_id, client_event_id, received_at, payload)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (client_event_id) DO NOTHING
"""

_INSERT_EVENT_WIRE = """
    INSERT INTO event_wire (event_id, body_bytes) VALUES (?, ?)
"""

_INSERT_EVENT_BAND = """
    INSERT INTO event_band (event_id, policy, decision, prior_sighting)
    VALUES (?, ?, ?, ?)
"""

_INSERT_CLOSE_VERDICT = """
    INSERT INTO event_close_verdict (event_id, request_id) VALUES (?, ?)
"""


_INSERT_EVENT_ID_CONFLICT = """
    INSERT INTO event_id_conflicts
        (run_id, received_at, client_event_id, event_id, agent_id, sha256)
    VALUES (?, ?, ?, ?, ?, ?)
"""


# Ce primește `insert_event` ca să încheie un eveniment cu hash: din conexiune și
# prevalența citită în tranzacție, evenimentul de stocat, rândul benzii și cererea
# care a dat verdictul, dacă unul închide evenimentul.
Completion = Callable[
    [sqlite3.Connection, Dict[str, Any]],
    Tuple[Dict[str, Any], Optional[Dict[str, Any]], Optional[str]],
]


class EventStoreError(RuntimeError):
    """Depozitul nu a putut fi deschis sau interogat."""


_lock = threading.Lock()
_connection: Optional[sqlite3.Connection] = None
_db_path: Optional[str] = None

# Avertismentele despre ce scrie tranzacția în curs. Sub `_lock`, ca ea.
_held_warnings: List[Tuple[logging.Logger, str, Tuple[Any, ...]]] = []


def configured_path() -> str:
    """Calea bazei, din mediu dacă e dată, altfel cea implicită."""
    return os.environ.get(DB_PATH_ENV) or str(DEFAULT_DB_PATH)


def _connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path, check_same_thread=False)

    # WAL nu se poate activa pe o bază din memorie, iar încercarea nu e o
    # eroare: acolo nu există jurnal de refăcut și nici cititori de deblocat.
    if path != IN_MEMORY:
        Path(path).parent.mkdir(parents=True, exist_ok=True)

        (mode,) = connection.execute("PRAGMA journal_mode=WAL").fetchone()

        if mode.lower() != "wal":
            # Nu oprim serverul pentru asta: un depozit în mod rollback
            # funcționează, doar că o citire lungă a metricii va bloca
            # ingestia. Dar tăcerea ar face ca lentoarea de mai târziu să pară
            # inexplicabilă.
            logger.warning(
                "The event store could not switch to WAL (journal_mode=%s). "
                "Reads will block writes; check the filesystem hosting %s.",
                mode,
                path,
            )

        connection.execute("PRAGMA synchronous=FULL")

    for statement in _SCHEMA:
        connection.execute(statement)

    connection.commit()

    return connection


def _connection_locked() -> sqlite3.Connection:
    """Conexiunea partajată, deschisă la prima nevoie. Cere _lock deținut."""
    global _connection, _db_path

    if _connection is None:
        _db_path = configured_path()

        try:
            _connection = _connect(_db_path)
        except (sqlite3.Error, OSError) as error:
            raise EventStoreError(
                f"Could not open the event store at {_db_path}: {error}"
            ) from error

        logger.info("Event store opened at %s.", _db_path)

    return _connection


def warn_after_commit(source: logging.Logger, message: str, *arguments: Any) -> None:
    """
    Scrie avertismentul în jurnal abia după ce tranzacția în curs e confirmată.

    Pentru avertismentele despre ce s-a scris în bază. Altfel, dacă tranzacția se
    anulează, jurnalul ar anunța un verdict care nu există, din nou la fiecare
    reîncercare a agentului. Se cheamă numai din interiorul unei tranzacții.

    Jurnalul rămâne pentru oameni: dacă serverul cade imediat după confirmare,
    avertismentul se pierde, iar verdictul e doar în bază.
    """
    _held_warnings.append((source, message, arguments))


@contextmanager
def _writing() -> Iterator[None]:
    """Ține lacătul cât se scrie; avertismentele ies după eliberarea lui."""
    with _lock:
        yield
        confirmed = _held_warnings.copy()
        _held_warnings.clear()

    for source, message, arguments in confirmed:
        source.warning(message, *arguments)


def _roll_back_locked(connection: sqlite3.Connection) -> None:
    """Anulează tranzacția, cu tot cu avertismentele despre ce scrisese."""
    _held_warnings.clear()
    connection.rollback()


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """
    Conexiunea depozitului, cu lacătul deținut, pentru mai mulți pași care se
    confirmă împreună sau deloc.

    Înăuntru nu se cheamă celelalte funcții publice de aici: `_lock` nu e
    reentrant, deci s-ar aștepta la nesfârșit.
    """
    with _writing():
        connection = _connection_locked()

        try:
            yield connection
            connection.commit()
        except BaseException as error:
            # Orice excepție, din același motiv ca la insert_event: conexiunea e
            # comună, deci o tranzacție rămasă deschisă ar confirma-o altcineva.
            _roll_back_locked(connection)

            if isinstance(error, sqlite3.Error):
                raise EventStoreError(f"The transaction failed: {error}") from error

            raise


def _row_to_event(event_id: int, payload: str) -> Dict[str, Any]:
    """
    Reface dicționarul evenimentului dintr-un rând.

    `event_id` se pune la sfârșit, ca în forma dinainte de persistență, unde
    era atribuit după construirea dicționarului. Ordinea cheilor nu schimbă
    nicio cifră, dar schimbă diff-ul oricărui răspuns comparat cu unul vechi.
    """
    event: Dict[str, Any] = json.loads(payload)
    event["event_id"] = event_id

    return event


def insert_event(
    event: Dict[str, Any],
    body_bytes: Optional[int] = None,
    complete: Optional[Completion] = None,
) -> Dict[str, Any]:
    """
    Persistă un eveniment și îi întoarce forma stocată, cu event_id din bază.

    Tot ce lasă în urmă o primă sosire — vederea din registrul de prevalență,
    evenimentul, plicul, decizia benzii și închiderea printr-un verdict — se scrie
    într-o SINGURĂ tranzacție, sub același lacăt. Cât vederea avea commit-ul ei,
    înaintea evenimentului, o inserare picată lăsa în registru un conținut fără
    eveniment, iar următoarea sosire a lui, retransmisie sau altă mașină, primea
    `inherit` fără ca cineva să-l fi escaladat.

    `complete` există fiindcă decizia depinde de ce se citește înăuntrul
    tranzacției. Se cheamă numai pentru un eveniment nou cu `sha256`, primește
    prevalența de după vedere (`agents`, `park_agents`, `first_seen`,
    `prior_sighting`) și întoarce evenimentul de stocat, rândul benzii
    (`policy`, `decision`, `prior_sighting`) sau `None` și cererea a cărei dovadă
    a dat verdictul care îl închide, sau `None`. Primește și conexiunea,
    ca să poată scrie în aceeași tranzacție. Rulează cu lacătul DEȚINUT: nu are
    voie să cheme funcțiile publice ale depozitului, fiindcă `_lock` nu e
    reentrant. Fără `complete` nu se înregistrează nicio vedere.

    `body_bytes` e plicul de pe fir: octeții corpului cererii care a adus
    evenimentul. Se consemnează în `event_wire`, nu în payload, și NUMAI când
    inserarea chiar a creat rândul. La o retransmisie rămâne valoarea primei
    sosiri, ca dispoziția și prevalența: retransmisiile se numără doar în
    numărătorul măsurat, deci asimetria care rămâne poate face protocolul să
    pară cel mult mai scump, niciodată mai ieftin. `None` sau zero — corp fără
    dimensiune declarată — nu lasă niciun rând, iar metrica raportează golul.

    Dacă `client_event_id` există deja, se întoarce evenimentul care era deja
    acolo, neschimbat, iar registrul de prevalență nu se atinge: o retransmisie
    nu e o vedere nouă. Deduplicarea se caută ÎNTÂI, sub același lacăt cu
    scrierea, deci nu lasă o fereastră între căutare și inserare. ON CONFLICT
    rămâne dedesubt pentru ce nu acoperă lacătul, un al doilea proces pe aceeași
    bază; țintește explicit constrângerea, fiindcă un INSERT OR IGNORE ar fi
    înghițit la fel de tăcut și o violare de NOT NULL, adică un eveniment
    pierdut fără nicio urmă.

    Un `client_event_id` cunoscut, dar cu ALT `sha256`, nu e o retransmisie:
    agentul generează identificatorul odată cu hash-ul, deci e un agent stricat
    sau unul care minte. Se întoarce tot rândul vechi, dar sosirea rămâne în
    `event_id_conflicts` și în jurnal.

    Deduplicarea e GLOBALĂ, peste toate rulările, nu în interiorul rulării
    curente. Ea descrie firul, nu experimentul: o retransmisie e același
    eveniment chiar dacă sosește după ce s-a deschis o rulare nouă. Nu poate
    goli din greșeală o măsurătoare repetată, pentru că agentul generează un
    uuid4 nou la fiecare detecție.
    """
    client_event_id = event.get("client_event_id")

    with _writing():
        connection = _connection_locked()

        try:
            existing = _event_by_client_id_locked(connection, client_event_id)

            if existing is None:
                stored = _insert_new_event_locked(
                    connection, event, body_bytes, complete
                )

                if stored is not None:
                    connection.commit()
                    return stored

                # Alt proces a inserat același identificator după căutarea de
                # mai sus. Vederea de acum e a unei retransmisii, deci se anulează.
                _roll_back_locked(connection)
                existing = _event_by_client_id_locked(connection, client_event_id)

            if existing is None:
                # Nu s-a inserat nimic și nici nu se găsește un rând care să
                # explice de ce. Singura cauză plauzibilă ar fi o ștergere
                # concurentă, adică o presupunere ruptă — de raportat, nu de
                # întors ca None către rută.
                raise EventStoreError(
                    "The insert was skipped as a duplicate, but no existing event "
                    "carries that client_event_id"
                )

            conflict = not _same_content(existing.get("sha256"), event.get("sha256"))

            if conflict:
                connection.execute(
                    _INSERT_EVENT_ID_CONFLICT,
                    (
                        event["run_id"],
                        event["received_at"],
                        client_event_id,
                        existing["event_id"],
                        event["agent_id"],
                        event.get("sha256"),
                    ),
                )
                connection.commit()
        except BaseException as error:
            # Orice excepție, nu doar cele SQLite: conexiunea e comună, deci o
            # tranzacție lăsată deschisă ar fi confirmată de următorul commit al
            # altcuiva, cu tot cu vederea evenimentului care n-a mai ajuns.
            _roll_back_locked(connection)

            if isinstance(error, sqlite3.Error):
                raise EventStoreError(f"Could not store event: {error}") from error

            raise

    if conflict:
        # `%r`, fiindcă identificatorii vin de la agent: un sfârșit de linie în
        # ei ar fabrica o linie de jurnal.
        logger.warning(
            "Event %d was sent again with a different sha256 (client_event_id=%r, "
            "stored agent=%r sha256=%r, received agent=%r sha256=%r). The stored "
            "event was kept and the received hash was not recorded as a sighting.",
            existing["event_id"],
            client_event_id,
            existing.get("agent_id"),
            existing.get("sha256"),
            event["agent_id"],
            event.get("sha256"),
        )

    return existing


def _insert_new_event_locked(
    connection: sqlite3.Connection,
    event: Dict[str, Any],
    body_bytes: Optional[int],
    complete: Optional[Completion],
) -> Optional[Dict[str, Any]]:
    """
    Scrie tot ce lasă în urmă o primă sosire, FĂRĂ commit. Cere _lock deținut.

    `None` dacă inserarea a fost sărită ca duplicat.
    """
    band: Optional[Dict[str, Any]] = None
    closed_by: Optional[str] = None
    digest = event.get("sha256")

    if digest is not None and complete is not None:
        # Forma hash-ului e garantată de validatorul din `EventCreateRequest`
        # (v7), deci o excepție aici ar însemna că un eveniment a ajuns în
        # serviciu fără să treacă prin schemă — presupunere ruptă, care trebuie
        # să se audă, nu să fie îmbrăcată într-o valoare plauzibilă.
        sighting = _record_and_count_sighting_locked(
            connection, bytes.fromhex(digest), event["agent_id"], event["received_at"]
        )
        event, band, closed_by = complete(connection, sighting)

    cursor = connection.execute(
        _INSERT_EVENT,
        (
            event["run_id"],
            event["agent_id"],
            event.get("client_event_id"),
            event["received_at"],
            json.dumps(event, ensure_ascii=False, default=str),
        ),
    )

    if cursor.rowcount != 1:
        return None

    event_id = cursor.lastrowid

    # În aceeași tranzacție: un eveniment stocat fără plicul lui ar arăta ca
    # unul de dinainte de event_wire, iar golul raportat ar descrie o cădere a
    # depozitului ca pe o limită a istoricului.
    if body_bytes:
        connection.execute(_INSERT_EVENT_WIRE, (event_id, int(body_bytes)))

    if band is not None:
        connection.execute(
            _INSERT_EVENT_BAND,
            (
                event_id,
                band["policy"],
                band["decision"],
                1 if band["prior_sighting"] else 0,
            ),
        )

    if closed_by is not None:
        connection.execute(_INSERT_CLOSE_VERDICT, (event_id, closed_by))

    return {**event, "event_id": event_id}


def _same_content(stored: Optional[str], received: Optional[str]) -> bool:
    """Același hash, indiferent de litere mari sau mici. Absența e și ea o valoare."""
    if stored is None or received is None:
        return stored is received

    return stored.lower() == received.lower()


def event_id_conflicts(run_id: Optional[str] = None) -> int:
    """
    Câte sosiri au purtat un `client_event_id` cunoscut, dar alt `sha256`.

    Se numără sosirile, în rularea în care au venit, nu în cea a evenimentului
    păstrat: conflictul e ceva ce s-a întâmplat acum.
    """
    query = "SELECT COUNT(*) FROM event_id_conflicts"
    parameters: tuple = ()

    if run_id is not None:
        query += " WHERE run_id = ?"
        parameters = (run_id,)

    with _lock:
        connection = _connection_locked()

        try:
            (count,) = connection.execute(query, parameters).fetchone()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not count conflicts: {error}") from error

    return count


def _event_by_client_id_locked(
    connection: sqlite3.Connection, client_event_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    if not client_event_id:
        return None

    row = connection.execute(
        "SELECT event_id, payload FROM events WHERE client_event_id = ?",
        (client_event_id,),
    ).fetchone()

    return _row_to_event(row[0], row[1]) if row else None


def event_by_client_id(client_event_id: str) -> Optional[Dict[str, Any]]:
    """Evenimentul deja stocat sub identificatorul dat de agent, dacă există."""
    with _lock:
        connection = _connection_locked()

        try:
            return _event_by_client_id_locked(connection, client_event_id)
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read event: {error}") from error


def all_events(run_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Evenimentele stocate, în ordinea în care au fost primite.

    `run_id` restrânge la o singură rulare de măsurătoare. Filtrarea se face în
    SQL, nu peste lista întoarsă: pe un depozit care se acumulează peste
    săptămâni, o metrică ce ar citi tot ca să arunce aproape tot ar plăti
    întregul istoric la fiecare interogare.
    """
    query = "SELECT event_id, payload FROM events"
    parameters: tuple = ()

    if run_id is not None:
        query += " WHERE run_id = ?"
        parameters = (run_id,)

    query += " ORDER BY event_id"

    with _lock:
        connection = _connection_locked()

        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read events: {error}") from error

    return [_row_to_event(event_id, payload) for event_id, payload in rows]


def envelope_bytes_by_event(run_id: Optional[str] = None) -> Dict[int, int]:
    """
    Plicul de pe fir al evenimentelor care îl au, `event_id → body_bytes`.

    `run_id` restrânge la o singură rulare, ca `all_events`, iar filtrarea se
    face tot în SQL. Evenimentele fără rând lipsesc din dicționar — nu primesc
    zero, pentru că zero ar fi un plic, nu absența unuia.
    """
    query = "SELECT w.event_id, w.body_bytes FROM event_wire AS w"
    parameters: tuple = ()

    if run_id is not None:
        query += " JOIN events AS e ON e.event_id = w.event_id WHERE e.run_id = ?"
        parameters = (run_id,)

    with _lock:
        connection = _connection_locked()

        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read envelopes: {error}") from error

    return {event_id: body_bytes for event_id, body_bytes in rows}


def band_by_event(run_id: Optional[str] = None) -> Dict[int, Dict[str, Any]]:
    """
    Decizia benzii a evenimentelor care o au, `event_id → rând`.

    Ca `envelope_bytes_by_event`: filtrarea pe rulare în SQL, iar evenimentele
    fără rând lipsesc din dicționar. Lipsa e golul `hashed_events_without_band`,
    nu o decizie implicită.
    """
    query = (
        "SELECT b.event_id, b.policy, b.decision, b.prior_sighting "
        "FROM event_band AS b"
    )
    parameters: tuple = ()

    if run_id is not None:
        query += " JOIN events AS e ON e.event_id = b.event_id WHERE e.run_id = ?"
        parameters = (run_id,)

    with _lock:
        connection = _connection_locked()

        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read band decisions: {error}") from error

    return {
        event_id: {
            "policy": policy,
            "decision": decision,
            "prior_sighting": bool(prior),
        }
        for event_id, policy, decision, prior in rows
    }


def events_closed_by_verdict(run_id: Optional[str] = None) -> Set[int]:
    """Evenimentele care aveau la sosire un verdict valabil pentru agentul lor."""
    query = "SELECT event_id FROM event_close_verdict"
    parameters: tuple = ()

    if run_id is not None:
        query += " JOIN events USING (event_id) WHERE run_id = ?"
        parameters = (run_id,)

    with _lock:
        connection = _connection_locked()

        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read closed events: {error}") from error

    return {event_id for (event_id,) in rows}


def escalated_hashes() -> Set[str]:
    """
    Conținuturile (hex) pentru care cel puțin un eveniment a primit `escalate`.

    GLOBAL, peste toate rulările, ca registrul de prevalență: un `inherit`
    moștenește escaladarea parcului, iar parcul nu se golește când operatorul
    redenumește experimentul. Din asta se calculează
    `inherited_without_escalation` — moșteniri care n-au de la cine moșteni.
    """
    with _lock:
        connection = _connection_locked()

        try:
            rows = connection.execute(
                "SELECT DISTINCT json_extract(e.payload, '$.sha256') "
                "FROM event_band AS b JOIN events AS e ON e.event_id = b.event_id "
                "WHERE b.decision = 'escalate'"
            ).fetchall()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not read escalations: {error}") from error

    return {row[0].lower() for row in rows if row[0]}


def count_events(run_id: Optional[str] = None) -> int:
    """Câte evenimente sunt stocate, opțional într-o singură rulare."""
    query = "SELECT COUNT(*) FROM events"
    parameters: tuple = ()

    if run_id is not None:
        query += " WHERE run_id = ?"
        parameters = (run_id,)

    with _lock:
        connection = _connection_locked()

        try:
            (total,) = connection.execute(query, parameters).fetchone()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not count events: {error}") from error

    return total


# ---------------------------------------------------------------------------
# Registrul rulărilor de măsurătoare
# ---------------------------------------------------------------------------
#
# Stă în ACEEAȘI bază cu evenimentele, nu într-un fișier alături, și nu din
# comoditate: o etichetă și evenimentele ei trebuie să apară sau să dispară
# împreună. Un registru separat s-ar putea pierde singur, iar atunci refolosirea
# unei etichete ar deveni posibilă exact peste datele care o făceau periculoasă.


def register_run(run_id: str, source: str, opened_at: str) -> bool:
    """
    Înscrie o rulare. Întoarce False dacă eticheta a mai fost folosită.

    Refuzul vine din cheia primară, nu dintr-o verificare făcută înainte:
    între o citire și o scriere separate ar încăpea o a doua cerere, iar
    fereastra aceea e fix cazul pe care mecanismul îl apără.
    """
    with _lock:
        connection = _connection_locked()

        try:
            cursor = connection.execute(
                "INSERT INTO measurement_runs (run_id, source, opened_at) "
                "VALUES (?, ?, ?) ON CONFLICT (run_id) DO NOTHING",
                (run_id, source, opened_at),
            )
            connection.commit()
        except sqlite3.Error as error:
            raise EventStoreError(f"Could not register run: {error}") from error

        return cursor.rowcount == 1


def event_counts_by_run() -> List[Dict[str, Any]]:
    """
    Câte evenimente are fiecare rulare, cele mai vechi întâi.

    E declarația de corpus cerută de METRICS.md §8 pentru cazul agregat: o cifră
    peste mai multe rulări nu descrie niciun experiment, iar cine o publică
    trebuie să poată spune din ce e făcută. Rulările fără evenimente nu apar —
    ele n-au contribuit cu nimic la cifră.
    """
    with _lock:
        connection = _connection_locked()

        rows = connection.execute(
            "SELECT run_id, COUNT(*) FROM events GROUP BY run_id "
            "ORDER BY MIN(event_id)"
        ).fetchall()

    return [{"run_id": run_id, "events": events} for run_id, events in rows]


def run_record(run_id: str) -> Optional[Dict[str, str]]:
    """Rularea din registru, cu sursa și ora deschiderii, sau None."""
    with _lock:
        connection = _connection_locked()

        row = connection.execute(
            "SELECT run_id, source, opened_at FROM measurement_runs "
            "WHERE run_id = ?",
            (run_id,),
        ).fetchone()

    if row is None:
        return None

    return {"run_id": row[0], "source": row[1], "opened_at": row[2]}


def run_exists(run_id: str) -> bool:
    with _lock:
        connection = _connection_locked()

        row = connection.execute(
            "SELECT 1 FROM measurement_runs WHERE run_id = ?", (run_id,)
        ).fetchone()

    return row is not None


def known_runs() -> List[Dict[str, str]]:
    """Toate rulările consemnate, cele mai vechi întâi."""
    with _lock:
        connection = _connection_locked()

        rows = connection.execute(
            "SELECT run_id, source, opened_at FROM measurement_runs "
            "ORDER BY opened_at, run_id"
        ).fetchall()

    return [
        {"run_id": run_id, "source": source, "opened_at": opened_at}
        for run_id, source, opened_at in rows
    ]


def record_run_snapshot(
    run_id: str, recorded_at: str, snapshot_fingerprint: str, identity: str
) -> bool:
    """
    Consemnează instantaneul de reputație pe care a rulat o rulare. O singură dată.

    Întoarce True dacă rândul a fost scris acum. Un al doilea apel pentru aceeași
    rulare nu rescrie nimic — prima consemnare e cea corectă, fiindcă ea descrie
    instantaneul care a răspuns primului eveniment.

    Dacă a doua consemnare vine cu ALTĂ amprentă, invarianta „o rulare vede un
    singur instantaneu" e ruptă, iar orice cifră a rulării devine imposibil de
    atribuit. Nu se repară aici și nu se aruncă: evenimentul care a declanșat-o
    e valid și trebuie primit. Se strigă în log, la ERROR, cu ambele amprente —
    o rulare care amestecă două instantanee trebuie aruncată de om, nu corectată
    tăcut de server.
    """
    with _lock:
        connection = _connection_locked()

        try:
            cursor = connection.execute(
                "INSERT INTO run_reputation "
                "(run_id, recorded_at, fingerprint, identity) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (run_id) DO NOTHING",
                (run_id, recorded_at, snapshot_fingerprint, identity),
            )
            connection.commit()

            if cursor.rowcount == 1:
                return True

            existing = connection.execute(
                "SELECT fingerprint FROM run_reputation WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        except sqlite3.Error as error:
            raise EventStoreError(
                f"Could not record the reputation snapshot of run {run_id!r}: {error}"
            ) from error

    if existing is not None and existing[0] != snapshot_fingerprint:
        logger.error(
            "Run %s has already been recorded against reputation snapshot %s, but "
            "an event was just answered by %s. A run must see exactly one "
            "snapshot; every figure of this run is now unattributable and the "
            "run should be discarded, not reused.",
            run_id,
            existing[0][:16],
            snapshot_fingerprint[:16],
        )

    return False


def run_snapshots(run_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Instantaneele consemnate: ale unei rulări, sau ale tuturor.

    Forma de listă e cea potrivită și pentru cazul agregat, unde o cifră peste
    mai multe rulări poate să fi folosit mai multe instantanee. Contopite într-o
    singură declarație, `METRICS.md` §8 ar fi respectat doar în aparență: cine
    citește cifra ar crede că descrie un sistem, când descrie două.
    """
    with _lock:
        connection = _connection_locked()

        if run_id is None:
            rows = connection.execute(
                "SELECT run_id, recorded_at, fingerprint, identity "
                "FROM run_reputation ORDER BY recorded_at, run_id"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT run_id, recorded_at, fingerprint, identity "
                "FROM run_reputation WHERE run_id = ?",
                (run_id,),
            ).fetchall()

    return [
        {
            "run_id": row[0],
            "recorded_at": row[1],
            "fingerprint": row[2],
            "identity": json.loads(row[3]),
        }
        for row in rows
    ]


def run_snapshot(run_id: str) -> Optional[Dict[str, Any]]:
    """Instantaneul consemnat al unei rulări, sau None dacă n-a consultat depozitul."""
    consemnate = run_snapshots(run_id)

    return consemnate[0] if consemnate else None


def _record_and_count_sighting_locked(
    connection: sqlite3.Connection, sha256: bytes, agent_id: str, seen_at: str
) -> Dict[str, Any]:
    """
    Consemnează că mașina asta a văzut conținutul ăsta, apoi întoarce prevalența.

    Cere _lock deținut și NU face commit: vederea aparține evenimentului care a
    adus-o, deci se confirmă sau se anulează odată cu el (`insert_event`).

    Scrierea și citirea stau în ACEEAȘI funcție și sub același lacăt, deliberat.
    Decizia M6 — se înregistrează întâi, se citește după, deci endpoint-ul care
    raportează se numără pe sine — devine astfel o proprietate a structurii, nu o
    convenție pe care apelantul trebuie s-o țină minte. Separate, ordinea corectă
    ar fi fost o notă în documentație, iar prima mașină ar fi primit `0` la prima
    inversare, indistinct de „n-a fost numărată".

    A doua vedere a aceluiași fișier pe aceeași mașină NU adaugă un rând: doar
    împrospătează `last_seen`. Prevalența numără mașini, nu atingeri — iar
    distincția e chiar diferența dintre „fișierul e răspândit în parc" și „o
    mașină îl rescrie des".
    """
    # „Văzut înainte în parc" (P2.6, B5): există vreun rând pentru conținut
    # ÎNAINTE de inserarea de acum, indiferent de mașină. Nu se poate deduce din
    # `agents == 1` după inserare: a doua vedere a aceluiași conținut pe ACEEAȘI
    # mașină tot 1 dă, deci banda ar escalada de două ori același conținut.
    # Citit sub același lacăt cu scrierea, ca două cereri simultane să nu creadă
    # amândouă că sunt prima vedere.
    prior = connection.execute(
        "SELECT 1 FROM prevalence WHERE sha256 = ? LIMIT 1", (sha256,)
    ).fetchone()

    connection.execute(
        "INSERT INTO prevalence (sha256, agent_id, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT (sha256, agent_id) DO UPDATE SET "
        "last_seen = excluded.last_seen",
        (sha256, agent_id, seen_at, seen_at),
    )

    agents, first_seen = connection.execute(
        "SELECT COUNT(*), MIN(first_seen) FROM prevalence WHERE sha256 = ?",
        (sha256,),
    ).fetchone()

    return {
        "agents": agents,
        "park_agents": _park_agents_locked(connection),
        "first_seen": first_seen,
        "prior_sighting": prior is not None,
    }


def prevalence_of(sha256: bytes) -> Dict[str, Any]:
    """
    Prevalența unui hash, fără să înregistreze nimic. Pentru diagnostic și cifre.

    Cheia primară `(sha256, agent_id)` face din asta o citire de prefix, nu o
    scanare.
    """
    with _lock:
        connection = _connection_locked()

        row = connection.execute(
            "SELECT COUNT(*), MIN(first_seen) FROM prevalence WHERE sha256 = ?",
            (bytes(sha256),),
        ).fetchone()

    return {"agents": row[0], "first_seen": row[1]}


def park_agents() -> int:
    """
    Câte mașini au raportat vreodată un fișier cu hash.

    Numitorul lui `agents`: „3 mașini" înseamnă altceva într-un parc de 5 decât
    în unul de 500. Se derivă din registru, NU din inventarul de agenți — acela
    trăiește în memoria procesului și se golește la repornire, deci numitorul ar
    scădea fără ca parcul să se micșoreze.
    """
    with _lock:
        return _park_agents_locked(_connection_locked())


def _park_agents_locked(connection: sqlite3.Connection) -> int:
    (count,) = connection.execute(
        "SELECT COUNT(DISTINCT agent_id) FROM prevalence"
    ).fetchone()

    return count


def prevalence_counts() -> Dict[str, int]:
    """
    Prevalența CURENTĂ a fiecărui conținut din registru, ca `{hex: mașini}`.

    O singură interogare agregată, nu una per hash: cifra publicată acoperă
    mii de hash-uri, iar o mie de citiri de prefix ar fi tot O(n) pe rulare,
    doar împărțită în bucăți.

    Întoarce tot registrul, iar apelantul filtrează. La montajul fixat sunt 1494
    de hash-uri distincte, deci câteva zeci de kiloocteți. Într-un parc real ar
    trebui restrâns în SQL, la fel ca `park_agents` — dar acolo n-ar mai încăpea
    nici raportul întreg în memorie, deci limita e a rutei, nu a interogării.
    """
    with _lock:
        connection = _connection_locked()

        rows = connection.execute(
            "SELECT sha256, COUNT(*) FROM prevalence GROUP BY sha256"
        ).fetchall()

    return {row[0].hex(): row[1] for row in rows}


def prevalence_state() -> Dict[str, int]:
    """Starea memoriei parcului ACUM: hash-uri distincte și mașini distincte."""
    with _lock:
        connection = _connection_locked()

        (hashes,) = connection.execute(
            "SELECT COUNT(DISTINCT sha256) FROM prevalence"
        ).fetchone()
        (agents,) = connection.execute(
            "SELECT COUNT(DISTINCT agent_id) FROM prevalence"
        ).fetchone()

    return {"distinct_hashes": hashes, "agents": agents}


def record_run_prevalence(
    run_id: str, recorded_at: str, distinct_hashes: int, agents: int
) -> bool:
    """
    Consemnează poziția de plecare a memoriei pentru o rulare. O singură dată.

    Se scrie ÎNAINTE ca primul eveniment al rulării să fie înregistrat, altfel
    „starea la început" ar include chiar evenimentul care a declanșat-o.
    """
    with _lock:
        connection = _connection_locked()

        try:
            cursor = connection.execute(
                "INSERT INTO run_prevalence "
                "(run_id, recorded_at, distinct_hashes, agents) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (run_id) DO NOTHING",
                (run_id, recorded_at, distinct_hashes, agents),
            )
            connection.commit()
        except sqlite3.Error as error:
            raise EventStoreError(
                f"Could not record the prevalence baseline of run {run_id!r}: {error}"
            ) from error

        return cursor.rowcount == 1


def run_prevalences(run_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Pozițiile de plecare consemnate: ale unei rulări, sau ale tuturor."""
    with _lock:
        connection = _connection_locked()

        if run_id is None:
            rows = connection.execute(
                "SELECT run_id, recorded_at, distinct_hashes, agents "
                "FROM run_prevalence ORDER BY recorded_at, run_id"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT run_id, recorded_at, distinct_hashes, agents "
                "FROM run_prevalence WHERE run_id = ?",
                (run_id,),
            ).fetchall()

    return [
        {
            "run_id": row[0],
            "recorded_at": row[1],
            "distinct_hashes": row[2],
            "agents": row[3],
        }
        for row in rows
    ]


def close() -> None:
    """
    Închide conexiunea. Următorul acces o redeschide din calea configurată.

    Există pentru că un depozit persistent trebuie să se poată închide — la
    oprirea serverului, și în teste, unde închiderea urmată de o citire e
    singurul mod de a verifica onest ce SUPRAVIEȚUIEȘTE unei reporniri. Un test
    care ar citi din aceeași conexiune n-ar dovedi nimic despre disc.
    """
    global _connection

    with _lock:
        if _connection is not None:
            _connection.close()
            _connection = None


def reset_for_tests() -> None:
    """
    Închide baza curentă și repornește pe una din memorie.

    Nu golește tabelele: le aruncă. O bază din memorie dispare odată cu
    conexiunea, deci suita nu poate scrie niciodată în fișierul serverului și
    nu poate duce evenimente dintr-un test în următorul — aceeași grijă ca la
    `auth_service.reset_for_tests`, care dezactivează persistența cheilor.
    """
    global _connection, _db_path

    with _lock:
        if _connection is not None:
            _connection.close()

        _db_path = IN_MEMORY
        _connection = _connect(IN_MEMORY)
