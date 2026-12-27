"""
Schemele Pydantic trebuie să corespundă contractului de fir partajat cu agentul.

De ce există acest fișier:
    O cheie pe care schema nu o declară este aruncată la validare: agentul
    primește 200 OK, iar câmpul rămâne None. WireModel o loghează acum cu numele
    ei (app/schemas/wire.py), dar abia când un payload greșit ajunge efectiv la
    server, într-o rulare reală. Redenumirea unui câmp de aici nu produce nicio
    eroare nicăieri — produce date lipsă, descoperite luni mai târziu.

    edr-agent nu poate importa modulele acestea (repo-uri separate), deci până
    acum își ținea propria copie a numelor, actualizată doar din memoria unui om.
    contracts/wire-contract.json înlocuiește copia: e comis identic în ambele
    repo-uri, agentul își validează builderii față de el, iar testul de față
    validează modelele Pydantic față de același text.

    Câștigul concret: o redenumire aici pică testele *aici*, în commit-ul care o
    face — nu peste luni, în celălalt repo, dacă cineva se întâmplă să ruleze
    suita cu ambele clone pe disc.
"""

import json
import os
import subprocess
from pathlib import Path
from typing import Optional

import pytest

from app.schemas.agent import AgentRegisterRequest
from app.schemas.disclosure import (
    DisclosureAnswer,
    DisclosureAnswerResponse,
    DisclosureRequest,
)
from app.schemas.event import (
    EventCreateRequest,
    EventCreateResponse,
    EventDisclosure,
    EventMeasurements,
    EventPrevalence,
    EventReputation,
    EventResponse,
)
from app.schemas.heartbeat import HeartbeatDirective, HeartbeatRequest, HeartbeatResponse


SERVER_REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_RELATIVE_PATH = Path("contracts") / "wire-contract.json"

# Documentul de autentificare, ținut lângă contractul de fir dar separat de el:
# wire-contract.json descrie CORPURI (modele, câmpuri, obligativitate), iar
# autentificarea trăiește în ANTETE, pe care contractul nu le modelează.
# Sincronizarea lui între repo-uri contează la fel de mult: numele antetelor sunt
# scrise de mână în ambele părți, iar o divergență nu produce o eroare de import,
# ci un 401 permanent care arată exact ca o cheie greșită.
AUTH_DOC_RELATIVE_PATH = Path("contracts") / "AUTH.md"

# Definițiile operaționale ale metricilor. Al treilea document partajat, și tot
# un contract real, nu documentație: serverul calculează metrica, agentul
# furnizează intrările, deci amândouă părțile trebuie să fie de acord ce se
# numără. Un exemplar editat pe o singură parte nu produce niciun eșec la
# rulare — produce două repo-uri care raportează cifre sub definiții diferite.
METRICS_DOC_RELATIVE_PATH = Path("contracts") / "METRICS.md"

# Specificația corpusului. Spunea din 31 august că se verifică la fel ca
# AUTH.md, dar nu era în listă: cele două exemplare au rămas identice doar pentru
# că nu le-a schimbat nimeni separat. Corpusul e instrumentul măsurătorii, deci o
# divergență ar însemna două repo-uri care descriu alt corpus sub aceleași cifre.
CORPUS_DOC_RELATIVE_PATH = Path("contracts") / "CORPUS.md"

# Regulile protocolului de divulgare progresivă, din Etapa 3: treptele, motorul,
# mașina de stări și canalul de escaladare. Agentul și serverul implementează
# fiecare jumătatea lor din aceeași regulă (de exemplu cine refuză o cerere și cu
# ce `outcome`), deci un exemplar editat pe o singură parte ar produce două
# protocoale care se cred unul.
PROTOCOL_DOC_RELATIVE_PATH = Path("contracts") / "PROTOCOL.md"

# Toate documentele care trebuie să fie identice în cele două repo-uri. Lista e
# aici, nu un test scris de mână pentru fiecare, ca un document nou să fie
# apărat prin adăugarea unei linii, nu prin amintirea unei convenții.
SHARED_DOCUMENTS = {
    "AUTH.md": AUTH_DOC_RELATIVE_PATH,
    "CORPUS.md": CORPUS_DOC_RELATIVE_PATH,
    "METRICS.md": METRICS_DOC_RELATIVE_PATH,
    "PROTOCOL.md": PROTOCOL_DOC_RELATIVE_PATH,
}

# Repo-ul pereche și variabila care îi suprascrie locația. Convenția implicită
# este că cele două clone stau una lângă alta.
PEER_REPO_NAME = "edr-agent"
PEER_PATH_ENV_VAR = "EDR_AGENT_PATH"

# Comută absența repo-ului pereche între skip și eșec.
#
#   "1"    — obligatoriu: absența e eșec de suită
#   "0"    — opțional: absența e skip
#   nesetat — obligatoriu dacă rulăm sub CI, opțional altfel
#
# De ce nu e simplu skip întotdeauna: verificările cross-repo sunt singurele
# care confruntă cele două părți ale contractului, iar un skip e o linie gri
# printre sute de puncte verzi. Pe o mașină de integrare care clonează un
# singur repo, cel mai puternic test din suită tace exact acolo unde ar trebui
# să vorbească — regresia trece, iar raportul spune „totul verde".
#
# De ce nu e simplu eșec întotdeauna: o clonă singură trebuie să rămână
# testabilă. Cine ia doar acest repo și rulează suita nu a greșit cu nimic.
#
# CI (setat de GitHub Actions, GitLab, CircleCI, Azure și altele) desparte
# cele două situații fără ca nimeni să trebuiască să-și amintească ceva.
PEER_REQUIRED_ENV_VAR = "EDR_REQUIRE_PEER_REPO"


# Legătura dintre numele logice din contract și modelele care le implementează.
# Un model adăugat în contract fără intrare aici ar rămâne nevalidat — testul
# test_every_contract_model_is_bound_to_a_schema păzește exact asta.
CONTRACT_MODELS = {
    "agent_register_request": AgentRegisterRequest,
    "disclosure_answer": DisclosureAnswer,
    "disclosure_answer_response": DisclosureAnswerResponse,
    "disclosure_request": DisclosureRequest,
    "event_create_request": EventCreateRequest,
    "event_create_response": EventCreateResponse,
    "heartbeat_request": HeartbeatRequest,
    "heartbeat_response": HeartbeatResponse,
    "heartbeat_directive": HeartbeatDirective,
    "event_measurements": EventMeasurements,
    "event_disclosure": EventDisclosure,
    "event_prevalence": EventPrevalence,
    "event_reputation": EventReputation,
    "event_response": EventResponse,
}


def load_contract(repo_root: Path = SERVER_REPO_ROOT) -> dict:
    """Citește exemplarul de contract al unui repo."""
    contract_file = repo_root / CONTRACT_RELATIVE_PATH

    if not contract_file.is_file():
        raise FileNotFoundError(
            f"Contractul de fir lipsește: {contract_file}. Fără el, schemele nu au "
            f"față de ce fi validate."
        )

    # utf-8-sig, nu utf-8: editoarele Windows salvează des cu BOM, iar json.loads
    # crapă atunci cu o eroare care nu spune nimic despre contract. Fără BOM,
    # utf-8-sig se comportă identic cu utf-8.
    return json.loads(contract_file.read_text(encoding="utf-8-sig"))


CONTRACT = load_contract()


def find_peer_repo() -> Optional[Path]:
    """
    Localizează clona edr-agent, dacă e disponibilă.

    Întoarce None când repo-ul pereche lipsește — serverul trebuie să rămână
    testabil dintr-o clonă singură. O cale explicită greșită e însă eroare, nu
    None: o variabilă de mediu scrisă greșit ar transforma verificarea de
    sincronizare exact în skip-ul tăcut pe care contractul îl elimină.
    """
    configured_path = os.environ.get(PEER_PATH_ENV_VAR)

    if configured_path:
        candidate = Path(configured_path)

        if not (candidate / CONTRACT_RELATIVE_PATH).is_file():
            raise RuntimeError(
                f"{PEER_PATH_ENV_VAR}={configured_path!r} nu conține "
                f"{CONTRACT_RELATIVE_PATH.as_posix()}. Corectează calea sau "
                f"elimină variabila."
            )

        return candidate

    sibling = SERVER_REPO_ROOT.parent / PEER_REPO_NAME

    return sibling if (sibling / CONTRACT_RELATIVE_PATH).is_file() else None


def peer_repo_is_required() -> bool:
    """Dacă absența repo-ului pereche trebuie tratată ca eșec, nu ca skip."""
    configured = os.environ.get(PEER_REQUIRED_ENV_VAR)

    if configured is not None:
        return configured.strip().lower() in {"1", "true", "yes"}

    return bool(os.environ.get("CI"))


def require_peer_repo(what_goes_unverified: str) -> Path:
    """
    Repo-ul pereche, sau capătul testului — skip ori eșec, după mediu.

    what_goes_unverified numește exact ce rămâne neverificat. Mesajul ajunge
    și în raportul de skip, și în cel de eșec: cine îl citește trebuie să afle
    ce anume nu s-a verificat, nu doar că un fișier lipsea.
    """
    peer_repo = find_peer_repo()

    if peer_repo is not None:
        return peer_repo

    message = (
        f"{PEER_REPO_NAME} nu a fost găsit lângă server, deci {what_goes_unverified} "
        f"rămâne neverificat în această rulare. Clonează cele două repo-uri "
        f"alături, sau indică {PEER_PATH_ENV_VAR} către clona {PEER_REPO_NAME}."
    )

    if peer_repo_is_required():
        pytest.fail(
            f"{message} Rulare marcată ca obligatorie "
            f"({PEER_REQUIRED_ENV_VAR}=1 sau CI setat). Dacă acest job chiar "
            f"clonează un singur repo, setează {PEER_REQUIRED_ENV_VAR}=0 — "
            f"explicit, ca golul să fie o decizie, nu o scăpare."
        )

    pytest.skip(message)


@pytest.mark.parametrize("model_name", sorted(CONTRACT_MODELS))
def test_schema_declares_exactly_the_fields_the_contract_lists(model_name: str):
    """
    Egalitate, în ambele direcții.

    Un câmp dispărut din schemă e cazul periculos: agentul îl trimite mai departe,
    Pydantic îl aruncă, nimeni nu vede nimic. Un câmp apărut în schemă și absent
    din contract e mai blând, dar tot o rupere: agentul nu are de unde ști că
    există, iar contractul încetează să descrie fața reală a API-ului.
    """
    spec = CONTRACT["models"][model_name]
    schema = CONTRACT_MODELS[model_name]

    declared_by_contract = set(spec["required"]) | set(spec["optional"])
    declared_by_schema = set(schema.model_fields)

    missing_from_schema = declared_by_contract - declared_by_schema
    assert not missing_from_schema, (
        f"{schema.__name__} nu mai declară câmpuri promise de contract: "
        f"{sorted(missing_from_schema)}. Au fost redenumite sau șterse; orice "
        f"payload care le mai trimite e aruncat la validare. Dacă schimbarea "
        f"e intenționată, actualizează contracts/wire-contract.json în ambele "
        f"repo-uri și incrementează contract_version."
    )

    absent_from_contract = declared_by_schema - declared_by_contract
    assert not absent_from_contract, (
        f"{schema.__name__} declară câmpuri necunoscute contractului: "
        f"{sorted(absent_from_contract)}. Adaugă-le în contract (în ambele "
        f"repo-uri) — altfel agentul nu are de unde afla că le poate folosi."
    )


@pytest.mark.parametrize("model_name", sorted(CONTRACT_MODELS))
def test_schema_agrees_with_the_contract_on_what_is_mandatory(model_name: str):
    """
    Obligativitatea nu e un detaliu de documentație: un câmp care primește o
    valoare implicită încetează să mai fie cerut, iar un emitent care nu-l mai
    trimite trece de validare și lasă un None în store. Invers, un câmp care își
    pierde valoarea implicită începe să întoarcă 422 unor agenți care funcționau.
    """
    spec = CONTRACT["models"][model_name]
    schema = CONTRACT_MODELS[model_name]

    required_by_contract = set(spec["required"])
    required_by_schema = {
        name for name, field in schema.model_fields.items() if field.is_required()
    }

    assert required_by_schema == required_by_contract, (
        f"{schema.__name__} și contractul nu sunt de acord ce e obligatoriu. "
        f"Obligatorii doar în schemă (agenții conformi primesc 422): "
        f"{sorted(required_by_schema - required_by_contract)}. Obligatorii doar în "
        f"contract (schema acceptă tăcut absența lor): "
        f"{sorted(required_by_contract - required_by_schema)}."
    )


@pytest.mark.parametrize("model_name", sorted(CONTRACT_MODELS))
def test_schema_does_not_declare_a_field_the_contract_forbids(model_name: str):
    """
    Câmpurile interzise nu sunt curățenie: fiecare are în contract, la 'notes',
    invarianta pe care prezența lui o rupe. Cazul concret e agent_instance_id în
    AgentRegisterRequest — declarat acolo, reînregistrarea de la repornire
    suprascrie baseline-ul incarnării prin update(), iar restart_detected nu mai
    devine True niciodată.
    """
    spec = CONTRACT["models"][model_name]
    schema = CONTRACT_MODELS[model_name]

    declared_but_forbidden = set(spec["forbidden"]) & set(schema.model_fields)

    assert not declared_but_forbidden, (
        f"{schema.__name__} declară câmpuri interzise de contract: "
        f"{sorted(declared_but_forbidden)}. Motivul interdicției e în "
        f"contracts/wire-contract.json, la models.{model_name}.notes."
    )


def test_every_contract_model_is_bound_to_a_schema():
    """
    Fără această verificare, contractul poate crește fără ca serverul să observe:
    un model adăugat în JSON, dar nelegat de o clasă aici, ar fi validat doar de
    agent. Testele ar rămâne verzi tocmai pentru că nimeni nu le-a scris.
    """
    assert set(CONTRACT["models"]) == set(CONTRACT_MODELS), (
        f"Modele din contract fără schemă legată: "
        f"{sorted(set(CONTRACT['models']) - set(CONTRACT_MODELS))}. "
        f"Legături fără model în contract: "
        f"{sorted(set(CONTRACT_MODELS) - set(CONTRACT['models']))}."
    )


def test_the_peer_repository_carries_the_same_contract():
    """
    Contractul își câștigă rostul doar dacă ambele repo-uri validează *același*
    text. Un exemplar actualizat pe o singură parte readuce exact problema pe care
    fișierul o rezolvă — doar că mai greu de observat, pentru că acum arată ca un
    mecanism care funcționează.
    """
    peer_repo = require_peer_repo(
        "sincronizarea celor două exemplare de contract"
    )
    peer_contract = load_contract(peer_repo)

    # Comparăm JSON-ul parsat, nu octeții: repo-urile sunt clonate și pe Windows,
    # și prin WSL, iar o diferență CRLF/LF ar produce eșecuri false care n-au
    # nicio legătură cu numele de pe fir.
    assert peer_contract.get("contract_version") == CONTRACT["contract_version"], (
        f"Exemplarele de contract sunt la versiuni diferite (local "
        f"v{CONTRACT['contract_version']}, {peer_repo.name} "
        f"v{peer_contract.get('contract_version')}). Copiază versiunea nouă în "
        f"repo-ul rămas în urmă — până atunci, cele două părți validează reguli "
        f"diferite."
    )

    # Aceeași versiune, conținut diferit: cineva a editat un exemplar fără să
    # incrementeze. Raportăm modelele care diferă, nu întregul JSON.
    peer_models = peer_contract["models"]
    local_models = CONTRACT["models"]
    differing_models = sorted(
        name
        for name in set(local_models) | set(peer_models)
        if local_models.get(name) != peer_models.get(name)
    )

    assert not differing_models, (
        f"Exemplarele au aceeași versiune, dar descriu diferit modelele: "
        f"{differing_models}. Un exemplar a fost editat fără să fie propagat."
    )

    assert peer_contract == CONTRACT, "Exemplarele diferă în afara secțiunii 'models'."


def _read_shared_document(repo_root: Path, relative_path: Path) -> str:
    """
    Citește un document partajat normalizând terminatoarele de linie.

    Repo-urile sunt clonate și pe Windows, și prin WSL; o diferență CRLF/LF ar
    produce un eșec fals care n-are nicio legătură cu conținutul documentului.

    Numele fișierului se compară exact așa cum e scris aici, iar pe Linux
    potrivirea e sensibilă la majuscule: un exemplar salvat ca METRICS.MD nu e
    același fișier, iar referințele din cod către contracts/METRICS.md n-ar mai
    duce nicăieri pe serverul de test.
    """
    document = repo_root / relative_path

    if not document.is_file():
        raise FileNotFoundError(
            f"Document partajat lipsă: {document}. Fără el, regulile pe care le "
            f"fixează rămân o convenție ținută minte de un om."
        )

    return document.read_text(encoding="utf-8-sig").replace("\r\n", "\n")


@pytest.mark.parametrize("document_name", sorted(SHARED_DOCUMENTS))
def test_the_peer_repository_carries_the_same_shared_document(document_name: str):
    """
    Cele două exemplare ale fiecărui document partajat trebuie să spună același
    lucru.

    Un exemplar actualizat pe o singură parte e mai periculos aici decât la
    contractul de fir: acolo divergența pică un test de schemă. La AUTH.md
    produce un agent care trimite `X-Agent-Key` unui server care așteaptă
    altceva — 401 la fiecare cerere, adică exact simptomul unei chei greșite,
    căutat în locul greșit. La METRICS.md nu produce nicio eroare: produce două
    repo-uri care numără altfel aceeași cifră, ceea ce se descoperă abia când
    rezultatele nu se mai reproduc.
    """
    relative_path = SHARED_DOCUMENTS[document_name]
    peer_repo = require_peer_repo(
        f"sincronizarea celor două exemplare de {document_name}"
    )

    assert _read_shared_document(peer_repo, relative_path) == _read_shared_document(
        SERVER_REPO_ROOT, relative_path
    ), (
        f"Exemplarele de {document_name} diferă între server și "
        f"{peer_repo.name}. Copiază versiunea nouă în repo-ul rămas în urmă."
    )


# Toate documentele care trebuie să fie identice în cele două repo-uri, inclusiv
# contractul de fir. Verificările de mai sus compară exemplarele de pe DISC;
# lista asta e pentru cea care compară ce e COMIS.
ALL_SHARED_DOCUMENTS = {
    "wire-contract.json": CONTRACT_RELATIVE_PATH,
    **SHARED_DOCUMENTS,
}


def _is_git_work_tree(repo_root: Path) -> bool:
    """Dacă `repo_root` e o clonă git pe care se poate întreba ce s-a comis."""
    try:
        finished = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--git-dir"],
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return False

    return finished.returncode == 0


def _committed_text(repo_root: Path, relative_path: Path) -> Optional[str]:
    """
    Conținutul COMIS al unui fișier, la HEAD. `None` dacă nu e comis deloc.

    Terminatoarele de linie se normalizează ca la citirea de pe disc: blob-ul din
    git e de obicei cu LF, iar copia din arborele de lucru poate fi cu CRLF pe
    Windows. O diferență de sfârșit de linie n-are nicio legătură cu ce spune
    documentul.
    """
    finished = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"HEAD:{relative_path.as_posix()}"],
        capture_output=True,
        timeout=30,
    )

    if finished.returncode != 0:
        return None

    return finished.stdout.decode("utf-8-sig", "replace").replace("\r\n", "\n")


def _first_difference(committed: str, on_disk: str, width: int = 100) -> str:
    """Prima linie în care cele două exemplare diferă, ca mesaj de o strofă."""
    linii_comise = committed.split("\n")
    linii_disc = on_disk.split("\n")

    for numar, (comisa, pe_disc) in enumerate(zip(linii_comise, linii_disc), start=1):
        if comisa != pe_disc:
            return (
                f"  prima diferență, linia {numar}:\n"
                f"    comis:  {comisa[:width]}\n"
                f"    pe disc:{pe_disc[:width]}"
            )

    return (
        f"  Liniile comune sunt identice; diferă lungimea: "
        f"{len(linii_comise)} linii comise față de {len(linii_disc)} pe disc."
    )


@pytest.mark.parametrize("document_name", sorted(ALL_SHARED_DOCUMENTS))
def test_the_peer_repository_has_committed_its_copy(document_name: str):
    """
    Nu ajunge ca exemplarele să fie identice pe disc: trebuie să fie și COMISE.

    De ce e nevoie de verificarea asta, pe lângă cele de mai sus:
        Toate celelalte compară fișiere din arborele de lucru. Un exemplar
        copiat în repo-ul pereche și lăsat necomis le trece pe toate — discul e
        sincronizat, deci suita e verde — dar ce ajunge pe GitHub e o singură
        parte a schimbării. Cine clonează repo-ul rămas în urmă primește un
        contract cu o versiune mai veche, iar garda cea mai puternică din suită a
        tăcut exact în cazul pentru care există.

        Nu e o grijă teoretică: s-a întâmplat de două ori la rând la P2.3 și
        P2.4, iar amândouă au fost descoperite cu ochiul, nu de teste.

    De ce se verifică repo-ul PERECHE și nu al nostru:
        Exemplarul local e, prin definiție, în curs de modificare când rulează
        suita — se comite imediat după. Cel al perechii trebuie însă să fie deja
        așezat: regula e „aceeași sesiune, ambele repo-uri", iar ordinea care o
        face verificabilă e „perechea întâi".

    Absența lui git nu e eșec, ci skip cu motivul spus: repo-ul pereche poate fi
    o copie dezarhivată, iar atunci întrebarea „ce s-a comis" n-are răspuns.
    """
    relative_path = ALL_SHARED_DOCUMENTS[document_name]
    peer_repo = require_peer_repo(
        f"dacă exemplarul de {document_name} din repo-ul pereche e comis"
    )

    if not _is_git_work_tree(peer_repo):
        pytest.skip(
            f"{peer_repo} nu e o clonă git, deci nu se poate afla ce exemplar de "
            f"{document_name} a fost comis acolo. Verificarea de pe disc rămâne "
            f"în picioare; asta nu."
        )

    committed = _committed_text(peer_repo, relative_path)

    assert committed is not None, (
        f"{peer_repo.name} nu are {document_name} comis la HEAD, deși fișierul "
        f"există pe disc. Cine clonează repo-ul acela nu primește documentul "
        f"deloc."
    )

    pe_disc = _read_shared_document(peer_repo, relative_path)

    # Egalitatea se calculează ÎNAINTE de `assert`, dinadins. Pe un `assert a == b`
    # cu două șiruri de sute de kiloocteți, pytest tipărește o diferență de sute
    # de linii în care cauza — un singur număr de versiune — se pierde. Un boolean
    # nu poate fi despicat, deci rămâne mesajul, plus prima linie care diferă.
    identice = committed == pe_disc

    assert identice, (
        f"Exemplarul de {document_name} din {peer_repo.name} e modificat pe disc "
        f"dar necomis. Pe disc cele două repo-uri sunt sincronizate, deci restul "
        f"suitei trece — dar ce se publică e doar jumătatea comisă, iar cealaltă "
        f"parte rămâne la o versiune mai veche. Comite întâi în "
        f"{peer_repo.name}, apoi aici.\n"
        f"{_first_difference(committed, pe_disc)}"
    )
