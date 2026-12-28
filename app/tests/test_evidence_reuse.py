"""
Dovada refolosită: aceiași octeți raportați cu altă extensie.

O dovadă nefolosită costă o cerere în plus. Una folosită greșit dă fișierului
verdictul altei extensii, fără nicio eroare.
"""

import json
import logging

import pytest

import app.services.content_state as content_state
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
from app.analysis.extension_class import _CLASSES, UNKNOWN, extension_class
from app.services.content_state import (
    CLOSED,
    REQUESTED,
    UNDECIDED_BY_POLICY,
    UNDECIDED_TECHNICAL,
)
from app.services.disclosure_requests import EVIDENCE_KNOWN, Content
from app.services.evidence import Evidence
from app.services.verdicts import vector_for_class
from app.tests.analysis_vectors import make_vector
from app.tests.test_analysis_whole_file import fixtures    # noqa: F401
from app.tests.test_content_state import FILE, RUN, WEEK, park    # noqa: F401
from pdp import decode_vector, extract_vector
from pdp.schema import (
    FLAG_EXTENSION_MISMATCH,
    HEADER_FLAGS_MASK,
    PE_PACKER_SECTION_NAME,
    Family,
    encode_vector,
)


TEXT = Content(FILE.sha256, extension_class("txt"))
ARCHIVE = Content(FILE.sha256, extension_class("zip"))
UNKNOWN_NAME = Content(FILE.sha256, extension_class("crdownload"))
SCRIPT = Content(FILE.sha256, "ps1")
CLASSES = (
    "exe", "msi", "lnk", "zip", "txt", "html", "ps1", "bat", "cmd", "vbs", "js", "hta",
    "wsf", "py", "crdownload", "",
)
FROM_CONTENT = {Family.PE, Family.MSI, Family.LNK, Family.ARCHIVE}


def _vector(family, flags=0, **block):
    vector = make_vector(family, flags, **block)
    return encode_vector(vector.family, vector.flags, vector.general, vector.block)


# Un semn puternic. Al doilea, până la prag, e extensia nepotrivită.
PACKED = _vector(Family.PE, section_flags=PE_PACKER_SECTION_NAME)
PACKED_AS_TEXT = _vector(
    Family.PE, FLAG_EXTENSION_MISMATCH, section_flags=PE_PACKER_SECTION_NAME
)
PLAIN = _vector(Family.OTHER)
VERSION = "1+a1b2c3d4e5f6+0f9e8d7c6b5a"


def _answers(park, request, vector=PACKED, version=VERSION):    # noqa: F811
    """Agentul trimite dovada cerută."""
    park._run(
        content_state.record_evidence,
        request, Evidence(vector, version), park._is_offline, RUN, park.now, 200,
    )


def _evidence_for(park, content, vector=PACKED, agent_id="agent-1"):    # noqa: F811
    park.reported(agent_id, content)
    (request,) = park.heartbeat(agent_id)
    _answers(park, request, vector)
    return request


def _verdicts():
    with event_store.transaction() as connection:
        return connection.execute(
            "SELECT extension_class, verdict, score, indicators, request_id"
            " FROM verdicts ORDER BY extension_class"
        ).fetchall()


# ── Vectorul sub altă extensie ───────────────────────────────────────────────


def test_the_vector_is_the_one_the_agent_would_compute(fixtures):    # noqa: F811
    """Fiecare fixture, întreg și tăiat la jumătate, din fiecare clasă în fiecare."""
    families, flags = set(), 0
    files = {name: data for name, (data, _) in fixtures.items()}
    files |= {f"{name}, tăiat": data[: len(data) // 2] for name, data in files.items()}
    for name, data in files.items():
        vectors = {extension: extract_vector(data, extension) for extension in CLASSES}
        for vector in vectors.values():
            family = decode_vector(vector).family
            families.add(family)
            if family in FROM_CONTENT:
                flags |= decode_vector(vector).flags
            for extension, expected in vectors.items():
                found = vector_for_class(vector, extension_class(extension))
                wanted = expected if family in FROM_CONTENT else None
                assert found == wanted, (name, family, extension)

    assert families == set(Family)
    assert flags == HEADER_FLAGS_MASK


def test_the_classes_are_all_checked():
    assert {extension_class(extension) for extension in CLASSES} == {
        *_CLASSES.values(), UNKNOWN
    }


# ── O extensie nouă, după dovadă ─────────────────────────────────────────────


def test_a_new_extension_is_judged_without_asking_anyone(park, caplog):    # noqa: F811
    """Un executabil ambalat e suspect; ascuns sub .txt, trece pragul."""
    request = _evidence_for(park, FILE)
    assert park.state() == UNDECIDED_BY_POLICY

    park.reported("agent-1", TEXT)

    assert park.asked(TEXT) is None
    assert (park.state(), park.state(TEXT)) == (UNDECIDED_BY_POLICY, CLOSED)
    ((klass, verdict, score, lit, source),) = _verdicts()
    assert (klass, verdict, score) == (TEXT.extension_class, "malițios", 10)
    assert set(json.loads(lit)) == {"pe_nume_ambalator", "extensie_nepotrivita"}
    assert source == request.request_id

    (record,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    for detail in (FILE.sha256, TEXT.extension_class, "agent-1", "pe_nume_ambalator"):
        assert detail in record.getMessage()


def test_the_right_extension_does_not_inherit_the_mismatch(park, caplog):    # noqa: F811
    _evidence_for(park, TEXT, PACKED_AS_TEXT)
    assert park.state(TEXT) == CLOSED
    caplog.clear()

    park.reported("agent-1", FILE)

    assert park.asked() is None
    assert park.state() == UNDECIDED_BY_POLICY
    assert [klass for klass, *_ in _verdicts()] == [TEXT.extension_class]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize(
    ("content", "agents"),
    [(TEXT, ("agent-1",)), (UNKNOWN_NAME, ("agent-1", "agent-2"))],
)
def test_later_reports_change_nothing(park, content, agents):    # noqa: F811
    _evidence_for(park, FILE)
    park.reported("agent-1", content)
    state, stored = park.state(content), _verdicts()

    for agent_id in agents * 2:
        park.reported(agent_id, content)

    assert park.asked(content) is None
    assert park.state(content) == state
    assert _verdicts() == stored


def test_a_script_is_measured_again_under_each_extension(park):    # noqa: F811
    """Același text e script doar sub .ps1."""
    _evidence_for(park, TEXT, PLAIN)

    event_id = park.reported("agent-1", SCRIPT)
    assert park.asked(SCRIPT) == ("agent-1", event_id)

    (request,) = park.heartbeat("agent-1")
    _answers(park, request, _vector(Family.SCRIPT))
    html = Content(FILE.sha256, "html")
    event_id = park.reported("agent-1", html)
    assert park.asked(html) == ("agent-1", event_id)


def test_other_bytes_are_not_judged_from_this_evidence(park):    # noqa: F811
    _evidence_for(park, FILE)
    other = Content("cd" * 32, TEXT.extension_class)

    event_id = park.reported("agent-1", other)

    assert park.asked(other) == ("agent-1", event_id)


def test_evidence_that_cannot_be_read_any_more_is_asked_again(park):    # noqa: F811
    """Altfel, evenimentul ar fi respins cu 500 la fiecare retrimitere."""
    _evidence_for(park, FILE)
    with event_store.transaction() as connection:
        connection.execute(
            "UPDATE t1_evidence SET vector = ?", (b"\xff" + PACKED[1:],)
        )

    event_id = park.reported("agent-1", TEXT)
    assert park.asked(TEXT) == ("agent-1", event_id)

    (request,) = park.heartbeat("agent-1")
    _answers(park, request, PACKED_AS_TEXT)
    park.reported("agent-1", UNKNOWN_NAME)
    assert park.asked(UNKNOWN_NAME) is None
    assert park.state(UNKNOWN_NAME) == UNDECIDED_BY_POLICY


# ── Dovada sosește după ce a fost raportată și cealaltă extensie ─────────────


def test_a_download_renamed_before_the_answer_is_not_left_undecided(park):    # noqa: F811
    """La numele provizoriu nu mai e niciun fișier, deci nu-l mai raportează nimeni."""
    park.reported("agent-1", UNKNOWN_NAME)
    park.reported("agent-1", FILE)
    provisional, final = park.heartbeat("agent-1")
    park.fails(provisional, "content_gone")
    assert park.state(UNKNOWN_NAME) == UNDECIDED_TECHNICAL

    _answers(park, final)

    assert park.state(UNKNOWN_NAME) == park.state() == UNDECIDED_BY_POLICY


def test_a_refused_extension_is_judged_when_the_evidence_comes(park):    # noqa: F811
    park.reported("agent-1", TEXT)
    (request,) = park.heartbeat("agent-1")
    park.fails(request, "refused_policy")

    _evidence_for(park, FILE, agent_id="agent-2")

    assert park.state(TEXT) == CLOSED
    assert park.outcomes(TEXT) == [("agent-1", "refused_policy")]


def test_a_request_not_sent_yet_is_withdrawn(park):    # noqa: F811
    """Agentul oprit ar ține altfel fișierul pe loc până la 7 zile."""
    park.reported("agent-1", FILE)
    (request,) = park.heartbeat("agent-1")
    park.offline.add("agent-2")
    park.reported("agent-2", UNKNOWN_NAME)
    assert park.asked(UNKNOWN_NAME) is not None

    _answers(park, request)

    assert park.state(UNKNOWN_NAME) == UNDECIDED_BY_POLICY
    assert park.asked(UNKNOWN_NAME) is None
    assert park.outcomes(UNKNOWN_NAME) == [("agent-2", EVIDENCE_KNOWN)]
    assert park.heartbeat("agent-2") == []
    with event_store.transaction() as connection:
        assert [
            (row.agent_id, row.outcome, row.answer_bytes)
            for row in ledger.count_closed(connection, RUN)
        ] == [("agent-1", "ok", 200), ("agent-2", EVIDENCE_KNOWN, 0)]


def test_a_request_already_sent_is_left_to_its_agent(park):    # noqa: F811
    park.reported("agent-1", FILE)
    park.reported("agent-2", TEXT)
    (first,), (second,) = park.heartbeat("agent-1"), park.heartbeat("agent-2")

    _answers(park, first)
    assert park.asked(TEXT) is not None

    _answers(park, second, PACKED_AS_TEXT)
    assert park.state(TEXT) == CLOSED
    assert [source for *_, source in _verdicts()] == [first.request_id]


@pytest.mark.parametrize("how", ["fails", "expires", "goes offline"])
def test_known_evidence_comes_before_the_next_agent(park, how):    # noqa: F811
    park.reported("agent-1", FILE)
    park.reported("agent-2", UNKNOWN_NAME)
    (first,), (second,) = park.heartbeat("agent-1"), park.heartbeat("agent-2")
    park.seen("agent-3", UNKNOWN_NAME)
    _answers(park, first)

    if how == "fails":
        park.fails(second)
    elif how == "expires":
        park.now += ledger.EXPIRES_AFTER
        park.review()
    else:
        park.offline.add("agent-2")
        park.review()

    assert park.asked(UNKNOWN_NAME) is None
    assert park.state(UNKNOWN_NAME) == UNDECIDED_BY_POLICY


def test_a_verdict_given_from_the_first_evidence_stays(park):    # noqa: F811
    """A doua dovadă pentru aceiași octeți nu mai rescrie nimic."""
    html = Content(FILE.sha256, "html")
    park.reported("agent-1", FILE)
    park.reported("agent-2", UNKNOWN_NAME)
    (first,), (second,) = park.heartbeat("agent-1"), park.heartbeat("agent-2")
    _answers(park, first)
    park.reported("agent-1", TEXT)
    stored = _verdicts()
    assert [source for *_, source in stored] == [first.request_id]

    park.now += ledger.EXPIRES_AFTER / 2
    _answers(park, second)
    assert _verdicts() == stored

    park.reported("agent-1", html)
    assert [source for *_, source in _verdicts()] == [first.request_id] * 2


def test_a_script_waiting_for_its_agent_keeps_waiting(park):    # noqa: F811
    park.reported("agent-1", TEXT)
    (request,) = park.heartbeat("agent-1")
    event_id = park.reported("agent-2", SCRIPT)

    _answers(park, request, PLAIN)

    assert park.asked(SCRIPT) == ("agent-2", event_id)
    assert park.state(SCRIPT) == REQUESTED


def test_a_file_the_band_never_sent_to_analysis_is_not_judged(park):    # noqa: F811
    """Un fișier închis de reputație sau rămas în hold nu are stare."""
    park.seen("agent-1", TEXT)

    _evidence_for(park, FILE)

    assert park.state(TEXT) is None
    assert _verdicts() == []


def _closed_at_band(park, content):    # noqa: F811
    """O raportare pe care banda nu o trimite la analiză; starea de după ea."""
    park.seen("agent-1", content)
    park._run(content_state.close_from_known_evidence, content, park.now)
    return park.state(content)


def test_a_file_the_band_did_not_send_is_judged_from_known_evidence(park):    # noqa: F811
    request = _evidence_for(park, FILE)

    assert _closed_at_band(park, TEXT) == CLOSED

    ((klass, verdict, *_, source),) = _verdicts()
    assert (klass, verdict) == (TEXT.extension_class, "malițios")
    assert source == request.request_id
    assert park.asked(TEXT) is None


def test_without_a_verdict_it_stays_without_a_state(park):    # noqa: F811
    """Altfel ar trece drept nedecis un fișier a cărui analiză n-a cerut-o nimeni."""
    assert _closed_at_band(park, TEXT) is None

    _evidence_for(park, TEXT, PACKED_AS_TEXT)
    assert _closed_at_band(park, FILE) is None

    assert [klass for klass, *_ in _verdicts()] == [TEXT.extension_class]


def test_contradicted_evidence_judges_no_other_extension(park):    # noqa: F811
    _evidence_for(park, TEXT, PACKED_AS_TEXT)
    park.reported("agent-2", TEXT)
    (request,) = park.heartbeat("agent-2")
    _answers(park, request, _vector(Family.PE, FLAG_EXTENSION_MISMATCH))
    assert park.state(TEXT) == UNDECIDED_BY_POLICY

    assert _closed_at_band(park, ARCHIVE) is None
    assert [klass for klass, *_ in _verdicts()] == [TEXT.extension_class]


def test_a_script_does_not_lend_its_verdict(park):    # noqa: F811
    """La scripturi, extensia schimbă ce se măsoară."""
    script = _vector(Family.SCRIPT, download_tokens=1, dynamic_exec_tokens=1)
    _evidence_for(park, SCRIPT, script)
    assert park.state(SCRIPT) == CLOSED

    assert _closed_at_band(park, TEXT) is None


def test_a_request_already_sent_for_it_goes_on(park):    # noqa: F811
    park.reported("agent-2", TEXT)
    (sent,) = park.heartbeat("agent-2")
    _evidence_for(park, FILE)

    assert _closed_at_band(park, TEXT) == REQUESTED
    assert park.asked(TEXT) == ("agent-2", sent.client_event_id)


def test_evidence_does_not_grow_old(park):    # noqa: F811
    """Cele 7 zile sunt ale evenimentului: agentul uită unde e fișierul."""
    _evidence_for(park, FILE)
    park.now += WEEK * 2

    park.reported("agent-2", TEXT)

    assert park.state(TEXT) == CLOSED
