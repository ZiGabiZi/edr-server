"""
Verdictul dat pe dovada unui agent: ce se scrie, când se închide un fișier și când
rămâne nedecis.

Un verdict greșit nu dă nicio eroare. Un fișier închis din greșeală nu mai e cerut
nimănui, iar unul malițios lăsat nedecis nu mai e semnalat.
"""

import csv
import json
import logging
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from functools import partial
from pathlib import Path

import pytest

import app.services.content_state as content_state
import app.services.disclosure_answers as disclosure_answers
import app.services.disclosure_requests as ledger
import app.services.event_store as event_store
import app.services.verdicts as verdicts
from app.analysis import Decision, judge
from app.analysis.version import current_version
from app.schemas.disclosure import DisclosureAnswer
from app.services.content_state import CLOSED, REQUESTED, UNDECIDED_BY_POLICY
from app.services.disclosure_requests import Content
from app.services.event_store import EventStoreError
from app.tests.analysis_vectors import make_vector
from app.tests.test_disclosure_route import _encoded
from pdp.schema import (
    PE_IMP_ALLOC,
    PE_IMP_ANTIDEBUG,
    PE_IMP_THREAD,
    PE_IMP_WRITE,
    PE_SECTION_WX,
    Family,
    Signature,
    encode_vector,
)


FILE = Content("ab" * 32, "pe")
ORACLE = (
    Path(__file__).resolve().parents[2] / "measurements" / "oracol-1-verdicte.csv"
)
INJECTION = PE_IMP_ALLOC | PE_IMP_WRITE | PE_IMP_THREAD
MALICIOUS = {"section_flags": PE_SECTION_WX, "import_flags": INJECTION}


def _encode(vector):
    return encode_vector(vector.family, vector.flags, vector.general, vector.block)


def _pe(**block):
    return _encode(make_vector(Family.PE, **block))


@pytest.fixture(autouse=True)
def empty_store():
    event_store.reset_for_tests()


def _report(agent_id, content=FILE):
    """Un agent raportează fișierul, iar banda îl trimite la analiză."""
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        content_state.record_report(
            connection, content, agent_id, f"ev-{agent_id}", now
        )
        content_state.request_evidence(
            connection, content, agent_id, lambda agent_id: False, now
        )
        return ledger.requests_to_send(connection, agent_id, now)


def _answer(agent_id, vector, content=FILE):
    """Raportarea, cererea și răspunsul. Întoarce identificatorul cererii."""
    (request,) = _report(agent_id, content)
    disclosure_answers.receive_answer(
        DisclosureAnswer(
            agent_id=agent_id,
            request_id=request.request_id,
            outcome="ok",
            vector=_encoded(vector),
            extractor_version=f"{vector[0]}+a1b2c3d4e5f6+0f9e8d7c6b5a",
        ),
        200,
    )
    return request.request_id


def _rows(query):
    with event_store.transaction() as connection:
        return connection.execute(query).fetchall()


def _state(content=FILE):
    with event_store.transaction() as connection:
        return content_state.state_of(connection, content)


# ── Verdictul ────────────────────────────────────────────────────────────────


def test_enough_signs_close_the_file_as_malicious(caplog):
    request_id = _answer("agent-1", _pe(**MALICIOUS))

    assert _state() == CLOSED
    ((*key, verdict, score, lit, source, decided_at),) = _rows("SELECT * FROM verdicts")
    assert key == [bytes.fromhex(FILE.sha256), "pe", str(current_version()), "", "T1"]
    assert (verdict, score, source) == ("malițios", 10, request_id)
    assert json.loads(lit) == ["pe_sectiune_wx", "pe_import_injectare"]
    assert [(decided_at,)] == _rows("SELECT closed_at FROM disclosure_requests")

    (record,) = [r for r in caplog.records if r.levelno >= logging.WARNING]
    for detail in (FILE.sha256, "agent-1", "pe_import_injectare"):
        assert detail in record.getMessage()


@pytest.mark.parametrize(
    "block",
    [
        {},
        # Sub prag: un singur semn puternic și unul slab.
        {"import_flags": INJECTION | PE_IMP_ANTIDEBUG},
        # Semnele ating pragul, dar semnătura validă scade scorul sub el.
        {**MALICIOUS, "signature": Signature.VALID},
    ],
)
def test_too_few_signs_leave_the_file_undecided(block, caplog):
    """Regulile YARA nu au rulat, deci fișierul nu se poate închide ca nedetectat."""
    vector = _pe(**block)
    request_id = _answer("agent-1", vector)

    assert _state() == UNDECIDED_BY_POLICY
    assert _rows("SELECT * FROM verdicts") == []
    assert _rows("SELECT request_id, vector FROM t1_evidence") == [(request_id, vector)]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_no_verdict_from_a_vector_contradicts_the_published_oracle():
    """Oracolul a judecat fișierele întregi, cu toate regulile."""
    decisions = {}
    with ORACLE.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            decision = verdicts.judge_vector(bytes.fromhex(row["vector_t1"])).decision
            decisions.setdefault(decision, set()).add(row["verdict_theta_10"])

    assert decisions[Decision.MALICIOUS] == {"malițios"}
    assert set(decisions) == {Decision.MALICIOUS, Decision.UNDECIDED_UNDER_POLICY}


def test_a_policy_that_closes_undetected_files_is_recorded_too(monkeypatch, caplog):
    """Punctul declarat nu ajunge aici; o politică mai relaxată, da."""
    monkeypatch.setattr(verdicts, "judge", partial(judge, alpha=Fraction(0)))

    _answer("agent-1", _pe())

    assert _state() == CLOSED
    assert _rows("SELECT verdict, score, indicators FROM verdicts") == [
        ("nedetectat", 0, "[]")
    ]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_the_same_bytes_under_another_extension_are_judged_apart():
    """Un text e citit ca script doar sub extensia lui."""
    text, script = Content(FILE.sha256, "necunoscută"), Content(FILE.sha256, "ps1")
    _answer("agent-1", _encode(make_vector(Family.OTHER)), text)
    _answer(
        "agent-1",
        _encode(make_vector(Family.SCRIPT, download_tokens=1, dynamic_exec_tokens=1)),
        script,
    )

    assert (_state(text), _state(script)) == (UNDECIDED_BY_POLICY, CLOSED)
    assert _rows("SELECT extension_class FROM verdicts") == [("ps1",)]


# ── După verdict ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("agent_id", ["agent-1", "agent-2"])
@pytest.mark.parametrize("block", [MALICIOUS, {}])
def test_evidence_already_received_is_not_requested_again(block, agent_id):
    _answer("agent-1", _pe(**block))
    state = _state()

    assert _report(agent_id) == []
    assert _state() == state != REQUESTED


def test_evidence_after_a_refusal_still_ends_the_requests():
    """Altfel, refuzul primului ar redeschide fișierul la fiecare agent nou."""
    (refused,) = _report("agent-1")
    now = datetime.now(timezone.utc)
    with event_store.transaction() as connection:
        content_state.fail_request(
            connection, refused, "refused_policy", lambda agent_id: False, "r", now
        )
    _answer("agent-2", _pe())

    assert _report("agent-3") == []
    assert _state() == UNDECIDED_BY_POLICY


# ── O singură tranzacție ─────────────────────────────────────────────────────


@pytest.mark.parametrize("broken", ["judge", "record_verdict"])
def test_a_failed_judgement_leaves_nothing_behind(monkeypatch, broken):
    """Agentul primește 500 și trimite din nou răspunsul."""
    def fail(*arguments, **options):
        raise RuntimeError("oprit")

    module = verdicts if broken == "judge" else content_state
    with monkeypatch.context() as patch:
        patch.setattr(module, broken, fail)
        with pytest.raises(RuntimeError):
            _answer("agent-1", _pe(**MALICIOUS))

    assert _state() == REQUESTED
    assert _rows("SELECT * FROM t1_evidence") == _rows("SELECT * FROM verdicts") == []
    assert _rows("SELECT closed_at FROM disclosure_requests") == [(None,)]


def test_a_verdict_is_never_overwritten():
    """Nici cu dovada altui agent, venită mai târziu."""
    _answer("agent-1", _pe(**MALICIOUS))
    before = _rows("SELECT * FROM verdicts")
    later = datetime.now(timezone.utc) + timedelta(minutes=1)

    with pytest.raises(EventStoreError):
        with event_store.transaction() as connection:
            verdicts.record_verdict(
                connection,
                FILE,
                "T1",
                "alta",
                verdicts.judge_vector(_pe(**MALICIOUS)),
                later,
            )

    assert _rows("SELECT * FROM verdicts") == before
