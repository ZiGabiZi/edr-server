"""
Avertismentele despre verdicte apar în jurnal numai dacă verdictul e în bază.

Un avertisment scris prea devreme nu dă nicio eroare: jurnalul anunță un fișier
malițios despre care baza nu știe nimic, din nou la fiecare reîncercare a agentului.
"""

import logging

import pytest

import app.services.event_store as event_store
from app.services.content_state import CLOSED, UNDECIDED_BY_POLICY
from app.services.event_store import EventStoreError
from app.tests.test_close_verdict import _renamed
from app.tests.test_confirmation import (
    HARMLESS,
    MALICIOUS,
    OTHER_VERSION,
    _confirmation,
    _send_evidence,
)
from app.tests.test_content_state import FILE, park    # noqa: F401
from app.tests.test_disclosure_delivery import park as client_park    # noqa: F401
from app.tests.test_disclosure_delivery import _report, _requested, _rows
from app.tests.test_evidence_reuse import _answers, _evidence_for


logger = logging.getLogger(__name__)


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def _retried(action, table, caplog):
    """
    Avertismentele de după două încercări căzute, apoi de după una reușită.

    Baza refuză orice rând nou din tabel, ca atunci când discul e plin.
    """
    with event_store.transaction() as connection:
        connection.execute(
            f"CREATE TRIGGER refuza BEFORE INSERT ON {table}"
            " BEGIN SELECT RAISE(ABORT, 'refuzat de test'); END"
        )
    caplog.clear()
    for _ in range(2):
        with pytest.raises(EventStoreError):
            action()
    failed = _warnings(caplog)

    with event_store.transaction() as connection:
        connection.execute("DROP TRIGGER refuza")
    action()
    return failed, _warnings(caplog)


# ── Verdictul, pe cele două rute ─────────────────────────────────────────────


def test_a_verdict_from_an_answer_is_announced_once(client_park, caplog):    # noqa: F811
    """Baza cade la cererea de confirmare, după ce verdictul a fost scris."""
    _report(client_park, "a")
    (request,) = _requested(client_park)
    _report(client_park, "a", "agent-2")

    failed, announced = _retried(
        lambda: _send_evidence(client_park, request, MALICIOUS, "agent-1"),
        "disclosure_requests",
        caplog,
    )

    assert failed == []
    (message,) = announced
    assert "judged malicious" in message
    assert _rows("SELECT verdict FROM verdicts") == [("malițios",)]


def test_a_verdict_from_an_event_is_announced_once(client_park, caplog):    # noqa: F811
    """Verdictul vine din dovada dată sub altă extensie; cade chiar evenimentul."""
    _report(client_park, "a")
    (request,) = _requested(client_park)
    _send_evidence(client_park, request, MALICIOUS, "agent-1")

    failed, announced = _retried(
        lambda: _renamed(client_park, "agent-1"), "events", caplog
    )

    assert failed == []
    (message,) = announced
    assert "judged malicious" in message
    assert len(_rows("SELECT verdict FROM verdicts")) == 2


# ── Verdictul pierdut ────────────────────────────────────────────────────────


def test_a_contradiction_is_announced_once(park, caplog):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    request = _confirmation(park, "agent-2")

    failed, announced = _retried(
        lambda: _answers(park, request, HARMLESS), "content_states", caplog
    )

    assert failed == []
    (message,) = announced
    assert "one of them is wrong" in message
    assert park.state() == UNDECIDED_BY_POLICY


def test_a_withdrawn_verdict_is_announced_once(park, caplog):    # noqa: F811
    _evidence_for(park, FILE, MALICIOUS)
    park.reported("agent-2")
    _answers(park, _confirmation(park, "agent-2"), HARMLESS, OTHER_VERSION)
    assert park.state() == CLOSED
    park.reported("agent-3")
    request = _confirmation(park, "agent-3")

    failed, announced = _retried(
        lambda: _answers(park, request, HARMLESS, OTHER_VERSION),
        "content_states",
        caplog,
    )

    assert failed == []
    (message,) = announced
    assert "withdrawn" in message
    assert park.state() == UNDECIDED_BY_POLICY


# ── Depozitul ────────────────────────────────────────────────────────────────


def test_a_cancelled_warning_does_not_come_out_later(caplog):
    with pytest.raises(ValueError):
        with event_store.transaction():
            event_store.warn_after_commit(logger, "anulat")
            raise ValueError
    with event_store.transaction():
        event_store.warn_after_commit(logger, "primul: %s", "a")
        event_store.warn_after_commit(logger, "al doilea: %d", 2)
        assert _warnings(caplog) == []

    assert _warnings(caplog) == ["primul: a", "al doilea: 2"]


def test_the_store_is_free_while_the_warning_is_written():
    """Un jurnal lent nu trebuie să țină pe loc toate rutele."""
    held = []

    class Slow(logging.Handler):
        def emit(self, record):
            held.append(event_store._lock.locked())

    handler = Slow()
    logger.addHandler(handler)
    try:
        with event_store.transaction():
            event_store.warn_after_commit(logger, "scris")
    finally:
        logger.removeHandler(handler)

    assert held == [False]


def test_an_event_does_not_leave_its_warnings_to_the_next_transaction(
    client_park, caplog    # noqa: F811
):
    _report(client_park, "a")
    (stored,) = event_store.all_events()
    new = stored | {"client_event_id": "altul"}

    def complete(connection, sighting):
        event_store.warn_after_commit(logger, "hotărât")
        return new, None, None

    caplog.clear()
    event_store.insert_event(new, complete=complete)

    assert _warnings(caplog) == ["hotărât"]


def test_an_event_stored_meanwhile_by_another_process_announces_nothing(
    client_park, caplog, monkeypatch    # noqa: F811
):
    """Evenimentul lui rămâne; ce a hotărât acesta se anulează."""
    _report(client_park, "a")
    (stored,) = event_store.all_events()
    looked_up = []
    find = event_store._event_by_client_id_locked

    def not_there_yet(connection, client_event_id):
        looked_up.append(client_event_id)
        return None if len(looked_up) == 1 else find(connection, client_event_id)

    def complete(connection, sighting):
        event_store.warn_after_commit(logger, "anulat")
        return dict(stored), None, None

    monkeypatch.setattr(event_store, "_event_by_client_id_locked", not_there_yet)
    caplog.clear()

    assert event_store.insert_event(stored, complete=complete) == stored
    assert len(looked_up) == 2
    assert _warnings(caplog) == []
