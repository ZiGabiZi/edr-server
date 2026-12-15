"""
Adaptorul YARA: ce spune o scanare reală devine True, False sau None.

Regulile sunt scrise aici, mici, și rulează cu YARA adevărat. Ce ar strica un
adaptor greșit, fără să se vadă:

    1. tăcerea de la T2 luată drept răspuns ar închide nedetectat un fișier pe
       care regulile pe tot fișierul nu l-au văzut încă;
    2. o scanare eșuată luată drept tăcere ar face la fel, la T3;
    3. o potrivire ieșită dintr-o numărătoare plafonată ar face malițios un
       fișier pe care nicio regulă nu-l descrie.
"""

import subprocess
import sys
from pathlib import Path

import pytest
import yara

from app.analysis import Decision, judge, params, yara_scan
from app.analysis.indicators import Evidence
from app.analysis.yara_scan import ScanFailure, YaraScan, scan
from app.tests.analysis_vectors import make_vector
from pdp.schema import ARCHIVE_ENCRYPTED, FLAG_EXTENSION_MISMATCH, Family

REPO_ROOT = Path(__file__).resolve().parents[2]

MARKER = yara.compile(source="""
rule b_marker { strings: $s = "MARKER" condition: $s }
rule a_marker { strings: $s = "MARKER" condition: $s }
rule altceva  { strings: $s = "ALTCEVA" condition: $s }
""")

# Peste 1.000.000 de apariții ale lui $a: YARA nu le mai numără pe toate.
ZEROS = bytes(3_000_000)

# Compară fiecare octet cu fiecare: pe 200.000 de octeți durează minute.
SLOW = yara.compile(source="""
rule lenta {
    condition:
        for all i in (0..filesize-1) : (
            for all j in (0..filesize-1) : ( uint8(i) == uint8(j) )
        )
}
""")


# --- Scanarea de încredere ----------------------------------------------------

@pytest.mark.parametrize("evidence", [Evidence.T2, Evidence.T3])
def test_any_match_lights_the_group_and_names_the_rules(evidence):
    assert scan(MARKER, b"..MARKER..", evidence) == YaraScan(True, matched=("a_marker", "b_marker"))


def test_silence_is_an_answer_only_at_t3():
    assert scan(MARKER, b"nimic", Evidence.T3) == YaraScan(False)
    assert scan(MARKER, b"nimic", Evidence.T2) == YaraScan(None)


def test_an_empty_file_is_scanned_like_any_other():
    assert scan(MARKER, b"", Evidence.T3) == YaraScan(False)


# --- Scanarea care nu e de încredere ------------------------------------------

@pytest.mark.parametrize("evidence", [Evidence.T2, Evidence.T3])
@pytest.mark.parametrize("source, data", [
    # Adevărată, dar YARA tace.
    ("rule r { strings: $a = { 00 00 } condition: #a > 2000000 }", ZEROS),
    # Falsă, dar YARA o dă potrivită.
    ("rule r { strings: $a = { 00 00 } condition: #a < 2000000 }", ZEROS),
    # Falsă printr-o regulă de care depinde.
    ("private rule p { strings: $a = { 00 00 } condition: #a > 2000000 }"
     " rule r { condition: not p }", ZEROS),
    # O potrivire bună, în aceeași scanare cu una plafonată.
    ('rule buna { strings: $s = "MARKER" condition: $s }'
     " rule r { strings: $a = { 00 00 } condition: #a > 2000000 }", b"MARKER" + ZEROS),
], ids=["ratata", "falsa", "falsa-prin-dependenta", "langa-o-potrivire-buna"])
def test_a_capped_count_makes_the_whole_scan_unknown(source, data, evidence):
    result = scan(yara.compile(source=source), data, evidence)

    assert result.state is None
    assert result.matched == ()
    assert result.failure is ScanFailure.TOO_MANY_MATCHES
    assert result.detail.endswith(":$a")


@pytest.mark.parametrize("evidence", [Evidence.T2, Evidence.T3])
def test_a_real_timeout_is_unknown_and_says_so(evidence):
    result = scan(SLOW, bytes(200_000), evidence, timeout=1)

    assert result.state is None
    assert result.failure is ScanFailure.TIMEOUT
    assert "1 s" in result.detail


@pytest.mark.parametrize("error", [yara.Error("internal error: 30"), MemoryError("fără memorie")])
@pytest.mark.parametrize("evidence", [Evidence.T2, Evidence.T3])
def test_a_yara_error_is_unknown_and_keeps_its_message(monkeypatch, error, evidence):
    # Simulate: nu se pot provoca sigur cu YARA adevărat.
    def fail(*_args):
        raise error

    monkeypatch.setattr(yara_scan, "_match", fail)
    result = scan(MARKER, b"MARKER", evidence)

    assert result.state is None
    assert result.failure is ScanFailure.ERROR
    assert str(error) in result.detail


def test_the_declared_limit_reaches_yara(monkeypatch):
    seen = []
    monkeypatch.setattr(yara_scan, "_match", lambda _r, _d, timeout, _w: seen.append(timeout) or [])

    scan(MARKER, b"", Evidence.T3)

    assert seen == [params.YARA_TIMEOUT_SECONDS]


# --- Împreună cu motorul ------------------------------------------------------

def test_a_failed_scan_never_closes_a_file_not_detected():
    failed = scan(SLOW, bytes(200_000), Evidence.T3, timeout=1)
    result = judge(make_vector(Family.OTHER), yara=failed.state, can_escalate=False)

    assert result.decision is Decision.UNDECIDED_UNDER_POLICY


def test_a_failed_scan_does_not_undo_what_the_structure_already_decides():
    # Arhivă criptată sub o extensie falsă: 5 + 5 = θ, oricare ar fi răspunsul YARA.
    vector = make_vector(
        Family.ARCHIVE, flags=FLAG_EXTENSION_MISMATCH, archive_flags=ARCHIVE_ENCRYPTED,
    )
    failed = scan(SLOW, bytes(200_000), Evidence.T3, timeout=1)

    assert judge(vector, yara=failed.state, can_escalate=False).decision is Decision.MALICIOUS


def test_the_raw_list_from_yara_is_refused_by_the_engine():
    raw = MARKER.match(data=b"MARKER")
    assert raw, "Regula trebuie să se potrivească, altfel testul nu dovedește nimic."

    with pytest.raises(TypeError, match="Starea lui yara"):
        judge(make_vector(Family.OTHER), yara=raw)  # type: ignore[arg-type]


def test_the_engine_itself_does_not_need_yara():
    code = "import sys, app.analysis; sys.exit('yara' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT).returncode == 0


# --- Intrări greșite ----------------------------------------------------------

@pytest.mark.parametrize("foreign", [None, "rule r { condition: true }", [], b""])
def test_rules_that_are_not_compiled_are_refused(foreign):
    with pytest.raises(TypeError, match="yara.Rules"):
        scan(foreign, b"MARKER", Evidence.T3)


@pytest.mark.parametrize("foreign", ["MARKER", bytearray(b"MARKER"), None, [77, 65]])
def test_data_that_is_not_bytes_is_refused(foreign):
    with pytest.raises(TypeError, match="bytes"):
        scan(MARKER, foreign, Evidence.T3)


@pytest.mark.parametrize("foreign", ["T3", 3, None, True])
def test_evidence_must_be_the_enum(foreign):
    with pytest.raises(TypeError, match="Evidence"):
        scan(MARKER, b"MARKER", foreign)


def test_yara_has_nothing_to_scan_at_t1():
    with pytest.raises(ValueError, match="T1"):
        scan(MARKER, b"MARKER", Evidence.T1)


@pytest.mark.parametrize("foreign", ["180", 1.5, None, True])
def test_a_timeout_that_is_not_an_int_is_refused(foreign):
    with pytest.raises(TypeError, match="timeout"):
        scan(MARKER, b"MARKER", Evidence.T3, timeout=foreign)


@pytest.mark.parametrize("unlimited", [0, -1])
def test_a_timeout_that_limits_nothing_is_refused(unlimited):
    with pytest.raises(ValueError, match="timeout"):
        scan(MARKER, b"MARKER", Evidence.T3, timeout=unlimited)
