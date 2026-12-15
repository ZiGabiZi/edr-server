"""
Judecata fișierului întreg: ce va spune oracolul despre un fișier.

Regulile YARA sunt scrise aici, iar fișierele sunt construite sau vin din
fixture-urile lui pdp din edr-agent; niciunul nu e din corpus.
"""

import json

import pytest
import yara

from app.analysis import NOTE_UNREADABLE, Decision, judge, whole_file
from app.analysis.early_rules import classify_ruleset
from app.analysis.params import ORACLE, PARAMETER_SETS, ROBUSTNESS_HIGH, ROBUSTNESS_LOW
from app.analysis.reconstruction import reconstruct
from app.analysis.whole_file import Verdict, judge_file
from app.analysis.yara_scan import ScanFailure, YaraScan, scan_regions
from app.tests.test_pdp import FIXTURES_RELATIVE_PATH, _agent_fixture_builder
from app.tests.test_wire_contract import require_peer_repo
from pdp import decode_vector, extension_from_path

SOURCE = """
rule marcaj  { strings: $s = "MARKER" condition: $s }
rule cap     { strings: $s = "MARKER" condition: $s and filesize < 100 }
"""
RULES = yara.compile(source=SOURCE)

# Compară fiecare octet cu fiecare: pe 200.000 de octeți durează minute.
SLOW = yara.compile(source="""
rule lenta {
    condition:
        for all i in (0..filesize-1) : (
            for all j in (0..filesize-1) : ( uint8(i) == uint8(j) )
        )
}
""")

NO_ANSWER = YaraScan(None, failure=ScanFailure.TIMEOUT, detail="peste 180 s")


@pytest.fixture(scope="module")
def fixtures():
    """Fixture-urile pdp: nume → (conținut, vectorul așteptat pe agent)."""
    root = require_peer_repo("judecata fișierelor din fixture-urile pdp") / FIXTURES_RELATIVE_PATH
    builder = _agent_fixture_builder(root)
    expected = json.loads((root / "expected_vectors.json").read_text(encoding="utf-8"))
    return {
        name: (
            builder.IN_MEMORY[name]() if name in builder.IN_MEMORY else (root / name).read_bytes(),
            bytes.fromhex(reference["vector"]),
        )
        for name, reference in expected.items()
    }


def outcome(result):
    return [(item.verdict, item.judgement.interval.score) for item in result.verdicts]


# --- Extensia face parte din intrare ------------------------------------------

def test_the_same_bytes_get_another_verdict_under_another_extension(fixtures):
    # Exemplul din PROTOCOL §3.7. Dacă verdictul s-ar ține doar pe amprentă,
    # scriptul trimis întâi ca .txt ar rămâne închis și după redenumire.
    data, _ = fixtures["tokens.ps1"]

    as_script = judge_file(data, "ps1", RULES, PARAMETER_SETS)
    as_text = judge_file(data, "txt", RULES, PARAMETER_SETS)

    assert outcome(as_script) == [(Verdict.MALICIOUS, 20)] * 3
    assert outcome(as_text) == [(Verdict.NOT_DETECTED, 0)] * 3
    assert as_script.extension_class != as_text.extension_class
    assert as_script.scan == as_text.scan == YaraScan(False)


# --- Verdictul ----------------------------------------------------------------

def test_a_rule_decides_alone_and_is_named():
    result = judge_file(b"..MARKER..", "txt", RULES)

    assert result.extension_class == "altă_extensie_cunoscută"
    assert result.scan.matched == ("cap", "marcaj")
    assert outcome(result) == [(Verdict.MALICIOUS, 15)]


def test_by_default_only_the_oracle_threshold_is_judged():
    verdict, = judge_file(b"nimic", "txt", RULES).verdicts

    assert verdict.judgement.params is ORACLE
    assert verdict.verdict is Verdict.NOT_DETECTED


def test_the_thresholds_are_judged_in_order_on_a_single_scan(monkeypatch, fixtures):
    scans = []
    monkeypatch.setattr(whole_file, "scan_file", lambda *_: scans.append(1) or YaraScan(False))

    result = judge_file(fixtures["zip_encrypted.zip"][0], "pdf", RULES, PARAMETER_SETS)

    # Arhivă criptată sub altă extensie: 5 + 5.
    assert [item.judgement.params for item in result.verdicts] == list(PARAMETER_SETS)
    assert outcome(result) == [
        (Verdict.MALICIOUS, 10), (Verdict.MALICIOUS, 10), (Verdict.NOT_DETECTED, 10),
    ]
    assert scans == [1]


def test_a_failed_scan_fails_only_the_verdicts_that_needed_it(monkeypatch, fixtures):
    monkeypatch.setattr(whole_file, "scan_file", lambda *_: NO_ANSWER)

    result = judge_file(fixtures["zip_encrypted.zip"][0], "pdf", RULES, (ORACLE, ROBUSTNESS_HIGH))

    assert outcome(result) == [(Verdict.MALICIOUS, 10), (Verdict.ANALYSIS_FAILED, 10)]
    assert result.scan == NO_ANSWER


def test_a_real_timeout_gives_analysis_failed_with_its_cause():
    result = judge_file(bytes(200_000), "dat", SLOW, (ROBUSTNESS_LOW, ORACLE), timeout=1)

    assert outcome(result) == [(Verdict.ANALYSIS_FAILED, 0)] * 2
    assert result.scan.failure is ScanFailure.TIMEOUT


def test_a_broken_file_is_judged_not_failed():
    # Semnătura PE e la locul ei, dar antetul care îi urmează e tăiat.
    broken = b"MZ" + bytes(58) + (0x40).to_bytes(4, "little") + b"PE\0\0" + b"\xff" * 6
    verdict, = judge_file(broken, "exe", RULES).verdicts

    assert NOTE_UNREADABLE in verdict.judgement.notes
    assert verdict.verdict is Verdict.NOT_DETECTED


def test_an_empty_file_has_a_verdict():
    assert outcome(judge_file(b"", "", RULES)) == [(Verdict.NOT_DETECTED, 0)]


# --- Împreună cu agentul și cu treptele de dinainte ---------------------------

def test_the_vector_is_the_one_the_agent_would_send(fixtures):
    different = [
        name for name, (data, expected) in fixtures.items()
        if judge_file(data, extension_from_path(name), RULES).vector != expected
    ]

    assert fixtures and different == []


@pytest.mark.parametrize("extra", [b"", b"..MARKER.."])
@pytest.mark.parametrize("params", PARAMETER_SETS, ids=lambda params: params.name)
def test_what_t1_or_t2_closes_the_whole_file_confirms(fixtures, params, extra):
    classified = classify_ruleset(SOURCE)
    closed, contradicted = 0, []

    for name, (data, _) in fixtures.items():
        data += extra
        for extension in (extension_from_path(name), "txt"):
            final, = judge_file(data, extension, RULES, (params,)).verdicts
            vector = decode_vector(judge_file(data, extension, RULES).vector)

            for size in (None, 0, 64, len(data)):       # None: doar T1
                state = None
                if size is not None:
                    tail = max(0, len(data) - size)
                    partial = reconstruct(len(data), [(tail, data[tail:])])
                    state = scan_regions(RULES, classified, partial).state

                decision = judge(vector, yara=state, params=params).decision
                if decision is not Decision.ESCALATE:
                    closed += 1
                    if decision.value != final.verdict.value:
                        contradicted.append((name, extension, size))

    assert closed > 0
    assert contradicted == []


# --- Intrări greșite ----------------------------------------------------------

@pytest.mark.parametrize("foreign", [5, None, "MARKER", bytearray(b"MARKER"), [77, 65], memoryview(b"MARKER")])
def test_content_that_is_not_bytes_is_refused(foreign):
    with pytest.raises(TypeError, match="data"):
        judge_file(foreign, "txt", RULES)


@pytest.mark.parametrize("foreign, error", [
    (None, TypeError),                  # lipsă, nu „fără extensie”
    (b"ps1", TypeError),
    ("tokens.ps1", ValueError),
    (r"C:\Temp\tokens.ps1", ValueError),
])
def test_an_extension_that_is_not_one_is_refused(foreign, error):
    with pytest.raises(error, match="xtensi"):
        judge_file(b"MARKER", foreign, RULES)


@pytest.mark.parametrize("foreign", [None, SOURCE, b"", YaraScan(False)])
def test_rules_that_are_not_compiled_are_refused(foreign):
    with pytest.raises(TypeError, match="yara.Rules"):
        judge_file(b"MARKER", "txt", foreign)


def test_without_parameters_there_is_no_verdict_to_give():
    with pytest.raises(ValueError, match="setul de parametri"):
        judge_file(b"MARKER", "txt", RULES, ())


@pytest.mark.parametrize("foreign", [(10,), ("oracol",), (ORACLE, None)])
def test_a_threshold_that_is_not_a_parameter_set_is_refused(foreign):
    with pytest.raises(TypeError, match="EngineParams"):
        judge_file(b"MARKER", "txt", RULES, foreign)


@pytest.mark.parametrize("timeout, error", [(0, ValueError), (-1, ValueError), ("180", TypeError)])
def test_the_time_limit_must_limit_something(timeout, error):
    with pytest.raises(error, match="timeout"):
        judge_file(b"MARKER", "txt", RULES, timeout=timeout)
