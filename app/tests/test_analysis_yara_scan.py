"""
Adaptorul YARA: ce spune o scanare reală devine True, False sau None.

Regulile sunt scrise aici, mici, și rulează cu YARA adevărat. Ce ar strica un
adaptor greșit, fără să se vadă:

    1. tăcerea de la T2 luată drept răspuns ar închide nedetectat un fișier pe
       care regulile pe tot fișierul nu l-au văzut încă;
    2. o scanare eșuată luată drept tăcere ar face la fel, la T3;
    3. o potrivire ieșită dintr-o numărătoare plafonată ar face malițios un
       fișier pe care nicio regulă nu-l descrie;
    4. la T2, o potrivire făcută de zerourile puse în locul octeților lipsă ar
       da un verdict pe care fișierul întreg nu-l dă.
"""

import random
import subprocess
import sys
from pathlib import Path

import pytest
import yara

from app.analysis import Decision, judge, params, yara_scan
from app.analysis.early_rules import Classification, classify_ruleset
from app.analysis.reconstruction import reconstruct
from app.analysis.yara_scan import ScanFailure, YaraScan, scan_file, scan_regions
from app.tests.analysis_vectors import make_vector
from pdp.schema import ARCHIVE_ENCRYPTED, FLAG_EXTENSION_MISMATCH, Family

REPO_ROOT = Path(__file__).resolve().parents[2]

MARKERS = """
rule b_marker { strings: $s = "MARKER" condition: $s }
rule a_marker { strings: $s = "MARKER" condition: $s }
rule altceva  { strings: $s = "ALTCEVA" condition: $s }
"""
MARKER = yara.compile(source=MARKERS)

# Peste 1.000.000 de apariții ale lui $a: YARA nu le mai numără pe toate.
ZEROS = bytes(3_000_000)

# Compară fiecare octet cu fiecare: pe 200.000 de octeți durează minute.
SLOW = """
rule lenta {
    condition:
        for all i in (0..filesize-1) : (
            for all j in (0..filesize-1) : ( uint8(i) == uint8(j) )
        )
}
"""


def at_t3(source, data, **options):
    return scan_file(yara.compile(source=source), data, **options)


def at_t2(source, size, regions, **options):
    return scan_regions(
        yara.compile(source=source), classify_ruleset(source), reconstruct(size, regions), **options,
    )


def at_t2_with_everything(source, data, **options):
    return at_t2(source, len(data), [(0, data)], **options)


both_tiers = pytest.mark.parametrize("scan", [at_t2_with_everything, at_t3], ids=["T2", "T3"])


# --- Scanarea de încredere ----------------------------------------------------

@both_tiers
def test_any_match_lights_the_group_and_names_the_rules(scan):
    assert scan(MARKERS, b"..MARKER..") == YaraScan(True, matched=("a_marker", "b_marker"))


def test_silence_is_an_answer_only_at_t3():
    assert at_t3(MARKERS, b"nimic") == YaraScan(False)
    assert at_t2_with_everything(MARKERS, b"nimic") == YaraScan(None)


def test_an_empty_file_is_scanned_like_any_other():
    assert at_t3(MARKERS, b"") == YaraScan(False)
    assert at_t2_with_everything(MARKERS, b"") == YaraScan(None)


# --- T2: potrivirea trebuie să stea în octeții primiți ------------------------

def r(condition, strings=""):
    return f"rule r {{ {'strings: ' + strings if strings else ''} condition: {condition} }}"


USED = YaraScan(True, matched=("r",))
NOT_PROVEN = YaraScan(None, unproven=("r",))


@pytest.mark.parametrize("source, whole, start, end", [
    # Zerourile completează un șir care în fișier nu există.
    (r("$a", "$a = { 41 42 00 00 }"), b"....ABCD....", 0, 6),
    (r("$a", "$a = { 41 42 [1-6] 00 }"), b"....ABCDEFGHIJ", 0, 8),
    # Zerourile taie un cuvânt: în fișier, ABCD face parte din ABCDE.
    (r("$a", '$a = "ABCD" fullword'), b"....ABCDE...", 0, 8),
    (r("$a", '$a = "ABCD" fullword'), b"...XABCD....", 4, 12),
    (r("$a", r"$a = /ABCD\b/"), b"....ABCDE...", 0, 8),
    # La fel pe wide, unde și litera de lângă ocupă doi octeți.
    (r("$a", '$a = "AB" wide fullword'), b"....A\0B\0C\0....", 0, 8),
    (r("$a", '$a = "AB" wide fullword'), b"..C\0A\0B\0......", 4, 14),
    # O citire care dă peste zerouri.
    (r("uint16(8) == 0"), b"........XY..", 0, 8),
    (r("uint16(8) == 0x0058"), b"........XY..", 0, 9),
    # Citirea din afara regiunilor e chiar poziția celeilalte citiri.
    (r("uint8(uint8(10)) == 0x4D"), b"M...........", 0, 8),
    (r("$a at uint8(10)", '$a = "MZ"'), b"MZ..........", 0, 8),
])
def test_a_match_made_by_the_missing_bytes_is_not_used(source, whole, start, end):
    compiled = yara.compile(source=source)
    partial = reconstruct(len(whole), [(start, whole[start:end])])
    assert compiled.match(data=partial.data), "YARA trebuie să fie păcălită, altfel testul nu dovedește nimic."
    assert not compiled.match(data=whole)

    assert at_t2(source, len(whole), [(start, whole[start:end])]) == NOT_PROVEN


@pytest.mark.parametrize("start, end, expected", [
    (2, 10, USED),          # exact cei doi octeți de pe fiecare parte
    (3, 10, NOT_PROVEN),
    (2, 9, NOT_PROVEN),
    (0, 12, USED),
])
def test_two_bytes_on_each_side_must_be_received_too(start, end, expected):
    whole = b"....ABCD...."
    assert at_t2(r("$a", '$a = "ABCD"'), len(whole), [(start, whole[start:end])]) == expected


@pytest.mark.parametrize("whole, start, end", [
    (b"ABCD........", 0, 6),
    (b"........ABCD", 6, 12),
    (b".ABCD.......", 0, 7),
    (b"ABCD", 0, 4),
])
def test_where_the_file_ends_no_neighbour_is_asked_for(whole, start, end):
    assert at_t2(r("$a", '$a = "ABCD"'), len(whole), [(start, whole[start:end])]) == USED


def test_a_match_across_two_touching_regions_is_received():
    whole = b"....ABCD...."
    source = r("$a", '$a = "ABCD"')

    assert at_t2(source, 12, [(6, whole[6:]), (0, whole[:6])]) == USED
    assert at_t2(source, 12, [(7, whole[7:]), (0, whole[:6])]) == YaraScan(None)


def test_a_long_match_is_checked_to_its_real_end():
    # YARA arată doar primii 512 octeți ai unei potriviri, dar îi spune lungimea.
    source = r("$a", "$a = { 41 42 43 44 [1000-3000] 00 00 00 00 }")
    whole = b"ABCD" + b"." * 5000

    assert at_t2(source, len(whole), [(0, whole[:2000])]) == NOT_PROVEN


def test_every_reported_match_counts_not_only_the_first():
    # Nu știm pe care dintre ele s-a sprijinit condiția.
    whole = b"..ABCD......ABCD...."
    source = r("$a", '$a = "ABCD"')

    assert at_t2(source, 20, [(0, whole[:8])]) == USED
    assert at_t2(source, 20, [(0, whole[:8]), (12, whole[12:])]) == NOT_PROVEN


@pytest.mark.parametrize("source, whole, start, end", [
    (r("uint16(0) == 0x5A4D"), b"MZ..........", 0, 2),
    (r("uint32be(filesize - 4) == 0x41424344"), b"........ABCD", 8, 12),
    (r("uint8(uint8(1)) == 0x58"), b".\x04..X.......", 0, 5),
    (r("filesize == 12"), b"............", 0, 1),
    # În afara fișierului, citirea e nedefinită oricât am avea din el.
    (r("uint8(100) == 1 or uint8(0) == 0x2E"), b"............", 0, 1),
    (r("uint8(0 - 5) == 1 or uint8(0) == 0x2E"), b"............", 0, 1),
    (r("uint8(uint8(100)) == 1 or uint8(0) == 0x2E"), b"............", 0, 1),
    (r("uint8(uint8(100) + 1) == 1 or uint8(0) == 0x2E"), b"............", 0, 1),
])
def test_a_condition_on_received_bytes_is_used(source, whole, start, end):
    assert at_t2(source, len(whole), [(start, whole[start:end])]) == USED
    assert at_t3(source, whole).state is True


def test_a_read_too_big_for_yara_is_not_trusted():
    # YARA calculează pe 64 de biți, Python fără limită: ar citi altundeva.
    source = r("uint8(0x7fffffffffffffff + uint8(1)) == 1 or uint8(0) == 0x2E")
    assert at_t2_with_everything(source, b"....") == NOT_PROVEN


def test_rules_that_need_the_whole_file_are_set_aside_at_t2():
    source = """
    rule timpurie  { strings: $a = "ABCD" condition: $a }
    rule negatie   { strings: $a = "ABCD" $b = "WXYZ" condition: $a and not $b }
    rule ajutor    { condition: true }
    rule dependenta { condition: ajutor }
    """
    whole = b"..ABCD......WXYZ"

    assert at_t2(source, 16, [(0, whole[:8])]) == YaraScan(True, matched=("ajutor", "timpurie"))
    assert at_t3(source, whole).matched == ("ajutor", "dependenta", "timpurie")


def test_one_proven_rule_is_enough_and_the_other_is_named_apart():
    source = """
    rule buna    { strings: $a = "ABCD" condition: $a }
    rule ghicita { strings: $a = { 59 5A 00 00 } condition: $a }
    """
    whole = b"..ABCD....YZyz.."

    assert at_t2(source, 16, [(0, whole[:8]), (8, whole[8:12])]) == YaraScan(
        True, matched=("buna",), unproven=("ghicita",),
    )


# --- Invarianța: ce se folosește la T2 nu lipsește pe fișierul întreg ---------

INVARIANCE = r"""
rule text       { strings: $a = "ABCD" condition: $a }
rule cuvant     { strings: $a = "AB" fullword condition: $a }
rule cuvant_wide { strings: $a = "AB" wide ascii fullword nocase condition: $a }
rule hex_zero   { strings: $a = { 41 42 00 } condition: $a }
rule hex_salt   { strings: $a = { 41 [1-5] 00 [0-2] 00 } condition: $a }
rule hex_lant   { strings: $a = { 41 42 [-] 00 00 } condition: $a }
rule hex_negat  { strings: $a = { 41 ~42 } condition: $a }
rule expresie   { strings: $a = /AB[^Z]{1,9}C/ condition: $a }
rule expresie_lacoma { strings: $a = /A[A-Z]*/ condition: #a > 2 }
rule margine    { strings: $a = /\bAB(CD)?\b/ condition: $a }
rule margine_interioara { strings: $a = /AB\B/ condition: $a }
rule sfarsit    { strings: $a = /\x00\x00$/ condition: $a }
rule inceput    { strings: $a = /^AB/ condition: $a }
rule numar      { strings: $a = "A" condition: #a > 3 }
rule doua       { strings: $a = "AB" $b = "CD" $c = { 00 00 00 } condition: 2 of them }
rule loc        { strings: $a = "AB" condition: $a at 0 or $a in (filesize - 8 .. filesize) }
rule loc_citit  { strings: $a = "AB" condition: $a at uint8(0) & 0x0F }
rule citire     { condition: uint8(5) == 0 or uint16(filesize - 4) == 0 }
rule citire_prin_citire { condition: uint8(uint8(2) & 0x1F) == 0 or uint8(uint8(3)) == 0x41 }
rule xorat      { strings: $a = "AB" xor(1-255) condition: $a }
"""


def test_no_match_used_at_t2_is_missing_on_the_whole_file():
    rules, classified = yara.compile(source=INVARIANCE), classify_ruleset(INVARIANCE)
    assert all(rule.early for rule in classified.values())

    rng = random.Random(20261215)
    used, invented, liars = set(), set(), []

    for _ in range(3000):
        size = rng.randrange(8, 60)
        whole = bytes(rng.choice(b"AAABBBCDZ.\0\0-a") for _ in range(size))
        regions = []
        for _ in range(rng.randrange(1, 4)):
            offset = rng.randrange(size)
            regions.append((offset, whole[offset:offset + rng.randrange(1, 30)]))
        partial = reconstruct(size, regions)

        truth = {match.rule for match in rules.match(data=whole)}
        result = scan_regions(rules, classified, partial)

        used.update(result.matched)
        invented.update(set(result.unproven) - truth)
        liars += [(name, whole, regions) for name in result.matched if name not in truth]

    assert liars == []
    # Proba are rost doar dacă zerourile chiar inventează potriviri, iar
    # verificarea nu le aruncă pe toate.
    assert len(invented) >= 12, sorted(invented)
    assert used == set(classified), sorted(set(classified) - used)


# --- Scanarea care nu e de încredere ------------------------------------------

@both_tiers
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
def test_a_capped_count_makes_the_whole_scan_unknown(source, data, scan):
    result = scan(source, data)

    assert result.state is None
    assert result.matched == ()
    assert result.failure is ScanFailure.TOO_MANY_MATCHES
    assert result.detail.endswith(":$a")


@both_tiers
def test_a_real_timeout_is_unknown_and_says_so(scan):
    result = scan(SLOW, bytes(200_000), timeout=1)

    assert result.state is None
    assert result.failure is ScanFailure.TIMEOUT
    assert "1 s" in result.detail


@pytest.mark.parametrize("error", [yara.Error("internal error: 30"), MemoryError("fără memorie")])
@both_tiers
def test_a_yara_error_is_unknown_and_keeps_its_message(monkeypatch, error, scan):
    # Simulate: nu se pot provoca sigur cu YARA adevărat.
    def fail(*_args):
        raise error

    monkeypatch.setattr(yara_scan, "_match", fail)
    result = scan(MARKERS, b"MARKER")

    assert result.state is None
    assert result.failure is ScanFailure.ERROR
    assert str(error) in result.detail


@both_tiers
def test_the_declared_limit_reaches_yara(monkeypatch, scan):
    seen = []
    monkeypatch.setattr(yara_scan, "_match", lambda _r, _d, timeout, _w: seen.append(timeout) or [])

    scan(MARKERS, b"")

    assert seen == [params.YARA_TIMEOUT_SECONDS]


# --- Împreună cu motorul ------------------------------------------------------

def test_a_failed_scan_never_closes_a_file_not_detected():
    failed = at_t3(SLOW, bytes(200_000), timeout=1)
    result = judge(make_vector(Family.OTHER), yara=failed.state, can_escalate=False)

    assert result.decision is Decision.UNDECIDED_UNDER_POLICY


def test_a_failed_scan_does_not_undo_what_the_structure_already_decides():
    # Arhivă criptată sub o extensie falsă: 5 + 5 = θ, oricare ar fi răspunsul YARA.
    vector = make_vector(
        Family.ARCHIVE, flags=FLAG_EXTENSION_MISMATCH, archive_flags=ARCHIVE_ENCRYPTED,
    )
    failed = at_t3(SLOW, bytes(200_000), timeout=1)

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

CLASSIFIED = classify_ruleset(MARKERS)
PARTIAL = reconstruct(6, [(0, b"MARKER")])


@pytest.mark.parametrize("foreign", [None, "rule r { condition: true }", [], b""])
def test_rules_that_are_not_compiled_are_refused(foreign):
    with pytest.raises(TypeError, match="yara.Rules"):
        scan_file(foreign, b"MARKER")
    with pytest.raises(TypeError, match="yara.Rules"):
        scan_regions(foreign, CLASSIFIED, PARTIAL)


@pytest.mark.parametrize("foreign", ["MARKER", bytearray(b"MARKER"), None, [77, 65], PARTIAL])
def test_a_whole_file_that_is_not_bytes_is_refused(foreign):
    with pytest.raises(TypeError, match="bytes"):
        scan_file(MARKER, foreign)


@pytest.mark.parametrize("foreign", [b"MARKER", None, [(0, b"MARKER")]])
def test_regions_that_were_not_put_in_place_are_refused(foreign):
    # Octeții simpli nu spun care dintre ei au fost primiți.
    with pytest.raises(TypeError, match="Reconstruction"):
        scan_regions(MARKER, CLASSIFIED, foreign)


@pytest.mark.parametrize("foreign", [None, [], "a_marker", [("a_marker", Classification(True))]])
def test_classified_must_be_a_mapping(foreign):
    with pytest.raises(TypeError, match="dicționar"):
        scan_regions(MARKER, foreign, PARTIAL)


@pytest.mark.parametrize("foreign", [
    {},
    {name: CLASSIFIED[name] for name in ("a_marker", "b_marker")},
    {**CLASSIFIED, "in_plus": Classification(True)},
], ids=["gol", "lipseste-una", "una-in-plus"])
def test_a_classification_of_another_ruleset_is_refused(foreign):
    with pytest.raises(ValueError, match="aceleași reguli"):
        scan_regions(MARKER, foreign, PARTIAL)


@pytest.mark.parametrize("foreign", ["180", 1.5, None, True])
def test_a_timeout_that_is_not_an_int_is_refused(foreign):
    with pytest.raises(TypeError, match="timeout"):
        scan_file(MARKER, b"MARKER", timeout=foreign)
    with pytest.raises(TypeError, match="timeout"):
        scan_regions(MARKER, CLASSIFIED, PARTIAL, timeout=foreign)


@pytest.mark.parametrize("unlimited", [0, -1])
def test_a_timeout_that_limits_nothing_is_refused(unlimited):
    with pytest.raises(ValueError, match="timeout"):
        scan_file(MARKER, b"MARKER", timeout=unlimited)
    with pytest.raises(ValueError, match="timeout"):
        scan_regions(MARKER, CLASSIFIED, PARTIAL, timeout=unlimited)
