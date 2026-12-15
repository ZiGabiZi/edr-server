"""
Regulile timpurii: ce reguli pot rula la T2, pe reconstrucția rară.

Garanția e una singură: o regulă timpurie care se potrivește când lipsesc
bucăți din fișier se potrivește și când nu lipsește nimic. Testele o verifică cu
YARA adevărat, pe un fișier mic din care scot pe rând fiecare combinație de
șiruri, și arată pentru fiecare formă exclusă un caz în care ea ar minți.
"""

import itertools
import random

import pytest
import yara

from app.analysis.early_rules import (
    Arithmetic,
    Classification,
    FileSize,
    Number,
    Read,
    RuleSyntaxError,
    classify,
    classify_ruleset,
    reads_received,
)
from app.analysis.reconstruction import reconstruct

# Capul fișierului e mereu primit; celelalte bucăți, fiecare la locul ei, pot
# lipsi. AAAA apare de două ori, ca numărul de apariții să aibă ce arăta.
HEAD = b"MZ\x10\x00\x00\x00\x00\x00"
PIECES = (b"AAAA", b"BBBB", b"CCCC", b"AAAA")
STRINGS = '$a = "AAAA" $b = "BBBB" $c = "CCCC"'
FULL = HEAD + b"".join(piece + b"...." for piece in PIECES)


def rebuild(received):
    """Fișierul cu zerouri în locul bucăților neprimite."""
    data = bytearray(FULL)
    for index, piece in enumerate(PIECES):
        if not received[index]:
            start = len(HEAD) + 8 * index
            data[start:start + len(piece)] = bytes(len(piece))
    return bytes(data)


PARTIAL = [rebuild(received) for received in itertools.product((True, False), repeat=len(PIECES))]


def rule(condition, strings=STRINGS, header="rule r"):
    body = f"strings: {strings} " if strings else ""
    return f"{header} {{ meta: score = 75 {body}condition: {condition} }}"


def lies(condition, strings=STRINGS):
    """Se potrivește regula pe o reconstrucție, dar nu pe fișierul întreg?"""
    # Șirurile nefolosite opresc compilarea; le folosim fără să schimbăm sensul.
    used = f"({condition}) and (#a + #b + #c >= 0)" if strings == STRINGS else condition
    compiled = yara.compile(source='import "math"\n' + rule(used, strings))
    return not compiled.match(data=FULL) and any(compiled.match(data=data) for data in PARTIAL)


# --- Formele admise --------------------------------------------------------------

EARLY = [
    "$a",
    "$a and $b",
    "$a or ($b and $c)",
    "any of them",
    "all of them",
    "2 of them",
    "2 of ($a, $b, $c)",
    "any of ($a*) and all of ($b*, $c)",
    "50% of them",
    "$a at 8",
    "$a in (0..20)",
    "$a in (filesize - 40 .. filesize)",
    "any of them in (0..filesize)",
    "any of ($a*) at 8",
    "#a > 1",
    "#a >= 2",
    "1 < #a",
    "2 <= #a",
    "#a + #b >= 3",
    "#a + 1 > 2",
    "#a in (0..20) >= 1",
    "#a",
    "true and $a",
    "filesize < 1MB and $a",
    "filesize == 40 and $a",
    "filesize > 1KB or $a",
    "uint16(0) == 0x5A4D and $a",
    "uint16be(0) == 0x4D5A and $a",
    "uint8(0) != 0 and $a",
    "0x5A4D == uint16(0) and $a",
    "uint8(uint8(2) - 0x0F) == 0x5A and $a",
    "uint8(0) & 0x40 and $a",
    "$a at uint8(2) - 8",
    "$a /* not $b */ // not $c\n",
]


@pytest.mark.parametrize("condition", EARLY)
def test_a_form_that_more_strings_cannot_turn_off_is_early(condition):
    assert classify(rule(condition)) == Classification(True, reads=classify(rule(condition)).reads)
    assert not lies(condition)


def test_the_admitted_forms_do_match_something():
    """Fără asta, testul de mai sus ar trece și cu reguli care tac mereu."""
    silent = [
        condition for condition in EARLY
        if not yara.compile(source=rule(f"({condition}) and (#a + #b + #c >= 0)")).match(data=FULL)
    ]

    assert silent == []


# --- Formele excluse, fiecare cu un caz în care minte ---------------------------------

@pytest.mark.parametrize("condition, reason", [
    ("$a and not $b", "negație"),
    ("not (2 of them) and $a", "negație"),
    ("none of them", "negație"),
    ("none of ($b, $c) and $a", "negație"),
    ("0 of ($b) and $a", "negație"),
    ("#a == 1", "număr exact sau maxim de apariții"),
    ("#a != 2", "număr exact sau maxim de apariții"),
    ("#a < 2", "număr exact sau maxim de apariții"),
    ("#a <= 1", "număr exact sau maxim de apariții"),
    ("2 > #a", "număr exact sau maxim de apariții"),
    ("#a == #b and $a", "număr exact sau maxim de apariții"),
    ("#b > #a", "număr exact sau maxim de apariții"),
    ("#a - #b > 0 and 5 - #a > 3", "operația - pe un număr de apariții"),
    ("@a[1] > 8", "poziția sau lungimea unei apariții"),
    ("for all i in (1..#a) : (@a[i] > 8) and $a", "for"),
    ("for 1 of ($b, $c) : (# == 0) and $a", "for"),
    ("math.entropy(0, filesize) < 2", "modulul math"),
])
def test_a_form_that_can_lie_stays_at_t3(condition, reason):
    assert classify(rule(condition)) == Classification(False, reason)
    assert lies(condition)


@pytest.mark.parametrize("condition, reason", [
    # Nu avem cum verifica din ce octeți a citit modulul.
    ('pe.is_dll() and $a', "modulul pe"),
    ('hash.md5(0, 4) == "x" or $a', "modulul hash"),
    # Cealaltă regulă poate fi una de la T3.
    ("alta_regula and $a", "formă nerecunoscută la alta_regula"),
    ("any of (alta*) and $a", "formă nerecunoscută la alta"),
    # Adevărate sau nu, formele acestea n-au fost analizate.
    ("defined $a", "formă nerecunoscută la defined"),
    ("$a at -1", "formă nerecunoscută la -"),
    ("#a * 2 > 3", "operația * pe un număr de apariții"),
    ("uint8(0) ^ 1 == 1", "formă nerecunoscută la ^"),
    ("$a at #b", "poziție care depinde de apariții"),
    ("uint8(#a) == 0", "poziție care depinde de apariții"),
    ("($a and $b) == 1", "comparație cu == între valori nerecunoscute"),
    ('"x" contains "x"', 'formă nerecunoscută la "x"'),
    ("$a and", "formă nerecunoscută la sfârșit"),
    ("($a", "formă nerecunoscută la sfârșit"),
    ("$a $b", "formă nerecunoscută la $b"),
    ("2 of", "formă nerecunoscută la sfârșit"),
])
def test_what_is_not_recognised_stays_at_t3(condition, reason):
    assert classify(rule(condition)) == Classification(False, reason)


@pytest.mark.parametrize("header, reason", [
    ("private rule r", "regulă private"),
    ("global rule r", "regulă global"),
    ("global private rule r", "regulă global și private"),
])
def test_a_private_or_global_rule_stays_at_t3(header, reason):
    assert classify(rule("$a", header=header)) == Classification(False, reason)


def test_a_private_string_stays_at_t3_because_yara_hides_where_it_matched():
    strings = '$a = "AAAA" private $b = "BBBB"'
    match, = yara.compile(source=rule("$a and $b", strings)).match(data=FULL)

    assert [string.instances for string in match.strings if string.identifier == "$a"] == [[]]
    assert classify(rule("$a and $b", strings)) == Classification(False, "șir privat")


FULLWORD_REGEX = "$a = /AB(-x+-z+)?/ fullword"


def test_a_fullword_regex_stays_at_t3_because_distant_bytes_change_its_length():
    compiled = yara.compile(source=rule("$a", FULLWORD_REGEX))
    whole, cut = b"..AB-xx-zzQ...", 7
    match, = compiled.match(data=whole[:cut] + bytes(len(whole) - cut))
    found, = match.strings[0].instances

    # Se potrivește „AB”, iar cei doi octeți de după el sunt primiți.
    assert (found.offset, found.matched_length) == (2, 2) and 2 + 2 + 2 <= cut
    # Pe fișierul întreg YARA alege „AB-xx-zz”, urmat de Q, deci nu e cuvânt.
    assert not compiled.match(data=whole)

    assert classify(rule("$a", FULLWORD_REGEX)) == Classification(False, "expresie regulată cu fullword")


@pytest.mark.parametrize("strings, early", [
    ("$a = /AB+/ wide ascii nocase fullword", False),
    ('$b = "CD" $a = /AB+/i fullword $c = "EF"', False),
    ("$a = /AB+/ // comentariu\n fullword", False),
    ("$a = /AB+/ wide nocase", True),
    ("$a = /AB fullword/", True),
    ('$a = /AB+/ $b = "CD" fullword', True),        # fullword e al celuilalt șir
    ('$b = "CD" fullword $a = /AB+/', True),
])
def test_fullword_counts_only_on_the_regex_itself(strings, early):
    yara.compile(source=rule("any of them", strings))

    assert classify(rule("any of them", strings)).early is early


# --- Condiții la întâmplare, cu sămânță fixă ---------------------------------------------

ATOMS = (
    "$a", "$b", "$c", "#a > 1", "#a >= 1", "#a < 2", "#a == 1", "1 < #a", "1 >= #a", "#a + #b > 2",
    "#a - #b > 0", "2 of them", "all of ($a, $b)", "none of ($b)", "0 of ($c)", "not $a", "not $b",
    "@a[1] == 8", "@b[1] > 8", "$a at 8", "$a at 32", "$b in (0..20)", "uint8(0) == 0x4D",
    "uint8(1) == 0", "filesize < 10", "filesize > 10", "#c in (0..40) > 0", "for any of ($a) : (# == 1)",
)


def random_condition(rng, depth=0):
    if depth == 3 or rng.random() < 0.3:
        return rng.choice(ATOMS)
    word = rng.choice((" and ", " or "))
    parts = [random_condition(rng, depth + 1) for _ in range(rng.choice((2, 2, 3)))]
    joined = word.join(f"({part})" if rng.random() < 0.8 else part for part in parts)
    return f"not ({joined})" if rng.random() < 0.05 else joined


def test_no_random_early_rule_ever_lies():
    rng = random.Random(20261215)
    conditions = [random_condition(rng) for _ in range(1500)]
    early = [condition for condition in conditions if classify(rule(condition)).early]
    liars = [condition for condition in conditions if lies(condition)]

    # Proba are rost doar dacă atinge ambele tabere.
    assert len(early) > 150 and len(liars) > 150
    assert [condition for condition in early if condition in set(liars)] == []


# --- Citirile de verificat la T2 --------------------------------------------------------------

@pytest.mark.parametrize("condition, reads", [
    ("$a", ()),
    ("uint16(0) == 0x5A4D and $a", (Read(Number(0), 2, False, False),)),
    ("int32be(filesize - 4) == 1", (Read(Arithmetic("-", FileSize(), Number(4)), 4, True, True),)),
    ("uint8(1KB) == 1 or uint8(0o17) == 1", (
        Read(Number(1024), 1, False, False), Read(Number(15), 1, False, False),
    )),
    ("uint16(0) == 1 or uint16(0) == 2", (Read(Number(0), 2, False, False),)),
    ("uint32(uint32(0x3C)) == 0x4550", (
        Read(Number(0x3C), 4, False, False),
        Read(Read(Number(0x3C), 4, False, False), 4, False, False),
    )),
    ("$a at uint8(2)", (Read(Number(2), 1, False, False),)),
    ("$a in (uint8(2) .. filesize)", (Read(Number(2), 1, False, False),)),
    ("#a in (uint8(2) .. filesize) > 0", (Read(Number(2), 1, False, False),)),
])
def test_every_read_is_reported_once(condition, reads):
    assert classify(rule(condition)).reads == reads


@pytest.mark.parametrize("condition, received, expected", [
    ("$a", (0, 0), True),                               # nu citește nimic
    ("uint16(4) == 1", (4, 6), True),
    ("uint16(4) == 1", (4, 5), False),
    ("uint16(4) == 1", (5, 8), False),
    ("uint8(0) == 1 or uint8(7) == 1", (0, 4), False),  # se cer toate
    ("uint32(filesize - 4) == 1", (4, 8), True),
    ("uint8(uint8(0)) == 1", (0, 1), False),            # primul octet trimite la 5
    ("uint8(uint8(0)) == 1", (0, 6), True),
    ("uint8(uint8(0)) == 1", (5, 6), False),
    ("uint8(uint16be(0) - 0x0500) == 1", (0, 2), True),
    ("uint8(uint16be(0) - 0x04FC) == 1", (0, 2), False),    # 0x0501 → 5
    ("uint8(uint16(0) - 0x0100) == 1", (0, 2), False),      # 0x0105 → 5
    ("uint8(int8(5) + 1) == 1", (5, 6), False),             # −1 → 0
    ("uint8(uint8(0) & 4 | 2) == 1", (0, 1), False),        # 6
    ("uint8(uint8(1) * 3 + 2) == 1", (1, 2), False),        # 5
    ("uint8(8) == 1", (0, 0), True),                    # în afara fișierului
    ("uint16(7) == 1", (0, 0), True),                   # pe jumătate în afară
    ("uint8(uint8(8) * 2) == 1", (0, 0), True),
])
def test_a_read_must_find_received_bytes(condition, received, expected):
    whole = b"\x05\x01\x02\x03\x04\xff\x06\x07"
    start, end = received

    assert reads_received(
        classify(rule(condition)), reconstruct(len(whole), [(start, whole[start:end])]),
    ) is expected


# --- Un ruleset întreg ----------------------------------------------------------------------------

def test_a_ruleset_is_judged_rule_by_rule():
    text = """
    import "pe"
    import "math"
    // rule comentata { condition: true }
    rule timpurie : ETICHETA { strings: $a = { 41 [2-4] 42 } $b = "}" condition: any of them }
    private rule ascunsa { condition: true }
    rule negata { meta: a = "rule x { }" strings: $a = "x" condition: not $a }
    """
    yara.compile(source=text)

    assert classify_ruleset(text) == {
        "timpurie": Classification(True),
        "ascunsa": Classification(False, "regulă private"),
        "negata": Classification(False, "negație"),
    }


def test_a_global_rule_is_refused_because_it_conditions_all_the_others():
    text = "rule r { condition: true } global private rule g { condition: filesize > 10 }"
    assert not yara.compile(source=text).match(data=b"scurt")

    with pytest.raises(RuleSyntaxError, match="globală"):
        classify_ruleset(text)


@pytest.mark.parametrize("text", [
    "",
    "// doar un comentariu",
    'import "pe"',
    "rule r { condition: true",
    "rule a { condition: true } rule a { condition: true }",
    "rule a { condition: true } condition: true }",
    'include "alte.yar" rule r { condition: true }',
    "rule { condition: true }",
])
def test_a_broken_ruleset_is_an_error(text):
    with pytest.raises(RuleSyntaxError):
        classify_ruleset(text)


# --- Despărțirea textului -----------------------------------------------------------------------

@pytest.mark.parametrize("strings", [
    '$a = "condition: not $b"',
    r'$a = "ghilimea \" condition: not"',
    "$a = /condition: \\/ not private/is",
    "$a = { 41 [2-4] ( 42 | 43 ) ?? /* } condition: */ 44 }",
    '$a = "x" wide ascii nocase fullword // private\n',
    '$a = "x" xor(0x01-0xff)',
])
def test_words_inside_strings_and_comments_are_not_read_as_code(strings):
    yara.compile(source=rule("$a", strings))

    assert classify(rule("$a", strings)).early


def test_a_rule_without_strings_can_be_early():
    assert classify("rule r { condition: uint16(0) == 0x5A4D }").early


def test_tags_and_meta_are_ignored():
    text = 'rule r : FILE not { meta: a = "condition:" b = -1 c = true strings: $a = "x" condition: $a }'

    assert classify(text).early


@pytest.mark.parametrize("text", [
    "",
    "rule r { condition: true",
    "rule r { strings: $a = \"x\" }",
    "rule r { condition: true condition: true }",
    "rule a { condition: true } rule b { condition: true }",
    'import "pe"',
    'rule r { condition: "neterminat }',
    "rule r { condition: $a ? $b }",
    "rule r { condition: 12abc }",
])
def test_a_text_that_is_not_one_whole_rule_is_an_error(text):
    with pytest.raises(RuleSyntaxError):
        classify(text)


@pytest.mark.parametrize("text", [None, b"rule r { condition: true }", 1, ["rule"]])
def test_the_rule_must_be_text(text):
    with pytest.raises(TypeError):
        classify(text)
    with pytest.raises(TypeError):
        classify_ruleset(text)
