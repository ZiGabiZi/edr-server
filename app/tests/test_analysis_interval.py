"""
Scorul, intervalul și decizia: aritmetica din contracts/PROTOCOL.md §3–§4.

Ce ar strica o aritmetică greșită, fără să se vadă pe un fișier anume:

    1. un grup numărat pe membri ar face un UPX benign malițios doar pentru
       că e împachetat;
    2. o pondere negativă neevaluată pusă în marginea de sus ar închide
       nedetectat un fișier pe care oracolul îl poate marca;
    3. o frontieră a lui α mutată cu un pas ar schimba ce se închide la T1;
    4. o margine relaxată sub cea de jos ar permite două decizii deodată.
"""

import random
from fractions import Fraction
from typing import Dict, Union

import pytest

from app.analysis import indicators as ind
from app.analysis import params
from app.analysis.interval import (
    Decision,
    State,
    compute_interval,
    decide,
    group_state,
)

ORACLE = params.ORACLE
THETA = ORACLE.theta


def states(*lit, unevaluated=()):
    """Toți indicatorii stinși și evaluați, în afara celor numiți."""
    result: Dict[str, State] = {indicator.id: False for indicator in ind.INDICATORS}
    for name in lit:
        result[name] = True
    for name in unevaluated:
        result[name] = None
    return result


def verdict(
    lit,
    yara: State = False,
    alpha: Union[Fraction, int] = 1,
    variant=ORACLE,
    can_escalate=True,
):
    interval = compute_interval(states(*lit), yara, variant, alpha)
    return interval, decide(interval, variant.theta, can_escalate)


# --- Regula grupului ----------------------------------------------------------

@pytest.mark.parametrize("members, expected", [
    ((True, None, None), True),     # un membru aprins ajunge, restul pot aștepta
    ((False, True), True),
    ((False, False), False),
    ((False, None), None),
    ((None, None), None),
])
def test_group_state(members, expected):
    assert group_state(members) is expected


def test_only_yara_takes_its_weight_from_the_parameter_set():
    # score_units recunoaște yara după clasa lipsă; alt grup fără clasă ar primi
    # din greșeală ponderea YARA.
    assert [group.id for group in ind.GROUPS if group.klass is None] == [ind.YARA]


def test_a_group_counts_once_however_many_members_light():
    packed = ind.group_members(ind.PE_PACKED)
    interval, _ = verdict(packed)

    assert interval.score == 5

    interval, _ = verdict(("script_codare", "script_ofuscare"))
    assert interval.score == 5


# --- Exemplele, cu dovada întreagă (yara evaluat) ------------------------------

@pytest.mark.parametrize("lit, yara, score, decision", [
    # descarcă și execută: 5 + 5
    (("script_descarcare", "script_executie_dinamica"), False, 10, Decision.MALICIOUS),
    # descarcă și își codează comanda: 5 + 5
    (("script_descarcare", "script_codare"), False, 10, Decision.MALICIOUS),
    # PE împachetat și numit .pdf: 5 + 5
    (("pe_nume_ambalator", "extensie_nepotrivita"), False, 10, Decision.MALICIOUS),
    # doar împachetat
    (("pe_entropie_sectiune",), False, 5, Decision.NOT_DETECTED),
    # un semn puternic și ambele anomalii PE: 5 + 2 + 2
    (("pe_import_injectare", "pe_import_antidepanare", "pe_antet_anormal"),
     False, 9, Decision.NOT_DETECTED),
    # injectare, împachetat, semnat valid: 5 + 5 − 4
    (("pe_import_injectare", "pe_sectiune_wx", "pe_semnatura_valida"),
     False, 6, Decision.NOT_DETECTED),
    # două comportamente, o ascundere, semnat valid: 5 + 5 + 5 − 4
    (("pe_import_injectare", "extensie_nepotrivita", "pe_sectiune_wx",
      "pe_semnatura_valida"), False, 11, Decision.MALICIOUS),
    # potrivire YARA pe un fișier semnat valid: 15 − 4
    (("pe_semnatura_valida",), True, 11, Decision.MALICIOUS),
])
def test_the_worked_examples(lit, yara, score, decision):
    interval, result = verdict(lit, yara=yara)

    assert interval.score == interval.lower == interval.upper == score
    assert interval.upper_relaxed == score
    assert result is decision


def test_with_full_evidence_alpha_changes_nothing():
    lit = ("pe_import_injectare", "pe_sectiune_wx", "pe_semnatura_valida")

    for alpha in params.ALPHA_GRID:
        interval, result = verdict(lit, alpha=alpha)
        assert interval.upper_relaxed == interval.lower == 6
        assert result is Decision.NOT_DETECTED


# --- Intervalul cu yara neevaluat ------------------------------------------------

def test_an_unevaluated_yara_opens_only_the_upper_bound():
    interval, result = verdict(("pe_import_injectare",), yara=None)

    assert (interval.score, interval.lower, interval.upper) == (5, 5, 20)
    assert interval.unevaluated == (ind.YARA,)
    assert result is Decision.ESCALATE


def test_structural_malice_closes_at_t1_whatever_yara_will_say():
    interval, result = verdict(("script_descarcare", "script_executie_dinamica"), yara=None)

    assert interval.lower == 10
    assert result is Decision.MALICIOUS


def test_an_unevaluated_negative_weight_lowers_only_the_lower_bound():
    signed_unknown = states("pe_import_injectare", unevaluated=("pe_semnatura_valida",))
    interval = compute_interval(signed_unknown, False, ORACLE)

    assert (interval.score, interval.lower, interval.upper) == (5, 1, 5)


def test_a_group_with_a_lit_member_is_decided_even_if_others_are_open():
    partial = states("pe_sectiune_wx", unevaluated=("pe_nume_ambalator", "pe_entropie_sectiune"))
    interval = compute_interval(partial, False, ORACLE)

    assert ind.PE_PACKED not in interval.unevaluated
    assert interval.score == interval.upper == 5


def test_a_group_with_open_members_and_none_lit_stays_open():
    partial = states(unevaluated=("pe_nume_ambalator",))
    interval = compute_interval(partial, False, ORACLE)

    assert interval.unevaluated == (ind.PE_PACKED,)
    assert (interval.lower, interval.upper) == (0, 5)


def test_when_policy_allows_no_further_tier_the_file_stays_undecided():
    _, result = verdict(("pe_import_injectare",), yara=None, can_escalate=False)

    assert result is Decision.UNDECIDED_UNDER_POLICY


# --- Frontiera lui α după T1: doar yara (+15) rămâne deschis -----------------------

# Pentru fiecare α: cel mai mare scor care se mai închide nedetectat și cel mai
# mic scor posibil care nu se mai închide. Se închide când scor + 15·α < 10.
SCORES = {
    -4: ("pe_semnatura_valida",),
    -2: ("pe_semnatura_valida", "pe_import_antidepanare"),
    0: ("pe_semnatura_valida", "pe_import_antidepanare", "pe_antet_anormal"),
    1: ("pe_semnatura_valida", "pe_import_injectare"),
    2: ("pe_import_antidepanare",),
    3: ("pe_semnatura_valida", "pe_import_injectare", "pe_import_antidepanare"),
    6: ("pe_semnatura_valida", "pe_import_injectare", "pe_sectiune_wx"),
    7: ("pe_import_injectare", "pe_import_antidepanare"),
    9: ("pe_import_injectare", "pe_import_antidepanare", "pe_antet_anormal"),
}


@pytest.mark.parametrize("alpha, closes, stays_open", [
    (Fraction(1), None, -4),          # nimic: minimul e −4
    (Fraction(3, 4), -2, 0),          # semnat, eventual cu o anomalie
    (Fraction(1, 2), 2, 3),           # scor cel mult 2
    (Fraction(1, 4), 6, 7),           # scor cel mult 6
    (Fraction(0), 9, None),           # tot ce nu e malițios
], ids=["1", "3/4", "1/2", "1/4", "0"])
def test_the_alpha_frontier_after_t1(alpha, closes, stays_open):
    if closes is not None:
        interval, result = verdict(SCORES[closes], yara=None, alpha=alpha)
        assert interval.score == closes
        assert result is Decision.NOT_DETECTED

    if stays_open is not None:
        interval, result = verdict(SCORES[stays_open], yara=None, alpha=alpha)
        assert interval.score == stays_open
        assert result is Decision.ESCALATE


def test_the_frontier_bounds_are_exact_fractions():
    interval, _ = verdict(SCORES[-2], yara=None, alpha=Fraction(3, 4))

    assert interval.upper_relaxed == Fraction(37, 4)   # −2 + 11,25


# --- Robustețea: același motor, alt prag ------------------------------------------

def test_the_robustness_variants_move_only_the_threshold():
    one_sign = ("pe_import_injectare",)
    three_signs = ("pe_import_injectare", "extensie_nepotrivita", "pe_sectiune_wx")

    assert verdict(one_sign, variant=params.ROBUSTNESS_LOW)[1] is Decision.MALICIOUS
    assert verdict(one_sign)[1] is Decision.NOT_DETECTED
    assert verdict(three_signs[:2], variant=params.ROBUSTNESS_HIGH)[1] is Decision.NOT_DETECTED
    assert verdict(three_signs, variant=params.ROBUSTNESS_HIGH)[1] is Decision.MALICIOUS

    for variant in params.PARAMETER_SETS:
        _, result = verdict(("pe_semnatura_valida",), yara=True, variant=variant)
        assert result is Decision.MALICIOUS, variant.name


# --- Proprietăți și intrări greșite -------------------------------------------------

def test_the_bounds_are_always_ordered():
    rng = random.Random(20261204)
    ids = [indicator.id for indicator in ind.INDICATORS]

    for _ in range(500):
        sample = {name: rng.choice((True, False, None)) for name in ids}
        yara = rng.choice((True, False, None))
        alpha = rng.choice(params.ALPHA_GRID)
        interval = compute_interval(sample, yara, ORACLE, alpha)

        assert interval.lower <= interval.score <= interval.upper_relaxed <= interval.upper


def test_float_and_out_of_range_alpha_are_refused():
    with pytest.raises(TypeError):
        compute_interval(states(), False, ORACLE, 0.75)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        compute_interval(states(), False, ORACLE, Fraction(5, 4))


def test_missing_indicator_states_are_refused():
    incomplete = states()
    del incomplete["pe_antet_anormal"]

    with pytest.raises(ValueError, match="pe_antet_anormal"):
        compute_interval(incomplete, False, ORACLE)


# --- Garda: doar True, False sau None --------------------------------------
#
# Înainte de gardă, orice altă valoare trecea drept „evaluat și stins”: lista
# de potriviri întoarsă de yara.match(), dată direct ca stare, făcea dintr-un
# fișier potrivit unul nedetectat.

FOREIGN_STATES = [
    pytest.param(["regula_potrivita"], id="lista-de-potriviri"),
    pytest.param([], id="lista-goala"),
    pytest.param(1, id="unu"),
    pytest.param(0, id="zero"),
    pytest.param("da", id="text"),
    pytest.param("", id="text-gol"),
    pytest.param(1.0, id="float"),
]


@pytest.mark.parametrize("foreign", FOREIGN_STATES)
def test_a_foreign_yara_state_is_refused(foreign):
    with pytest.raises(TypeError, match="Starea lui yara"):
        compute_interval(states(), foreign, ORACLE)


@pytest.mark.parametrize("foreign", FOREIGN_STATES)
def test_a_foreign_indicator_state_is_refused(foreign):
    bad = states()
    bad["pe_antet_anormal"] = foreign

    with pytest.raises(TypeError, match="pe_antet_anormal"):
        compute_interval(bad, False, ORACLE)


@pytest.mark.parametrize("foreign", FOREIGN_STATES)
def test_a_foreign_member_is_refused_even_next_to_a_lit_one(foreign):
    with pytest.raises(TypeError, match="membru de grup"):
        group_state([True, foreign])


@pytest.mark.parametrize("foreign", [[], 0, 1, None, "nu"])
def test_can_escalate_must_be_a_bool(foreign):
    interval = compute_interval(states(), None, ORACLE)

    with pytest.raises(TypeError, match="can_escalate"):
        decide(interval, THETA, foreign)
