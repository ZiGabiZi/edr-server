"""
Numerele motorului: ce trebuie să rămână adevărat între ele.

Valorile însele sunt hotărâte de mână (contracts/PROTOCOL.md §3.4). Testele de
aici prind o schimbare care le-ar strica relația, nu o cifră anume:

    1. o pondere YARA sub θ + 4 ar lăsa o potrivire pe un fișier semnat valid
       să iasă nedetectată;
    2. o pondere negativă în afara clasei de încredere ar coborî scorul pentru
       un semn de pericol;
    3. o grilă de α în float ar compara inexact chiar la prag;
    4. un tip msi ales care împarte bitul cu un tip neales ar aprinde
       indicatorul și pentru acela.
"""

from fractions import Fraction

import pytest

from app.analysis import params
from app.analysis.params import CLASS_WEIGHTS, EngineParams, Klass
from pdp.schema import MSI_CUSTOM_ACTION_BITS


def test_the_oracle_and_the_robustness_variants_have_the_decided_values():
    assert (params.ORACLE.theta, params.ORACLE.yara_weight) == (10, 15)
    assert (params.ROBUSTNESS_LOW.theta, params.ROBUSTNESS_LOW.yara_weight) == (5, 10)
    assert (params.ROBUSTNESS_HIGH.theta, params.ROBUSTNESS_HIGH.yara_weight) == (15, 20)
    assert params.PARAMETER_SETS[0] is params.ORACLE
    assert len({variant.name for variant in params.PARAMETER_SETS}) == 3


def test_two_strong_signs_reach_theta_and_one_with_two_anomalies_does_not():
    strong = CLASS_WEIGHTS[Klass.BEHAVIOR]
    anomaly = CLASS_WEIGHTS[Klass.ANOMALY]

    assert CLASS_WEIGHTS[Klass.CONCEALMENT] == strong
    assert strong + strong == params.ORACLE.theta
    assert strong + anomaly + anomaly < params.ORACLE.theta


def test_only_trust_has_a_negative_weight():
    negative = {klass for klass, weight in CLASS_WEIGHTS.items() if weight < 0}

    assert negative == {Klass.TRUST}
    assert all(isinstance(weight, int) for weight in CLASS_WEIGHTS.values())


@pytest.mark.parametrize("variant", params.PARAMETER_SETS, ids=lambda v: v.name)
def test_yara_alone_decides_even_on_a_validly_signed_file(variant):
    assert variant.yara_weight + CLASS_WEIGHTS[Klass.TRUST] >= variant.theta


def test_a_yara_weight_below_theta_plus_four_is_refused():
    with pytest.raises(ValueError, match="sub θ"):
        EngineParams("prea-mic", theta=10, yara_weight=13)

    assert EngineParams("la-limita", theta=10, yara_weight=14).yara_weight == 14


def test_the_alpha_grid_is_exact_and_starts_strict():
    assert params.ALPHA_GRID == tuple(
        Fraction(value) for value in ("1", "3/4", "1/2", "1/4", "0")
    )
    assert all(isinstance(alpha, Fraction) for alpha in params.ALPHA_GRID)
    assert params.ALPHA_GRID[0] == params.STRICT_ALPHA == 1


def test_every_chosen_msi_type_has_a_bit_no_unchosen_type_shares():
    chosen = params.MSI_EXECUTABLE_ACTION_TYPES

    assert chosen <= set(MSI_CUSTOM_ACTION_BITS)
    assert chosen.isdisjoint({1, 17}), "Tipurile DLL sunt excluse deliberat."

    for action_type in chosen:
        bit = MSI_CUSTOM_ACTION_BITS[action_type]
        sharing = {
            other for other, other_bit in MSI_CUSTOM_ACTION_BITS.items()
            if other_bit == bit and other not in chosen
        }
        assert sharing == set(), (
            f"Tipul {action_type} împarte bitul {bit:#06x} cu {sharing}, "
            f"care nu sunt aleși."
        )
