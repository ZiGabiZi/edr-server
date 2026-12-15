"""
Versiunea motorului: codul nu se schimbă sub același număr.

Un verdict pre-înregistrat poartă versiunea motorului (contracts/PROTOCOL.md
§3.6). Dacă pdp/ sau app/analysis/ s-ar schimba fără un număr nou, același
număr ar însemna două motoare, iar reproducerea verdictelor n-ar mai dovedi
nimic. Testul de mai jos pică exact atunci.

Cum se repară când pică: dacă numărul curent e încă deschis (niciun verdict
pre-înregistrat nu-l poartă, vezi app/analysis/version.py), se rescrie amprenta
lui în app/analysis/versions.json. Altfel, crește ENGINE_VERSION și se adaugă o
intrare nouă, numărul → amprenta din mesaj. Intrările folosite nu se ating.
"""

from pathlib import Path

from app.analysis import judge
from app.analysis import version
from app.tests.analysis_vectors import make_vector
from pdp.schema import Family


def test_the_code_fingerprint_is_the_one_recorded_for_the_current_number():
    recorded = version.recorded_versions()
    current = version.code_fingerprint()

    assert version.ENGINE_VERSION in recorded, (
        f"ENGINE_VERSION = {version.ENGINE_VERSION} lipsește din versions.json; "
        f"adaugă \"{version.ENGINE_VERSION}\": \"{current}\"."
    )
    assert recorded[version.ENGINE_VERSION] == current, (
        f"Codul din pdp/ sau app/analysis/ s-a schimbat sub versiunea "
        f"{version.ENGINE_VERSION}. Crește ENGINE_VERSION și adaugă în "
        f"versions.json \"{version.ENGINE_VERSION + 1}\": \"{current}\"."
    )


def test_the_history_only_grows():
    recorded = version.recorded_versions()
    numbers = sorted(recorded)

    assert numbers == list(range(1, len(numbers) + 1)), "Numerele sunt 1, 2, 3 … fără goluri."
    assert numbers[-1] == version.ENGINE_VERSION, "Versiunea curentă e ultima din istoric."
    assert len(set(recorded.values())) == len(recorded), (
        "Două numere au aceeași amprentă: un număr a crescut fără ca, de fapt, "
        "codul să se schimbe, sau o intrare a fost copiată."
    )


def test_the_fingerprint_covers_the_extractor_and_the_engine_only():
    names = {
        path.relative_to(version.REPO_ROOT).as_posix()
        for path in version.covered_files()
    }

    assert "pdp/schema.py" in names
    assert "app/analysis/indicators.py" in names
    assert all(name.startswith(("pdp/", "app/analysis/")) for name in names)
    assert all(name.endswith(".py") for name in names)


def test_the_fingerprint_ignores_line_endings_and_sees_any_other_change(tmp_path: Path):
    for directory in version.COVERED_DIRECTORIES:
        (tmp_path / directory).mkdir(parents=True)

    module = tmp_path / "pdp" / "m.py"
    module.write_bytes(b"x = 1\n# comentariu\n")
    lf = version.code_fingerprint(tmp_path)

    module.write_bytes(b"x = 1\r\n# comentariu\r\n")
    assert version.code_fingerprint(tmp_path) == lf

    module.write_bytes(b"x = 1\n# alt comentariu\n")
    assert version.code_fingerprint(tmp_path) != lf

    module.write_bytes(b"x = 1\n# comentariu\n")
    (tmp_path / "app" / "analysis" / "nou.py").write_bytes(b"")
    assert version.code_fingerprint(tmp_path) != lf


def test_every_judgement_carries_the_engine_version():
    result = judge(make_vector(Family.OTHER))

    assert result.engine.number == version.ENGINE_VERSION
    assert result.engine.fingerprint == version.code_fingerprint()
    assert str(result.engine).startswith(f"{version.ENGINE_VERSION}+")
