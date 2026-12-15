"""
Rulesetul YARA: din arhivă în textul filtrat și amprenta lui.

Arhivele sunt construite aici, în memorie, cu reguli inventate; regulile YARA
Forge nu stau în repo. Amprenta adevărată o verifică scriptul, la rulare. Ce ar
strica o greșeală, fără să se vadă:

    1. o regulă pierdută pe drum ar lăsa nedetectat un fișier;
    2. o regulă care citește altceva decât conținutul ar da alt verdict pe altă
       mașină;
    3. alt text sub aceeași amprentă ar face verdictele de nereprodus.
"""

import hashlib
import io
import zipfile
from pathlib import Path

import pytest
import yara

from rules import ruleset
from rules.ruleset import RulesetError, build, load, read_archive, split_rules

LICENCE = 'license_url = "https://example.org/LICENSE"'


def rule(name, meta=LICENCE, condition="$a", prefix="", strings='$a = "x"'):
    body = f"{prefix}rule {name} : FILE\n{{\n\tmeta:\n\t\tscore = 75\n\t\t{meta}\n\n"
    if strings:
        body += f"\tstrings:\n\t\t{strings}\n\n"
    return body + f"\tcondition:\n\t\t{condition}\n}}"


def forge(*rules, header='/*\n * Pachet\n */\n\nimport "pe"\n\n'):
    """Textul în forma pe care o scrie YARA Forge: comentarii între reguli."""
    return header + "\n\n/*\n * rule in_comentariu\n */\n\n".join(rules) + "\n"


def archive(text, member=ruleset.ARCHIVE_MEMBER):
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as opened:
        opened.writestr(member, data)
    return buffer.getvalue()


def read(data):
    return read_archive(data, hashlib.sha256(data).hexdigest())


# --- Forma textului și amprenta -----------------------------------------------

def test_the_text_is_imports_then_rules_in_archive_order():
    first, second = rule("zeta"), rule("alfa")
    built = build(read(archive(forge(first, second))))

    assert built.text == f'import "pe"\n\n{first}\n\n{second}\n'
    assert built.kept == ("zeta", "alfa")


def test_the_fingerprint_is_the_sha256_of_the_exact_bytes():
    built = build(forge(rule("a", meta=f'{LICENCE}\n\t\tdescription = "diacritică"')))

    assert built.fingerprint == hashlib.sha256(built.text.encode("utf-8")).hexdigest()


def test_comments_between_rules_do_not_change_the_fingerprint():
    with_comments = build(forge(rule("a"), rule("b")))
    without = build(f'import "pe"\n{rule("a")}\n{rule("b")}')

    assert with_comments.fingerprint == without.fingerprint


def test_the_order_of_the_rules_changes_the_fingerprint():
    assert build(forge(rule("a"), rule("b"))).fingerprint != build(forge(rule("b"), rule("a"))).fingerprint


def test_a_text_without_imports_starts_with_the_first_rule():
    assert build(forge(rule("a"), header="")).text == rule("a") + "\n"


# --- Licența --------------------------------------------------------------------

@pytest.mark.parametrize("meta", [
    'license_url = "https://example.org/LICENSE"',
    'license = "Apache License 2.0"',
    'license_url = "N/A"\n\t\tmalpedia_license = "CC BY-SA 4.0"',
])
def test_any_declared_licence_keeps_the_rule(meta):
    assert build(forge(rule("cu", meta=meta))).kept == ("cu",)


@pytest.mark.parametrize("meta", [
    'license_url = "N/A"',
    'license_url = ""',
    'license = " "',
    'license = "N/A"',
    'author = "cineva"',
    'description = "license = MIT"',
])
def test_a_rule_without_a_licence_is_removed(meta):
    built = build(forge(rule("cu"), rule("fara", meta=meta)))

    assert built.kept == ("cu",)
    assert built.removed == {"fara": "fără licență declarată"}
    assert "fara" not in built.text


def test_a_licence_written_in_a_string_does_not_count():
    unlicensed = rule("fara", meta='license_url = "N/A"', strings='$license = "MIT"', condition="$license")

    assert "fara" in build(forge(rule("cu"), unlicensed)).removed


# --- Doar conținutul --------------------------------------------------------------

@pytest.mark.parametrize("condition, reason", [
    ('filename == "a.exe"', "variabila externă filename"),
    ('$a and not filepath contains "tmp"', "variabila externă filepath"),
    ("time.now() > 5", "modulul time"),
    ('magic.type() contains "PE"', "modulul magic"),
])
def test_a_rule_that_reads_more_than_the_content_is_removed(condition, reason):
    text = forge(rule("bun"), rule("rau", condition=condition), header='import "pe"\nimport "time"\n\n')
    built = build(text)

    assert built.kept == ("bun",)
    assert built.removed == {"rau": reason}
    assert 'import "time"' not in built.text


@pytest.mark.parametrize("condition, strings", [
    ("$filename", '$filename = "x"'),
    ("#time > 1", '$time = "x"'),
    ('$a // după filename', '$a = "x"'),
    ("$a /* time */", '$a = "x"'),
    ('pe.version_info["filename"] == "x" and $a', '$a = "x"'),
    (r"$a and pe.pdb_path matches /filename\/time/i", '$a = "x"'),
])
def test_the_same_word_used_for_something_else_does_not_remove_the_rule(condition, strings):
    assert build(forge(rule("bun", condition=condition, strings=strings))).kept == ("bun",)


def test_an_external_variable_we_do_not_know_stops_the_build():
    with pytest.raises(RulesetError, match="nu se compilează"):
        build(forge(rule("a", condition="variabila_noua == 1 and $a")))


def test_a_module_we_do_not_know_stops_the_build():
    with pytest.raises(RulesetError, match="Module necunoscute: elf"):
        build(forge(rule("a"), header='import "elf"\n\n'))


# --- Dependențele -------------------------------------------------------------------

def test_a_kept_rule_may_depend_on_a_kept_private_rule():
    built = build(forge(rule("ajutor", prefix="private "), rule("a", condition="ajutor and $a")))

    assert built.kept == ("ajutor", "a")


def test_a_kept_rule_that_depends_on_a_removed_one_stops_the_build():
    helper = rule("ajutor", prefix="private ", meta='license_url = "N/A"')

    with pytest.raises(RulesetError, match="nu se compilează"):
        build(forge(helper, rule("a", condition="ajutor and $a")))


# --- Texte care nu au forma așteptată -------------------------------------------------

@pytest.mark.parametrize("text, message", [
    ("", "nicio regulă"),
    ('import "pe"\n', "nicio regulă"),
    (forge(rule("a"), rule("a")), "două ori"),
    (forge(rule("a"))[:-3], "nu se termină"),
    (forge(rule("a")[:-2], rule("b")), "nu se termină"),
    (forge(rule("a")) + "ceva\n", "nici regulă, nici import"),
    (forge(rule("a")) + 'include "alt.yar"\n', "nici regulă, nici import"),
    (forge(rule("a", prefix="global ")), "globală"),
    (forge(rule("a", prefix="global private ")), "globală"),
    (forge(rule("a", prefix="private global ")), "globală"),
    (forge(rule("a")).replace("\n", "\r\n"), "CR"),
])
def test_an_unexpected_text_is_refused(text, message):
    with pytest.raises(RulesetError, match=message):
        split_rules(text)


def test_a_rule_that_does_not_compile_stops_the_build():
    with pytest.raises(RulesetError, match="nu se compilează"):
        build(forge(rule("a", condition="$a and and")))


def test_an_include_is_never_followed(tmp_path):
    """Un include ar rula reguli care nu intră în amprentă."""
    hidden = tmp_path / "ascuns.yar"
    hidden.write_text(rule("ascunsa"), encoding="utf-8")

    with pytest.raises(RulesetError, match="nu se compilează"):
        ruleset.compile_text(f'include "{hidden.as_posix()}"\n{rule("a")}\n')


def test_a_ruleset_left_empty_by_the_filter_is_an_error():
    with pytest.raises(RulesetError, match="Niciuna"):
        build(forge(rule("a", meta='license_url = "N/A"')))


def test_another_yara_version_is_refused(monkeypatch):
    monkeypatch.setattr(yara, "__version__", "4.5.5")

    with pytest.raises(RulesetError, match="așteptat 4.5.4"):
        build(forge(rule("a")))


def test_the_required_yara_version_is_the_pinned_one():
    requirements = (Path(__file__).resolve().parents[2] / "requirements.txt").read_text("utf-8")

    assert f"yara-python=={ruleset.YARA_VERSION}" in requirements.split()


# --- Arhiva ------------------------------------------------------------------------------

def test_another_archive_is_refused_before_it_is_opened():
    with pytest.raises(RulesetError, match="Altă arhivă"):
        read_archive(archive(forge(rule("a"))))


@pytest.mark.parametrize("data", [
    b"",
    b"nu e un zip",
    archive(forge(rule("a")), member="alt/fisier.yar"),
    archive(b"\xff\xfe\xff"),
])
def test_an_archive_that_cannot_be_read_is_an_error(data):
    with pytest.raises(RulesetError, match="nu se poate citi"):
        read(data)


@pytest.mark.parametrize("value", ["arhiva.zip", None, bytearray(b"PK")])
def test_the_archive_must_be_bytes(value):
    with pytest.raises(TypeError):
        read_archive(value)


# --- Încărcarea de pe disc ------------------------------------------------------------------

def test_load_compiles_the_text_with_the_expected_fingerprint(tmp_path):
    built = build(forge(rule("a")))
    path = tmp_path / "reguli.yar"
    path.write_bytes(built.text.encode("utf-8"))

    assert [match.rule for match in load(path, built.fingerprint).match(data=b"x")] == ["a"]


@pytest.mark.parametrize("change", [
    lambda data: data + b"\n",
    lambda data: data.replace(b"\n", b"\r\n"),
    lambda data: data.replace(b'"x"', b'"y"'),
    lambda data: b"",
])
def test_load_refuses_any_other_text(tmp_path, change):
    built = build(forge(rule("a")))
    path = tmp_path / "reguli.yar"
    path.write_bytes(change(built.text.encode("utf-8")))

    with pytest.raises(RulesetError, match="Alt ruleset"):
        load(path, built.fingerprint)


def test_load_says_how_to_build_a_missing_ruleset(tmp_path):
    with pytest.raises(RulesetError, match="python -m rules.ruleset"):
        load(tmp_path / "lipsa.yar")


# --- Linia de comandă ---------------------------------------------------------------------------

def run(monkeypatch, tmp_path, text, expected=None):
    """Rulează main cu o arhivă inventată, luată drept cea publică."""
    data = archive(text)
    source, output = tmp_path / "core.zip", tmp_path / "build" / "core.yar"
    source.write_bytes(data)
    monkeypatch.setattr(ruleset, "read_archive", lambda archive: read(archive))
    built = build(text)
    monkeypatch.setattr(ruleset, "RULESET_SHA256", expected or built.fingerprint)
    return ruleset.main(["--archive", str(source), "--output", str(output)]), output, built


def test_main_writes_exactly_the_fingerprinted_bytes(monkeypatch, tmp_path, capsys):
    code, output, built = run(monkeypatch, tmp_path, forge(rule("a"), rule("b", meta='license = ""')))

    assert code == 0
    assert hashlib.sha256(output.read_bytes()).hexdigest() == built.fingerprint
    assert "pastrate: 1, scoase: 1" in capsys.readouterr().out


def test_main_writes_nothing_when_the_fingerprint_is_another(monkeypatch, tmp_path, capsys):
    code, output, _ = run(monkeypatch, tmp_path, forge(rule("a")), expected="0" * 64)

    assert code == 1
    assert not output.exists()
    assert "Altă amprentă" in capsys.readouterr().err


@pytest.mark.parametrize("content", [None, b"alta arhiva"])
def test_main_fails_on_a_missing_or_different_archive(tmp_path, content):
    source, output = tmp_path / "core.zip", tmp_path / "core.yar"
    if content is not None:
        source.write_bytes(content)

    assert ruleset.main(["--archive", str(source), "--output", str(output)]) == 1
    assert not output.exists()
