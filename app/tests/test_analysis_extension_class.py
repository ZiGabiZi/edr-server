"""
Clasa extensiei, din cheia verdictului.

Ce ar strica o clasă greșită: un verdict dat pe o extensie s-ar refolosi pe alta
sub care motorul vede altceva. De aceea testul principal nu compară liste, ci
vectori: în aceeași clasă, orice conținut trebuie să iasă la fel.
"""

import itertools
import json
import subprocess
import sys

import pytest

from app.analysis.extension_class import OTHER_KNOWN, UNKNOWN, extension_class
from app.tests.test_pdp import FIXTURES_RELATIVE_PATH, _agent_fixture_builder
from app.tests.test_wire_contract import SERVER_REPO_ROOT, require_peer_repo
from pdp import extract_vector, family

KNOWN = sorted(family._ALL_KNOWN_EXTENSIONS)


@pytest.mark.parametrize("extension, expected", [
    ("ps1", "ps1"), ("bat", "bat"), ("cmd", "cmd"), ("vbs", "vbs"),
    ("js", "js"), ("hta", "hta"), ("wsf", "wsf"), ("py", "py"),
    ("html", "html"), ("htm", "html"),
    ("exe", "pe"), ("dll", "pe"), ("cpl", "pe"), ("ocx", "pe"),
    ("msi", "msi"), ("msp", "msi"), ("lnk", "lnk"),
    ("zip", "arhivă"), ("jar", "arhivă"), ("msix", "arhivă"), ("docx", "arhivă"),
    ("pdf", OTHER_KNOWN), ("doc", OTHER_KNOWN), ("txt", OTHER_KNOWN),
    ("img", UNKNOWN), ("ini", UNKNOWN), ("json", UNKNOWN), ("", UNKNOWN),
])
def test_the_classes_of_the_contract(extension, expected):
    assert extension_class(extension) == expected


@pytest.mark.parametrize("written", ["PS1", ".ps1", ".Ps1", " ps1 "])
def test_the_way_it_is_written_does_not_matter(written):
    assert extension_class(written) == "ps1"


def test_the_lists_overlap_only_where_the_code_expects_it():
    lists = [
        family.PE_EXTENSIONS, family.MSI_EXTENSIONS, family.LNK_EXTENSIONS,
        family.ARCHIVE_EXTENSIONS, family.OTHER_KNOWN_EXTENSIONS,
    ]

    assert [left & right for left, right in itertools.combinations(lists, 2) if left & right] == []
    assert all(extension_class(extension) != UNKNOWN for extension in KNOWN)


def test_in_the_same_class_every_content_gives_the_same_vector():
    fixtures = require_peer_repo("clasele de extensii pe fixture-urile pdp") / FIXTURES_RELATIVE_PATH
    builder = _agent_fixture_builder(fixtures)
    contents = {"gol": b"", "text": b"IEX (iwr http://x)\n", "ole-stricat": family.OLE_MAGIC + bytes(600)}
    for name in json.loads((fixtures / "expected_vectors.json").read_text(encoding="utf-8")):
        build = builder.IN_MEMORY.get(name)
        contents[name] = build() if build is not None else (fixtures / name).read_bytes()

    different = []
    vectors_under_two_classes = set()

    for name, data in contents.items():
        seen = {}
        for extension in [*KNOWN, "", "dat", "img", "xyz"]:
            vector = extract_vector(data, extension)
            if seen.setdefault(extension_class(extension), vector) != vector:
                different.append((name, extension))
        vectors_under_two_classes.add(len(set(seen.values())))

    assert different == []
    # Fără asta, testul ar trece și dacă extensia n-ar schimba nimic.
    assert max(vectors_under_two_classes) > 2


def test_the_class_is_known_without_yara():
    code = "import sys, app.analysis.extension_class; sys.exit('yara' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], cwd=SERVER_REPO_ROOT).returncode == 0


# --- Intrări greșite ----------------------------------------------------------

@pytest.mark.parametrize("foreign", [None, b"ps1", 1, ["ps1"]])
def test_an_extension_that_is_not_text_is_refused(foreign):
    with pytest.raises(TypeError, match="str"):
        extension_class(foreign)


@pytest.mark.parametrize("path", ["tokens.ps1", r"C:\Users\x\tokens.ps1", "dir/ps1", r"dir\ps1", "tar.gz"])
def test_a_name_or_a_path_is_refused_instead_of_unknown(path):
    with pytest.raises(ValueError, match="nu o extensie"):
        extension_class(path)
