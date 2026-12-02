"""
pdp/ pe server: același pachet ca pe agent, care dă aceiași vectori.

Serverul va reface vectorul T1 din fișierul întreg la T3 și va calcula oracolul
cu același cod pe care agentul îl rulează pe endpoint. Trei exemplare care ar
diferi ar da trei verdicte. Testele de aici verifică, pe interpretorul
serverului (Python 3.12, inclusiv pe VM):

- exemplarul de aici e identic, fișier cu fișier, cu cel din edr-agent;
- vectorii de referință ai fixture-urilor din edr-agent ies la fel și aici,
  octet cu octet;
- pachetul se importă cu dependențele fixate în requirements.txt, iar citirea
  înapoi e strictă.

Fixture-urile și testele detaliate ale fiecărui extractor stau în edr-agent,
unde e scris pachetul; aici se refolosesc din clona de alături.
"""

import importlib.util
import json
from pathlib import Path

import pytest

import pdp
from app.tests.test_wire_contract import SERVER_REPO_ROOT, require_peer_repo


PACKAGE = "pdp"
FIXTURES_RELATIVE_PATH = Path("tests") / "pdp_fixtures"


def _package_files(repo_root: Path) -> dict:
    """Fișierele pachetului, fără cache-uri: cale relativă → text cu LF."""
    root = repo_root / PACKAGE
    return {
        path.relative_to(root).as_posix(): path.read_bytes().replace(b"\r\n", b"\n")
        for path in sorted(root.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }


def _agent_fixture_builder(fixtures: Path):
    """build_fixtures.py din edr-agent, încărcat după cale. Construiește în
    memorie fixture-urile care nu stau pe disc (lnk_padded.lnk, pe care
    Defender îl pune în carantină)."""
    script = fixtures / "build_fixtures.py"
    spec = importlib.util.spec_from_file_location("edr_agent_pdp_fixtures", script)
    if spec is None or spec.loader is None:
        pytest.fail(f"{script} nu se poate încărca ca modul Python.")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_package_matches_the_agent_copy():
    peer_repo = require_peer_repo("sincronizarea celor două exemplare ale lui pdp/")

    local = _package_files(SERVER_REPO_ROOT)
    peer = _package_files(peer_repo)

    assert sorted(set(local) ^ set(peer)) == [], (
        f"Fișiere prezente într-un singur exemplar al lui {PACKAGE}/."
    )
    assert sorted(name for name in local if local[name] != peer[name]) == [], (
        f"Fișiere din {PACKAGE}/ care diferă între edr-server și {peer_repo.name}: "
        f"un exemplar a fost editat fără să fie copiat în celălalt."
    )


def test_the_agent_reference_vectors_come_out_identical_here():
    peer_repo = require_peer_repo(
        "identitatea vectorilor T1 pe interpretorul serverului"
    )
    fixtures = peer_repo / FIXTURES_RELATIVE_PATH
    expected = json.loads((fixtures / "expected_vectors.json").read_text(encoding="utf-8"))
    builder = _agent_fixture_builder(fixtures)

    different = []
    for name, reference in sorted(expected.items()):
        build = builder.IN_MEMORY.get(name)
        data = build() if build is not None else (fixtures / name).read_bytes()
        vector = pdp.extract_vector(data, pdp.extension_from_path(name))

        if vector.hex() != reference["vector"]:
            different.append(name)

    assert expected, "expected_vectors.json din edr-agent e gol."
    assert different == [], (
        f"Vectori diferiți pe server față de agent: {different}. Verdictul de la "
        f"T1 n-ar mai fi cel pe care serverul îl recalculează la T3."
    )


def test_reading_back_is_strict():
    vector = pdp.extract_vector(b"Write-Output 1\n", "ps1")

    assert pdp.decode_vector(vector).family is pdp.Family.SCRIPT
    assert len(vector) <= pdp.MAX_VECTOR_BYTES

    with pytest.raises(pdp.VectorFormatError):
        pdp.decode_vector(vector + b"\x00")
