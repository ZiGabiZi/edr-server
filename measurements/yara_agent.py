"""
YARA pe agent, prima parte: ce ar găsi agentul, ce ar dovedi și cât l-ar costa.
===============================================================================

În protocolul de azi regulile YARA rulează doar pe server. Testul măsoară
alternativa, ca termen de comparație: agentul rulează el regulile și trimite
numele celor potrivite, iar serverul poate cere dovada unei potriviri
(measurements/yara-agent-1.md). Agentul real nu se schimbă; aici rulează același
cod de scanare ca pe server.

Bilanțul de octeți îl face yara_agent_bilant.py, doar din tabele publice.

Folosire, din edr-server, cu requirements-dev.txt instalat:

    python -m measurements.yara_agent
        --preregistration measurements/yara-agent-1.md
        --manifest <manifest.csv>
        --extensions measurements/oracol-1-extensii.csv
        --sources <tabelul căilor de pe gazdă>
        --events <evenimentele rulării cu tot corpusul>
        --verdicts measurements/oracol-1-verdicte.csv
        --output-prefix measurements/yara-agent-1

Manifestul, extensiile, sursele, evenimentele și parola arhivelor sunt cele de la
putere.py. Ies patru tabele, scrise abia la sfârșit:

    <prefix>-dovezi.csv      regulile potrivite și dovada cerută pentru ele
    <prefix>-timpi.csv       SHA-256, vectorul T1 și scanarea, pe fiecare conținut
    <prefix>-incarcare.csv   cât ține și cât ocupă încărcarea regulilor
    <prefix>-vederi.csv      pe ce endpoint-uri a apărut fiecare conținut

Dovada unei potriviri
---------------------
Se cere doar pentru un malițios la care structura singură nu ajunge. E începutul
fișierului plus fiecare apariție a fiecărui șir al regulii, cu octeții pe care
YARA îi citește de o parte și de alta. Dintre regulile timpurii potrivite se cere
cea cu dovada cea mai mică. Serverul rulează regulile peste bucățile puse la locul
lor, exact ca la T2.

Ce oprește rularea
------------------
Pe lângă ce oprește putere.py: alt vector sau altă listă de reguli decât a
oracolului, pe același conținut. E același cod peste aceiași octeți, deci o
diferență înseamnă un defect. La fel o regulă dovedită pe care fișierul întreg
n-o are.
"""

import argparse
import ctypes
import gc
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yara

from app.analysis import Decision, judge
from app.analysis.early_rules import Classification, classify_ruleset
from app.analysis.params import YARA_TIMEOUT_SECONDS
from app.analysis.reconstruction import reconstruct
from app.analysis.version import current_version
# _scan, nu scan_file: aceea spune doar numele regulilor, iar dovada are nevoie și
# de locul aparițiilor.
from app.analysis.yara_scan import NEIGHBOUR_BYTES, YaraScan, _scan, scan_regions
from measurements import regiuni
from measurements.oracol import (
    PASSWORD_VARIABLE,
    Entry,
    OracleError,
    check_preregistration,
    load_entries,
    read_content,
    read_table,
    table_fingerprint,
)
from measurements.putere import CLOSED_AT_T0, PowerTestError, check_output, read_dispositions, to_csv
from pdp import decode_vector, extract_vector
from rules.ruleset import OUTPUT as RULESET_FILE
from rules.ruleset import RULESET_SHA256, RulesetError, load

Span = Tuple[int, int]      # [început, sfârșit) în fișier

# Cel mult atât are o dovadă, cu tot cu poziții; e plafonul unei cereri T2.
BUDGET_BYTES = regiuni.BUDGET_BYTES

# Poziția și lungimea unei bucăți, câte opt octeți.
SPAN_BYTES = 16

# Ce s-a întâmplat cu dovada. Gol: nu s-a cerut.
NOT_REQUESTED = ""
SMALL_FILE = "t3_fisier_mic"
NO_EARLY_RULE = "t3_fara_regula_timpurie"
OVER_BUDGET = "t3_peste_plafon"
PROVEN = "t2_dovedita"
UNPROVEN = "t2_nedovedita"

KEY: Tuple[str, ...] = ("sha256", "versiune_motor", "amprenta_rulesetului")
PROOF_COLUMNS: Tuple[str, ...] = (
    *KEY, "dispozitie", "dimensiune", "reguli_yara", "scanare_nereusita",
    "dovada", "regula_ceruta", "bucati", "octeti_bucati",
    "reguli_dovedite", "reguli_nedovedite", "verificare_nereusita",
)
TIMING_COLUMNS: Tuple[str, ...] = ("sha256", "dimensiune", "sha256_ns", "vector_ns", "yara_ns")
LOADING_COLUMNS: Tuple[str, ...] = ("incarcare_ns", "memorie_octeti", "text_octeti")
VIEW_COLUMNS: Tuple[str, ...] = ("sha256", "dispozitie", "dimensiune", "endpointuri")


@dataclass(frozen=True)
class Proof:
    outcome: str = NOT_REQUESTED
    rule: str = ""
    spans: Tuple[Span, ...] = ()
    scan: Optional[YaraScan] = None     # ce a văzut serverul pe bucăți


# --- Vederile --------------------------------------------------------------------

def read_views(path: Path) -> List[Dict[str, str]]:
    """Pe ce endpoint-uri a apărut fiecare conținut, în ordinea sosirii.

    Endpoint-urile se numără de la 1, după primul lor eveniment: numele și căile
    lor nu se publică.
    """
    dispositions = read_dispositions(path)
    try:
        events = sorted(
            (event["event_id"], event["agent_id"], event["sha256"], event["file_size"])
            for event in json.loads(path.read_text(encoding="utf-8-sig"))["events"]
            if event["sha256"] is not None
        )
    except (KeyError, TypeError) as error:
        raise PowerTestError(f"{path} nu e un export de evenimente: {error!r}") from error

    numbers: Dict[str, int] = {}
    endpoints: Dict[str, List[int]] = {}
    sizes: Dict[str, int] = {}

    for _, agent, sha256, size in events:
        if not isinstance(agent, str) or not agent:
            raise PowerTestError(f"{path}: {sha256} are agentul {agent!r}.")
        if type(size) is not int or size < 0:
            raise PowerTestError(f"{path}: {sha256} are mărimea {size!r}.")
        if sizes.setdefault(sha256, size) != size:
            raise PowerTestError(f"{path}: {sha256} are două mărimi diferite.")

        number = numbers.setdefault(agent, len(numbers) + 1)
        seen = endpoints.setdefault(sha256, [])
        # Tabelul spune unde a apărut un conținut, nu de câte ori.
        if number in seen:
            raise PowerTestError(f"{path}: {sha256} apare de două ori pe același endpoint.")
        seen.append(number)

    return [
        {
            "sha256": sha256,
            "dispozitie": dispositions[sha256],
            "dimensiune": str(sizes[sha256]),
            "endpointuri": ";".join(map(str, endpoints[sha256])),
        }
        for sha256 in sorted(endpoints)
    ]


# --- Dovada ------------------------------------------------------------------------

def merge(spans: Iterable[Span]) -> Tuple[Span, ...]:
    """Bucățile în ordine, cu cele care se ating sau se suprapun lipite."""
    merged: List[Span] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def content_bytes(spans: Iterable[Span]) -> int:
    return sum(end - start for start, end in spans)


def proof_bytes(spans: Sequence[Span]) -> int:
    """Cât are o dovadă pe fir: octeții ei și locul fiecărei bucăți."""
    return content_bytes(spans) + SPAN_BYTES * len(spans)


def beginning(data: bytes, extension: str) -> Span:
    """Începutul fișierului, din care regulile citesc antetul."""
    headers = [region for region in regiuni.resolve(data, extension) if region.name == "headers"]
    end = len(headers[0].content) if headers else min(len(data), regiuni.CONTAINER_HEADER_BYTES)
    return 0, end


def proof_spans(match: yara.Match, start: Span, size: int) -> Tuple[Span, ...]:
    """Ce ar trimite agentul ca să dovedească o regulă."""
    return merge([start, *(
        (
            max(0, found.offset - NEIGHBOUR_BYTES),
            min(size, found.offset + found.matched_length + NEIGHBOUR_BYTES),
        )
        for string in match.strings for found in string.instances
    )])


def prove(
    data: bytes, extension: str, matches: Sequence[yara.Match], rules: yara.Rules,
    classified: Mapping[str, Classification],
) -> Proof:
    """Dovada pe care o cere serverul și ce iese când o verifică."""
    if len(data) <= BUDGET_BYTES:
        return Proof(SMALL_FILE)

    start = beginning(data, extension)
    possible = {
        match.rule: proof_spans(match, start, len(data))
        for match in matches if classified[match.rule].early
    }
    if not possible:
        return Proof(NO_EARLY_RULE)

    rule = min(possible, key=lambda name: (proof_bytes(possible[name]), name))
    spans = possible[rule]
    if proof_bytes(spans) > BUDGET_BYTES:
        return Proof(OVER_BUDGET, rule, spans)

    partial = reconstruct(len(data), [(first, data[first:last]) for first, last in spans])
    scan = scan_regions(rules, classified, partial)

    extra = set(scan.matched) - {match.rule for match in matches}
    if extra:
        raise PowerTestError(f"pe bucăți se potrivește {min(extra)}, iar pe fișierul întreg nu.")

    # Ajunge orice regulă timpurie dovedită: motorul le vede ca pe un singur grup.
    return Proof(PROVEN if scan.matched else UNPROVEN, rule, spans, scan)


# --- Un conținut ---------------------------------------------------------------------

def _cause(scan: Optional[YaraScan]) -> str:
    return f"{scan.failure.value}: {scan.detail}" if scan is not None and scan.failure else ""


def measure(
    data: bytes, extension: str, reference: Mapping[str, str], rules: yara.Rules,
    classified: Mapping[str, Classification],
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Coloanele unui conținut în tabelul dovezilor și în cel al timpilor."""
    clock = time.perf_counter_ns
    begun = clock()
    hashlib.sha256(data).digest()
    hashed = clock()
    vector = extract_vector(data, extension)
    extracted = clock()
    matches, failed = _scan(rules, data, YARA_TIMEOUT_SECONDS)
    scanned = clock()

    if vector.hex() != reference["vector_t1"]:
        raise PowerTestError("alt vector T1 decât în tabelul oracolului.")

    matched = ";".join(sorted(match.rule for match in matches))
    if failed is None and matched != reference["reguli_yara"]:
        raise PowerTestError(
            f"se potrivesc regulile {matched!r}, iar în tabelul oracolului {reference['reguli_yara']!r}."
        )

    proof = Proof()
    if matches and judge(decode_vector(vector)).decision is Decision.ESCALATE:
        proof = prove(data, extension, matches, rules, classified)

    size = str(len(data))
    return (
        {
            "dimensiune": size,
            "reguli_yara": matched,
            "scanare_nereusita": _cause(failed),
            "dovada": proof.outcome,
            "regula_ceruta": proof.rule,
            "bucati": str(len(proof.spans)) if proof.spans else "",
            "octeti_bucati": str(content_bytes(proof.spans)) if proof.spans else "",
            "reguli_dovedite": ";".join(proof.scan.matched) if proof.scan else "",
            "reguli_nedovedite": ";".join(proof.scan.unproven) if proof.scan else "",
            "verificare_nereusita": _cause(proof.scan),
        },
        {
            "dimensiune": size,
            "sha256_ns": str(hashed - begun),
            "vector_ns": str(extracted - hashed),
            "yara_ns": str(scanned - extracted),
        },
    )


def run(
    entries: Sequence[Entry], views: Mapping[str, Mapping[str, str]], references: Mapping[str, Mapping[str, str]],
    rules: yara.Rules, classified: Mapping[str, Classification], ruleset_sha256: str, password: Optional[bytes],
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Rândurile celor două tabele. Pe stderr apare mersul, fără rezultate."""
    escalated = [entry for entry in entries if views[entry.sha256]["dispozitie"] not in CLOSED_AT_T0]
    proofs, timings = [], []

    for number, entry in enumerate(escalated, start=1):
        view = views[entry.sha256]
        data = read_content(entry, password)
        if view["dimensiune"] != str(len(data)):
            raise PowerTestError(
                f"{entry.sha256}: evenimentul spune {view['dimensiune']} octeți, fișierul are {len(data)}."
            )

        try:
            proof, timing = measure(data, entry.extension, references[entry.sha256], rules, classified)
        except PowerTestError as error:
            raise PowerTestError(f"{entry.sha256}: {error}") from error
        except Exception as error:
            # Un defect al codului, nu al fișierului: se vede întreg, cu locul lui.
            error.add_note(f"la conținutul {entry.sha256}")
            raise

        proofs.append({
            "sha256": entry.sha256,
            "versiune_motor": str(current_version()),
            "amprenta_rulesetului": ruleset_sha256,
            "dispozitie": view["dispozitie"],
            **proof,
        })
        timings.append({"sha256": entry.sha256, **timing})
        print(f"{number}/{len(escalated)} {entry.sha256[:12]} {len(data)} B", file=sys.stderr)

    return proofs, timings


# --- Încărcarea regulilor -------------------------------------------------------------

class _MemoryCounters(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS_EX, din psapi.h."""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        *((name, ctypes.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
            "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
            "PrivateUsage",
        )),
    ]


def private_memory() -> int:
    """Memoria pe care o are procesul doar pentru el, în octeți.

    Nu setul de lucru: pe acela Windows îl poate micșora oricând.
    """
    if sys.platform != "win32":
        raise PowerTestError("Memoria se măsoară doar pe Windows, unde rulează agentul.")

    counters = _MemoryCounters(cb=ctypes.sizeof(_MemoryCounters))
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    query = kernel32.K32GetProcessMemoryInfo
    query.argtypes = (ctypes.c_void_p, ctypes.POINTER(_MemoryCounters), ctypes.c_uint32)
    if not query(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise PowerTestError(f"Memoria nu se poate citi: {ctypes.WinError(ctypes.get_last_error())}")

    return int(counters.PrivateUsage)


def load_measured(path: Path, expected_sha256: str) -> Tuple[yara.Rules, Dict[str, str]]:
    """Regulile, plus ce a costat încărcarea: citire, amprentă și compilare."""
    gc.collect()
    before = private_memory()
    begun = time.perf_counter_ns()
    rules = load(path, expected_sha256)
    loaded = time.perf_counter_ns()
    gc.collect()

    return rules, {
        "incarcare_ns": str(loaded - begun),
        "memorie_octeti": str(private_memory() - before),
        "text_octeti": str(path.stat().st_size),
    }


# --- Rularea ----------------------------------------------------------------------------

def code_fingerprints() -> Dict[str, str]:
    """Tot codul testului, și cel luat de la măsurătorile dinainte."""
    folder = Path(__file__).resolve().parent
    return {
        f"amprenta lui {name}": table_fingerprint(folder / name)
        for name in (
            "oracol.py", "regiuni.py", "putere.py", "putere_bilant.py", "yara_agent.py", "yara_agent_bilant.py",
        )
    }


def outputs(prefix: Path) -> Dict[str, Path]:
    return {name: prefix.with_name(f"{prefix.name}-{name}.csv") for name in ("dovezi", "timpi", "incarcare", "vederi")}


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Masoara ce ar face YARA pe agent, pe fisierele corpusului.")
    parser.add_argument("--preregistration", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--extensions", type=Path, required=True, help="sha256, extensie, clasa")
    parser.add_argument("--sources", type=Path, required=True, help="sha256, cale, ambalaj")
    parser.add_argument("--events", type=Path, required=True, help="exportul evenimentelor, JSON")
    parser.add_argument("--verdicts", type=Path, required=True, help="tabelul oracolului")
    parser.add_argument("--ruleset", type=Path, default=RULESET_FILE)
    parser.add_argument("--output-prefix", type=Path, required=True)
    options = parser.parse_args(arguments)

    try:
        paths = outputs(options.output_prefix)
        for path in paths.values():
            check_output(path)

        entries = load_entries(options.manifest, options.extensions, options.sources)
        views = {row["sha256"]: row for row in read_views(options.events)}
        references = read_table(options.verdicts, ("vector_t1", "reguli_yara"))

        for path, table in ((options.events, views), (options.verdicts, references)):
            different = table.keys() ^ {entry.sha256 for entry in entries}
            if different:
                raise PowerTestError(
                    f"{path} nu are aceleași conținuturi ca manifestul: "
                    f"{len(different)} diferă, de exemplu {min(different)}."
                )

        check_preregistration(options.preregistration, {
            "amprenta motorului": current_version().fingerprint,
            "amprenta rulesetului": RULESET_SHA256,
            # Amprenta publicată a manifestului e pe octeții lui, cu CRLF cu tot.
            "amprenta manifestului": hashlib.sha256(options.manifest.read_bytes()).hexdigest(),
            "amprenta tabelului de extensii": table_fingerprint(options.extensions),
            "amprenta evenimentelor": table_fingerprint(options.events),
            "amprenta tabelului de verdicte": table_fingerprint(options.verdicts),
            **code_fingerprints(),
        })

        password = os.environ.get(PASSWORD_VARIABLE, "").encode("utf-8") or None
        if password is None and any(entry.archived for entry in entries):
            raise PowerTestError(f"Lipsește parola arhivelor: variabila de mediu {PASSWORD_VARIABLE}.")

        rules, loading = load_measured(options.ruleset, RULESET_SHA256)
        classified = classify_ruleset(options.ruleset.read_bytes().decode("utf-8"))
        proofs, timings = run(entries, views, references, rules, classified, RULESET_SHA256, password)

        tables = {
            "dovezi": to_csv(PROOF_COLUMNS, proofs),
            "timpi": to_csv(TIMING_COLUMNS, timings),
            "incarcare": to_csv(LOADING_COLUMNS, [loading]),
            "vederi": to_csv(VIEW_COLUMNS, list(views.values())),
        }
        for name, table in tables.items():
            with open(paths[name], "xb") as opened:
                opened.write(table)
    except (OracleError, RulesetError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    # Fără diacritice: consola Windows poate să nu le aibă.
    print(f"motor {current_version()}, yara-python {yara.__version__}, Python {sys.version.split()[0]}")
    for name, table in tables.items():
        print(f"amprenta tabelului {name}: {hashlib.sha256(table).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
