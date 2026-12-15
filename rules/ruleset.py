"""
Rulesetul YARA: din arhiva publică YARA Forge în textul pe care îl rulează motorul.
==================================================================================

Regulile nu stau în repo: au zeci de licențe diferite și nu le redistribuim.
Aici stă doar rețeta, iar rezultatul ei e verificabil: oricine descarcă aceeași
arhivă obține exact același text, deci aceeași amprentă (contracts/PROTOCOL.md
§3.6).

    arhiva verificată prin SHA-256
      → regulile, citite bloc cu bloc
      → rămân cele cu licență declarată și care citesc doar conținutul
      → textul filtrat și amprenta lui
      → compilare, ca probă că regulile rămase se țin singure

Folosire, din edr-server:

    python -m rules.ruleset --archive <calea către yara-forge-rules-core.zip>

Arhiva se descarcă de mână, de la ARCHIVE_URL. Textul iese în rules/build/, pe
care git îl ignoră.

De ce amprenta e peste text, nu peste forma compilată
-----------------------------------------------------
Forma compilată depinde de versiunea YARA și nu se poate compara cu nimic
public. Textul se compilează în circa o secundă, deci nici nu păstrăm forma
compilată: un fișier compilat rămas de la alt text ar rula alte reguli decât
cele anunțate de amprentă. load() verifică amprenta și compilează pe loc.

De ce orice neregulă oprește construcția
----------------------------------------
O regulă sărită în tăcere n-ar produce nicio eroare mai târziu, doar un fișier
malițios ieșit nedetectat. De aceea tot ce nu are forma așteptată e o eroare:
text în afara regulilor, o regulă neterminată, un nume repetat, o regulă rămasă
care depinde de una scoasă.
"""

import argparse
import hashlib
import io
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

import yara


# Ultimul release dinaintea corpusului (31 august 2026).
RELEASE = "20260830"
ARCHIVE_URL = (
    "https://github.com/YARAHQ/yara-forge/releases/download/"
    f"{RELEASE}/yara-forge-rules-core.zip"
)
ARCHIVE_SHA256 = "74917bc7f0e6c44c1ae1bec9c93fbb7de509a3f5c33184a40272840a91a6d3b4"
ARCHIVE_MEMBER = "packages/core/yara-rules-core.yar"

# Amprenta textului filtrat. Se schimbă doar odată cu release-ul sau cu un
# filtru, adică atunci când se schimbă chiar rulesetul.
RULESET_SHA256 = "4029e63457f5e7acfd2f93a9155649ebeaf9bd06e29712c031c4ecfd0738c718"

# O altă versiune YARA poate potrivi altfel aceleași reguli; e și cea fixată în
# requirements.txt.
YARA_VERSION = "4.5.4"

OUTPUT = Path(__file__).with_name("build") / f"yara-forge-core-{RELEASE}.yar"

# Câmpurile meta în care YARA Forge și sursele ei declară licența. „N/A” e
# valoarea pusă de Forge când sursa nu are una.
LICENCE_FIELDS = ("license_url", "license", "malpedia_license")
NO_LICENCE = frozenset({"", "N/A"})

# Modulele care citesc doar octeții scanați. Celelalte (time, cuckoo, magic,
# console) depind de oră, de un raport din afară sau de biblioteci ale mașinii.
CONTENT_MODULES: FrozenSet[str] = frozenset({"pe", "hash", "math", "dotnet"})
OTHER_MODULES: FrozenSet[str] = frozenset({"time", "cuckoo", "magic", "console"})

# Variabilele externe pe care scannerele LOKI și THOR le dau regulilor: descriu
# unde stă fișierul, nu ce conține. Una necunoscută aici nu trece nevăzută:
# compilarea, făcută fără variabile externe, o refuză.
EXTERNAL_VARIABLES: FrozenSet[str] = frozenset(
    {"filename", "filepath", "extension", "filetype", "owner"}
)

_RULE_START = re.compile(r"^(?:(private|global)\s+)*rule\s+(\w+)")
_IMPORT = re.compile(r'^import "(\w+)"$')
_META = re.compile(r'^\s*(\w+)\s*=\s*"(.*)"\s*$')

# Ce se scoate dintr-o condiție înainte de a-i căuta numele: un cuvânt dintr-un
# text, dintr-o expresie regulată sau dintr-un comentariu nu e o folosire.
_NOT_CODE = re.compile(
    r'"(?:\\.|[^"\\\n])*"'
    r"|\bmatches\s*/(?:\\.|[^/\\\n])+/[is]*"
    r"|/\*.*?\*/"
    r"|//[^\n]*",
    re.DOTALL,
)
# Numele care nu sunt câmpul altcuiva (pe.x) și nici șiruri ($x, #x, @x, !x).
_NAME = re.compile(r"(?<![\w.$#@!])[A-Za-z_]\w*")


class RulesetError(ValueError):
    """Arhiva sau regulile nu au forma așteptată."""


@dataclass(frozen=True)
class Rule:
    name: str
    text: str


@dataclass(frozen=True)
class Ruleset:
    text: str
    fingerprint: str                    # SHA-256 peste textul în UTF-8
    kept: Tuple[str, ...]               # numele regulilor rămase, în ordinea lor
    removed: Dict[str, str]             # regula scoasă → motivul


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_archive(archive: bytes, expected_sha256: str = ARCHIVE_SHA256) -> str:
    """Textul regulilor din arhivă, după ce amprenta arhivei e verificată."""
    if not isinstance(archive, bytes):
        raise TypeError(f"archive trebuie să fie bytes, nu {type(archive).__name__}.")

    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected_sha256:
        raise RulesetError(f"Altă arhivă: SHA-256 {actual}, așteptat {expected_sha256}.")

    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as opened:
            return opened.read(ARCHIVE_MEMBER).decode("utf-8")
    except (zipfile.BadZipFile, KeyError, UnicodeDecodeError) as error:
        raise RulesetError(f"Arhiva nu se poate citi: {error}") from error


def split_rules(text: str) -> Tuple[Tuple[str, ...], Tuple[Rule, ...]]:
    """Modulele importate și regulile, în ordinea din fișier.

    Se sprijină pe forma în care scrie YARA Forge: antetul unei reguli începe la
    marginea din stânga, iar ea se termină la prima linie care e doar „}”.
    """
    if "\r" in text:
        raise RulesetError("Textul are capete de linie CR; amprenta ar depinde de ele.")

    lines = text.split("\n")
    imports: List[str] = []
    rules: List[Rule] = []
    seen = set()
    in_comment = False
    index = 0

    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        if in_comment:
            in_comment = "*/" not in stripped
        elif stripped.startswith("/*"):
            in_comment = "*/" not in stripped
        elif not stripped or stripped.startswith("//"):
            pass
        elif (found := _IMPORT.match(line)) is not None:
            imports.append(found.group(1))
        elif (found := _RULE_START.match(line)) is not None:
            name = found.group(2)

            # O regulă globală le condiționează pe toate celelalte, deci scoaterea
            # sau păstrarea ei ar schimba înțelesul întregului set.
            if "global" in line[:found.start(2)].split():
                raise RulesetError(f"Regula {name} e globală.")

            if name in seen:
                raise RulesetError(f"Numele {name} apare de două ori.")

            try:
                end = lines.index("}", index)
            except ValueError:
                raise RulesetError(f"Regula {name} nu se termină.") from None

            if any(_RULE_START.match(inner) for inner in lines[index + 1:end]):
                raise RulesetError(f"Regula {name} nu se termină înaintea următoarei.")

            seen.add(name)
            rules.append(Rule(name, "\n".join(lines[index:end + 1])))
            index = end
        else:
            raise RulesetError(f"Linia {index + 1} nu e nici regulă, nici import: {line[:80]!r}")

        index += 1

    if not rules:
        raise RulesetError("Textul nu conține nicio regulă.")

    return tuple(imports), tuple(rules)


def is_licensed(rule: Rule) -> bool:
    """Are regula o licență declarată în meta?"""
    for line in rule.text.split("\n"):
        if line.strip() in ("strings:", "condition:"):
            break

        found = _META.match(line)
        if found and found.group(1) in LICENCE_FIELDS and found.group(2).strip() not in NO_LICENCE:
            return True

    return False


def _condition_names(rule: Rule) -> FrozenSet[str]:
    lines = rule.text.split("\n")
    starts = [number for number, line in enumerate(lines) if line.strip() == "condition:"]
    if not starts:
        raise RulesetError(f"Regula {rule.name} nu are o linie „condition:”.")

    return frozenset(_NAME.findall(_NOT_CODE.sub(" ", "\n".join(lines[starts[-1] + 1:]))))


def removal_reason(rule: Rule) -> Optional[str]:
    """De ce nu rămâne regula în ruleset; None dacă rămâne."""
    if not is_licensed(rule):
        return "fără licență declarată"

    names = _condition_names(rule)
    for kind, forbidden in (("variabila externă", EXTERNAL_VARIABLES), ("modulul", OTHER_MODULES)):
        used = sorted(names & forbidden)
        if used:
            return f"{kind} {', '.join(used)}"

    return None


def compile_text(text: str) -> yara.Rules:
    """Compilează fără variabile externe și fără include, deci doar textul dat."""
    if yara.__version__ != YARA_VERSION:
        raise RulesetError(f"yara-python {yara.__version__}, așteptat {YARA_VERSION}.")

    try:
        return yara.compile(source=text, includes=False)
    except yara.Error as error:
        raise RulesetError(f"Rulesetul nu se compilează: {error}") from error


def build(text: str) -> Ruleset:
    """Filtrează regulile și compune textul peste care se ia amprenta."""
    imports, rules = split_rules(text)

    unknown = sorted(set(imports) - CONTENT_MODULES - OTHER_MODULES)
    if unknown:
        raise RulesetError(f"Module necunoscute: {', '.join(unknown)}.")

    removed: Dict[str, str] = {}
    kept: List[Rule] = []
    for rule in rules:
        reason = removal_reason(rule)
        if reason is None:
            kept.append(rule)
        else:
            removed[rule.name] = reason

    if not kept:
        raise RulesetError("Niciuna dintre reguli nu trece de filtru.")

    header = [f'import "{module}"' for module in imports if module in CONTENT_MODULES]
    parts = (["\n".join(header)] if header else []) + [rule.text for rule in kept]
    filtered = "\n\n".join(parts) + "\n"

    # YARA citește singur numele: dacă despărțirea pe linii a greșit undeva,
    # cele două liste diferă.
    compiled = {rule.identifier for rule in compile_text(filtered)}
    if compiled != {rule.name for rule in kept}:
        raise RulesetError("YARA vede alte reguli decât cele păstrate.")

    return Ruleset(
        text=filtered,
        fingerprint=fingerprint(filtered),
        kept=tuple(rule.name for rule in kept),
        removed=removed,
    )


def load(path: Path = OUTPUT, expected_sha256: str = RULESET_SHA256) -> yara.Rules:
    """Rulesetul compilat, numai dacă textul de pe disc are amprenta așteptată."""
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise RulesetError(f"Lipsește {path}; se construiește cu python -m rules.ruleset.") from None

    # Pe octeți, nu pe text: capete de linie schimbate înseamnă alt fișier.
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise RulesetError(f"Alt ruleset în {path}: {actual}, așteptat {expected_sha256}.")

    return compile_text(data.decode("utf-8"))


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Construieste rulesetul din arhiva YARA Forge.")
    parser.add_argument("--archive", type=Path, required=True, help=f"descarcata de la {ARCHIVE_URL}")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    options = parser.parse_args(arguments)

    try:
        ruleset = build(read_archive(options.archive.read_bytes()))
        if ruleset.fingerprint != RULESET_SHA256:
            raise RulesetError(f"Altă amprentă: {ruleset.fingerprint}, așteptată {RULESET_SHA256}.")

        options.output.parent.mkdir(parents=True, exist_ok=True)
        options.output.write_bytes(ruleset.text.encode("utf-8"))
        load(options.output, RULESET_SHA256)
    except (RulesetError, OSError) as error:
        print(f"eroare: {error}", file=sys.stderr)
        return 1

    print(f"reguli pastrate: {len(ruleset.kept)}, scoase: {len(ruleset.removed)}")
    print(f"amprenta rulesetului: {ruleset.fingerprint}")
    print(f"scris in {options.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
