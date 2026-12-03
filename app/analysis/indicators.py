"""
Indicatorii structurali și grupurile, ca date.
==============================================

Un singur tabel spune, pentru fiecare indicator, ce câmpuri din vectorul T1
citește, cu ce condiție se aprinde, din ce clasă e și pe ce sursă se sprijină
(contracts/PROTOCOL.md §3.1). Nimic altceva din motor nu știe de câmpurile
vectorului: un indicator nou e un rând nou.

Ce face modulul: transformă un vector în răspunsuri aprins/stins. Nu adună
ponderi, nu numără grupurile și nu decide; asta e interval.py.

Trei reguli ale evaluării
-------------------------
1. Un indicator din altă familie decât fișierul e stins și evaluat, nu
   neevaluat. Familia se știe din antet și nu se schimbă la T3, deci oracolul
   ar da tot 0; lăsat neevaluat, doar ar lărgi intervalul degeaba.
2. Condiția unui indicator primește doar câmpurile pe care le declară. Un
   indicator nu poate citi pe ascuns altceva din vector: aceeași idee ca
   invarianța de regiune (PROTOCOL §3.5), la scara vectorului.
3. Când pdp marchează structura necitibilă (FLAG_UNREADABLE), blocul familiei e
   numai zerouri, iar indicatorii care îl citesc sunt stinși și evaluați. La
   T3, același extractor dă aceleași zerouri, deci verdictul rămâne al
   oracolului; steagul apare în explicație.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

from app.analysis import params
from app.analysis.params import Klass
from pdp.schema import (
    ARCHIVE_ENCRYPTED,
    ARCHIVE_NESTED,
    FLAG_EXTENSION_MISMATCH,
    FLAG_UNREADABLE,
    GENERAL_FIELDS,
    HTML_BLOB,
    HTML_CREATE_OBJECT_URL,
    HTML_DOWNLOAD_ATTRIBUTE,
    HTML_MS_SAVE,
    MSI_CUSTOM_ACTION_BITS,
    PE_ENTRY_ANOMALY,
    PE_IMP_ALLOC,
    PE_IMP_ANTIDEBUG,
    PE_IMP_DYNAMIC_LOAD,
    PE_IMP_THREAD,
    PE_IMP_WRITE,
    PE_PACKER_SECTION_NAME,
    PE_SECTION_WX,
    Family,
    LnkTarget,
    Signature,
    T1Vector,
)


class Evidence(Enum):
    """Dovada minimă la care se poate evalua un indicator (PROTOCOL §2, §3.1)."""

    T1 = "T1"
    T2 = "T2"
    T3 = "T3"


# Câmpul de antet pe care îl poate declara un indicator, alături de numele
# câmpurilor din partea generală și din bloc.
HEADER_FLAGS = "flags"

ALL_FAMILIES: FrozenSet[Family] = frozenset(Family)

Fields = Mapping[str, int]


@dataclass(frozen=True)
class Indicator:
    id: str
    families: FrozenSet[Family]
    evidence: Evidence
    klass: Klass
    group: Optional[str]
    fields: Tuple[str, ...]
    test: Callable[[Fields], bool]
    source: str


@dataclass(frozen=True)
class Group:
    """Semne care măsoară același lucru și contează o singură dată.

    klass dă ponderea grupului; None doar pentru yara, a cărui pondere vine din
    setul de parametri (params.EngineParams.yara_weight).
    """

    id: str
    klass: Optional[Klass]


PE_PACKED = "pe_ambalat"
SCRIPT_HIDDEN = "script_ascuns"
YARA = "yara"

GROUPS: Tuple[Group, ...] = (
    # Un fișier UPX benign ar aprinde toți cei cinci indicatori de împachetare
    # și ar ajunge la 25 doar pentru că e împachetat.
    Group(PE_PACKED, Klass.CONCEALMENT),
    # Un payload codat e de obicei și o linie foarte lungă.
    Group(SCRIPT_HIDDEN, Klass.CONCEALMENT),
    # Orice regulă din ruleset. Membrii (regulile YARA) nu sunt indicatori
    # structurali și nu stau în tabelul de mai jos.
    Group(YARA, None),
)


def _any(value: int, bits: int) -> bool:
    return bool(value & bits)


def _all(value: int, bits: int) -> bool:
    return value & bits == bits


def _msi_mask(action_types: Iterable[int]) -> int:
    mask = 0
    for action_type in action_types:
        mask |= MSI_CUSTOM_ACTION_BITS[action_type]
    return mask


_INJECTION = PE_IMP_ALLOC | PE_IMP_WRITE | PE_IMP_THREAD
_MSI_EXECUTABLE = _msi_mask(params.MSI_EXECUTABLE_ACTION_TYPES)


def _html_smuggling(flags: int) -> bool:
    # Fișierul e construit în pagină și oferit la salvare (ATT&CK T1027.006;
    # strategia de detecție DET0313: msSaveBlob, createObjectURL, download).
    if not flags & HTML_BLOB:
        return False

    return _any(flags, HTML_MS_SAVE) or _all(
        flags, HTML_CREATE_OBJECT_URL | HTML_DOWNLOAD_ATTRIBUTE
    )


_PE = frozenset({Family.PE})
_SCRIPT = frozenset({Family.SCRIPT})
_LNK = frozenset({Family.LNK})
_HTML = frozenset({Family.HTML})
_MSI = frozenset({Family.MSI})
_ARCHIVE = frozenset({Family.ARCHIVE})

_T1 = Evidence.T1
_BEHAVIOR = Klass.BEHAVIOR
_CONCEALMENT = Klass.CONCEALMENT
_ANOMALY = Klass.ANOMALY
_TRUST = Klass.TRUST


INDICATORS: Tuple[Indicator, ...] = (
    Indicator(
        "extensie_nepotrivita", ALL_FAMILIES, _T1, _CONCEALMENT, None,
        (HEADER_FLAGS,),
        lambda f: _any(f[HEADER_FLAGS], FLAG_EXTENSION_MISMATCH),
        "ATT&CK T1036.008",
    ),

    # --- PE ---
    Indicator(
        "pe_entropie_sectiune", _PE, _T1, _CONCEALMENT, PE_PACKED,
        ("section_entropy_max",),
        lambda f: f["section_entropy_max"] >= params.SECTION_ENTROPY_MIN,
        "Mantovani et al., NDSS 2020; Ugarte-Pedrero et al., IEEE S&P 2015; "
        "measurements/calibrare-entropie-rezultate.md",
    ),
    Indicator(
        "pe_sectiune_wx", _PE, _T1, _CONCEALMENT, PE_PACKED,
        ("section_flags",),
        lambda f: _any(f["section_flags"], PE_SECTION_WX),
        "specificația PE (Section Flags); ATT&CK T1027.002",
    ),
    Indicator(
        "pe_intrare_anormala", _PE, _T1, _CONCEALMENT, PE_PACKED,
        ("section_flags",),
        lambda f: _any(f["section_flags"], PE_ENTRY_ANOMALY),
        "ATT&CK T1027.002",
    ),
    Indicator(
        "pe_nume_ambalator", _PE, _T1, _CONCEALMENT, PE_PACKED,
        ("section_flags",),
        lambda f: _any(f["section_flags"], PE_PACKER_SECTION_NAME),
        "ATT&CK T1027.002; lista de nume de secțiuni a lui Hexacorn",
    ),
    Indicator(
        "pe_importuri_minime", _PE, _T1, _CONCEALMENT, PE_PACKED,
        ("import_count", "import_flags"),
        lambda f: (
            f["import_count"] < params.IMPORT_COUNT_BELOW
            and _any(f["import_flags"], PE_IMP_DYNAMIC_LOAD)
        ),
        "ATT&CK T1027.007",
    ),
    Indicator(
        "pe_import_injectare", _PE, _T1, _BEHAVIOR, None,
        ("import_flags",),
        lambda f: _all(f["import_flags"], _INJECTION),
        "ATT&CK T1055 (T1055.001, T1055.003, T1055.004, T1055.012)",
    ),
    Indicator(
        "pe_import_antidepanare", _PE, _T1, _ANOMALY, None,
        ("import_flags",),
        lambda f: _any(f["import_flags"], PE_IMP_ANTIDEBUG),
        "ATT&CK T1622",
    ),
    Indicator(
        "pe_antet_anormal", _PE, _T1, _ANOMALY, None,
        ("header_violations",),
        lambda f: f["header_violations"] != 0,
        "specificația PE (Microsoft PE Format, regulile „must”)",
    ),
    Indicator(
        "pe_semnatura_valida", _PE, _T1, _TRUST, None,
        ("signature",),
        lambda f: f["signature"] == Signature.VALID,
        "contracts/PROTOCOL.md §2.2",
    ),

    # --- scripturi ---
    Indicator(
        "script_descarcare", _SCRIPT, _T1, _BEHAVIOR, None,
        ("download_tokens",),
        lambda f: f["download_tokens"] >= 1,
        "ATT&CK T1105; LOLBAS (bitsadmin, certutil)",
    ),
    Indicator(
        "script_executie_dinamica", _SCRIPT, _T1, _BEHAVIOR, None,
        ("dynamic_exec_tokens",),
        lambda f: f["dynamic_exec_tokens"] >= 1,
        "ATT&CK T1059",
    ),
    Indicator(
        "script_evaziune", _SCRIPT, _T1, _BEHAVIOR, None,
        ("evasion_tokens",),
        lambda f: f["evasion_tokens"] >= 1,
        "ATT&CK T1562.001, T1564.003",
    ),
    Indicator(
        "script_codare", _SCRIPT, _T1, _CONCEALMENT, SCRIPT_HIDDEN,
        ("encoding_tokens", "char_code_tokens"),
        lambda f: (
            f["encoding_tokens"] >= 1
            or f["char_code_tokens"] >= params.CHAR_CODES_MIN
        ),
        "ATT&CK T1027; Bohannon și Holmes, Revoke-Obfuscation, Black Hat USA 2017",
    ),
    Indicator(
        "script_ofuscare", _SCRIPT, _T1, _CONCEALMENT, SCRIPT_HIDDEN,
        ("escape_density", "longest_line"),
        lambda f: (
            f["escape_density"] >= params.ESCAPE_DENSITY_MIN
            or f["longest_line"] > params.LONGEST_LINE_LIMIT
        ),
        "Bohannon și Holmes, Revoke-Obfuscation, Black Hat USA 2017",
    ),

    # --- lnk ---
    Indicator(
        "lnk_interpretor", _LNK, _T1, _BEHAVIOR, None,
        ("target_type",),
        lambda f: f["target_type"] == LnkTarget.INTERPRETER,
        "ATT&CK T1204.002; LOLBAS",
    ),
    Indicator(
        "lnk_argumente_umplute", _LNK, _T1, _ANOMALY, None,
        ("longest_whitespace_run",),
        lambda f: f["longest_whitespace_run"] >= params.WHITESPACE_RUN_MIN,
        "ATT&CK T1204.002; CVE-2025-9491",
    ),

    # --- html ---
    Indicator(
        "html_contrabanda", _HTML, _T1, _BEHAVIOR, None,
        ("smuggling_flags",),
        lambda f: _html_smuggling(f["smuggling_flags"]),
        "ATT&CK T1027.006; strategia de detecție DET0313",
    ),
    Indicator(
        "html_blob_codat", _HTML, _T1, _CONCEALMENT, None,
        ("longest_base64_run",),
        lambda f: f["longest_base64_run"] >= params.BASE64_RUN_MIN,
        "ATT&CK T1027.006",
    ),

    # --- msi ---
    Indicator(
        "msi_actiune_executabila", _MSI, _T1, _ANOMALY, None,
        ("custom_action_types",),
        lambda f: _any(f["custom_action_types"], _MSI_EXECUTABLE),
        "ATT&CK T1218.007; Microsoft, Custom Action Types",
    ),
    Indicator(
        "msi_semnatura_valida", _MSI, _T1, _TRUST, None,
        ("signature",),
        lambda f: f["signature"] == Signature.VALID,
        "contracts/PROTOCOL.md §2.2",
    ),

    # --- arhive ---
    Indicator(
        "arhiva_criptata", _ARCHIVE, _T1, _CONCEALMENT, None,
        ("archive_flags",),
        lambda f: _any(f["archive_flags"], ARCHIVE_ENCRYPTED),
        "ATT&CK T1027.013; APPNOTE (PKWARE) §4.4.4",
    ),
    Indicator(
        "arhiva_imbricata", _ARCHIVE, _T1, _ANOMALY, None,
        ("archive_flags",),
        lambda f: _any(f["archive_flags"], ARCHIVE_NESTED),
        "ATT&CK T1027, T1553.005",
    ),
)


def group_members(group_id: str, indicators: Iterable[Indicator] = INDICATORS) -> Tuple[str, ...]:
    """Indicatorii structurali ai unui grup, în ordinea tabelului."""
    return tuple(indicator.id for indicator in indicators if indicator.group == group_id)


def _general_names() -> FrozenSet[str]:
    return frozenset(field.name for field in GENERAL_FIELDS)


def evaluate(
    vector: T1Vector, indicators: Iterable[Indicator] = INDICATORS,
) -> Dict[str, bool]:
    """Aprins sau stins, pentru fiecare indicator, pe un vector decodat."""
    values: Dict[str, int] = {HEADER_FLAGS: vector.flags, **vector.general, **vector.block}
    outside_block = _general_names() | {HEADER_FLAGS}
    unreadable = vector.has_flag(FLAG_UNREADABLE)
    result: Dict[str, bool] = {}

    for indicator in indicators:
        if vector.family not in indicator.families:
            result[indicator.id] = False
            continue

        if unreadable and not set(indicator.fields) <= outside_block:
            result[indicator.id] = False
            continue

        declared = {name: values[name] for name in indicator.fields}
        result[indicator.id] = bool(indicator.test(declared))

    return result
