"""
Numerele motorului: pragul, ponderile, grila lui α și pragurile indicatorilor.
==============================================================================

Singurul loc din motor unde stă o cifră de decizie. Restul codului le ia de aici
după nume, iar pre-înregistrarea oracolului le copiază de aici pe toate.

Se fixează de mână, înainte de orice rulare, și nu se învață pe corpus
(contracts/PROTOCOL.md §3.4). Fiecare prag are în comentariu sursa și tipul:

- sursă: cifra vine dintr-o sursă publică;
- sursă + experiment: sursa dă ideea, cifra vine dintr-un experiment propriu,
  pre-înregistrat în edr-server/measurements/;
- judecată: n-a fost găsită nicio sursă pentru cifră; e fixată dinainte,
  declarată ca atare, iar oracolele de robustețe o pun la încercare.

Comparațiile cu valori trunchiate din vector (entropia în miimi de bit,
densitatea în zecimi de mie) se scriu cu ≥: pe o valoare trunchiată, „≥ prag”
e exact, „> prag” nu (pdp/schema.py).
"""

from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import FrozenSet, Mapping, Tuple


class Klass(Enum):
    """Clasa unui indicator: hotărăște ponderea lui."""

    BEHAVIOR = "comportament"      # fișierul face ceva dăunător
    CONCEALMENT = "ascundere"      # fișierul își ascunde conținutul sau natura
    ANOMALY = "anomalie"           # ceva neobișnuit, frecvent și la benigne
    TRUST = "încredere"            # semnătură încorporată validă


# Principiul: un semn singur nu ajunge, două semne puternice independente da
# (5 + 5 = θ). Anomaliile doar completează: un semn puternic și două anomalii
# fac 9, sub prag. Semnătura validă scade scorul, dar nu poate anula o
# potrivire YARA (vezi EngineParams).
CLASS_WEIGHTS: Mapping[Klass, int] = {
    Klass.BEHAVIOR: 5,
    Klass.CONCEALMENT: 5,
    Klass.ANOMALY: 2,
    Klass.TRUST: -4,
}


@dataclass(frozen=True)
class EngineParams:
    """Pragul θ și ponderea grupului yara, care merg împreună.

    O potrivire YARA trebuie să decidă singură, și pe un fișier semnat valid:
    există malware semnat cu certificate furate. Deci ponderea YARA e cel puțin
    θ plus valoarea absolută a ponderii de încredere. Un fișier are cel mult un
    indicator de încredere aprins, fiindcă fiecare aparține altei familii.
    """

    name: str
    theta: int
    yara_weight: int

    def __post_init__(self) -> None:
        minimum = self.theta - CLASS_WEIGHTS[Klass.TRUST]

        if self.yara_weight < minimum:
            raise ValueError(
                f"{self.name}: ponderea YARA {self.yara_weight} e sub θ + "
                f"{-CLASS_WEIGHTS[Klass.TRUST]} = {minimum}; o potrivire YARA pe "
                f"un fișier semnat valid n-ar mai ieși malițioasă."
            )


# Oracolul: verdictul aceluiași motor pe fișierul întreg (PROTOCOL §3.6).
ORACLE = EngineParams("oracol", theta=10, yara_weight=15)

# Robustețea: același motor, alt prag, ca măsură de context. Răspunde la
# întrebarea „rezultatul depinde de pragul ales?”. Nu înlocuiesc oracolul.
ROBUSTNESS_LOW = EngineParams("robustete-theta-5", theta=5, yara_weight=10)     # un semn ajunge
ROBUSTNESS_HIGH = EngineParams("robustete-theta-15", theta=15, yara_weight=20)  # trei semne

PARAMETER_SETS: Tuple[EngineParams, ...] = (ORACLE, ROBUSTNESS_LOW, ROBUSTNESS_HIGH)


# Relaxarea α a marginii de sus (PROTOCOL §4.2). Fracții exacte: marginile pot
# ieși fracționare (0,75 × 15 = 11,25), iar comparația cu θ trebuie să fie
# exactă chiar la prag.
STRICT_ALPHA = Fraction(1)
ALPHA_GRID: Tuple[Fraction, ...] = (
    Fraction(1), Fraction(3, 4), Fraction(1, 2), Fraction(1, 4), Fraction(0),
)


# --- Pragurile indicatorilor -------------------------------------------------

# pe_entropie_sectiune: section_entropy_max ≥ prag, în miimi de bit pe octet.
# Doar maximul pe secțiune; secțiunile sub 256 B sunt deja excluse în pdp/pe.py.
# Sursă + experiment: pragul pe secțiuni din Mantovani et al., NDSS 2020, și
# Ugarte-Pedrero et al., IEEE S&P 2015; cifra aleasă după regula pre-înregistrată
# în measurements/calibrare-entropie.md, rezultatele în
# measurements/calibrare-entropie-rezultate.md.
SECTION_ENTROPY_MIN = 7000

# pe_importuri_minime: mai puțin de atâtea funcții importate, printre ele
# încărcarea dinamică. Judecată; ideea vine din ATT&CK T1027.007.
IMPORT_COUNT_BELOW = 10

# script_codare: cel puțin atâtea coduri de caractere ([char], Chr(, ChrW(,
# argumentele lui String.fromCharCode). Judecată; ideea din Bohannon și Holmes,
# Revoke-Obfuscation, Black Hat USA 2017.
CHAR_CODES_MIN = 10

# script_ofuscare: caracterele de evadare (` în PowerShell, ^ în bat/cmd) sunt
# cel puțin 2% din caracterele care nu-s spații, în zecimi de mie. Judecată;
# ideea din Bohannon și Holmes, 2017.
ESCAPE_DENSITY_MIN = 200

# script_ofuscare: sau cea mai lungă linie are peste atâtea caractere. Lungimea
# e întreagă, fără trunchiere. Judecată; ideea din Bohannon și Holmes, 2017.
LONGEST_LINE_LIMIT = 4096

# lnk_argumente_umplute: cel puțin atâtea caractere albe consecutive în
# argumente. Sursă: CVE-2025-9491 (ZDI-CAN-25373, Trend Micro, martie 2025) și
# regula Splunk „LNK Exploit Process Launch With Padding”, care folosește 50.
WHITESPACE_RUN_MIN = 50

# html_blob_codat: cel puțin atâtea caractere base64 neîntrerupte, fără URI-urile
# de imagine și de font (excluse în pdp/html.py). Judecată; ideea din ATT&CK
# T1027.006.
BASE64_RUN_MIN = 8192

# msi_actiune_executabila: tipurile de bază (tipul & 0x3F) ale acțiunilor
# personalizate care rulează un executabil sau un script, după documentația
# Microsoft „Custom Action Types” (ATT&CK T1218.007). Toate locurile din care
# poate veni codul, ca indicatorul să nu se ocolească schimbând doar tipul:
#   EXE: 2 din tabela Binary · 18 dintr-un fișier instalat · 34 cu director de
#        lucru · 50 din valoarea unei proprietăți;
#   JScript, VBScript: 5, 6 din Binary · 21, 22 dintr-un fișier instalat ·
#        37, 38 scrise în tabelă · 53, 54 din valoarea unei proprietăți.
# Fără tipurile DLL (1 din Binary, 17 dintr-un fișier instalat), folosite curent
# de instalatoarele obișnuite: judecată.
MSI_EXECUTABLE_ACTION_TYPES: FrozenSet[int] = frozenset(
    {2, 18, 34, 50, 5, 6, 21, 22, 37, 38, 53, 54}
)


# --- Scanarea YARA -----------------------------------------------------------

# Limita de timp a unei scanări, în secunde. Judecată: de zece ori cel mai lung
# timp măsurat, rotunjit în sus la trei minute. Măsurat cu yara-python 4.5.4 și
# regulile cu licență din YARA Forge core 20260830, pe fișiere din afara
# corpusului: 16,9 s pe 900 MiB de programe lipite, pe mașina mai lentă (VM-ul
# serverului). Largă intenționat: expirarea depinde de viteza mașinii, deci
# trebuie să fie rară, iar când apare nu devine niciodată un verdict.
YARA_TIMEOUT_SECONDS = 180
