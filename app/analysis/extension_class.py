"""
Clasa extensiei: singurul lucru pe care motorul îl citește din cale.
====================================================================

Aceiași octeți pot primi scoruri diferite sub extensii diferite, deci verdictul
e legat de conținut împreună cu clasa extensiei lui (contracts/PROTOCOL.md §3.7).
Clasele ies din listele lui pdp.family, aceleași pe care le folosește
extractorul: două extensii din aceeași clasă dau, pe orice conținut, același
vector T1.

Stă separat de whole_file.py ca să se poată calcula și fără yara-python: cheia
verdictului se caută înaintea oricărei scanări.
"""

from typing import Dict

from pdp.family import (
    ARCHIVE_EXTENSIONS,
    HTML_EXTENSIONS,
    LNK_EXTENSIONS,
    MSI_EXTENSIONS,
    OTHER_KNOWN_EXTENSIONS,
    PE_EXTENSIONS,
    SCRIPT_LANGUAGES,
    normalize_extension,
)

OTHER_KNOWN = "altă_extensie_cunoscută"
UNKNOWN = "necunoscută"

# Listele lui pdp nu se suprapun, cu o excepție: OTHER_KNOWN_EXTENSIONS conține
# și scripturile și html, deci se pune prima, iar clasele lor o înlocuiesc.
_CLASSES: Dict[str, str] = {
    **{extension: OTHER_KNOWN for extension in OTHER_KNOWN_EXTENSIONS},
    **{extension: "pe" for extension in PE_EXTENSIONS},
    **{extension: "msi" for extension in MSI_EXTENSIONS},
    **{extension: "lnk" for extension in LNK_EXTENSIONS},
    **{extension: "arhivă" for extension in ARCHIVE_EXTENSIONS},
    **{extension: "html" for extension in HTML_EXTENSIONS},
    **{extension: extension for extension in SCRIPT_LANGUAGES},
}


def extension_class(extension: str) -> str:
    """Clasa unei extensii, cu sau fără punct; șirul gol e „fără extensie”.

    None se refuză: ar putea însemna și „fără extensie”, și „n-am aflat-o”, iar
    a doua ar da tăcut alt verdict. La fel un nume sau o cale: tokens.ps1 luat
    drept extensie ar fi necunoscut, iar scriptul n-ar mai fi citit ca script.
    Extensia dintr-o cale o scoate pdp.extension_from_path.
    """
    if not isinstance(extension, str):
        raise TypeError(f"Extensia trebuie să fie str, nu {type(extension).__name__}.")

    normalized = normalize_extension(extension)
    if any(separator in normalized for separator in "./\\"):
        raise ValueError(f"{extension!r} e un nume sau o cale, nu o extensie.")

    return _CLASSES.get(normalized, UNKNOWN)
