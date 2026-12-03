"""
Vectori T1 construiți în teste, fără fișiere și fără corpus.

Motorul primește un vector decodat; testele lui îl construiesc direct, câmp cu
câmp, prin aceeași schemă pe care o folosește pdp (encode, apoi decode strict).
Un câmp care nu e numit rămâne 0, adică „nimic de semnalat”.
"""

from typing import Mapping, Optional

from pdp.schema import (
    BLOCK_FIELDS,
    FLAG_UNREADABLE,
    GENERAL_FIELDS,
    Family,
    ScriptLanguage,
    T1Vector,
    decode_vector,
    encode_vector,
    zero_block,
)


def make_vector(
    family: Family,
    flags: int = 0,
    general: Optional[Mapping[str, int]] = None,
    **block: int,
) -> T1Vector:
    full_general = {field.name: 0 for field in GENERAL_FIELDS}
    full_general.update(general or {})

    full_block = zero_block(family)
    # Limbajul nu poate fi 0 (schema începe de la PS1), decât într-un bloc
    # necitibil, care e numai zerouri.
    if family is Family.SCRIPT and not flags & FLAG_UNREADABLE:
        full_block["language"] = ScriptLanguage.PS1
    unknown = set(block) - {field.name for field in BLOCK_FIELDS[family]}
    if unknown:
        raise KeyError(f"Câmpuri care nu sunt în blocul {family.name}: {sorted(unknown)}")
    full_block.update(block)

    return decode_vector(encode_vector(family, flags, full_general, full_block))
