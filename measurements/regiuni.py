"""
Regiunile T2 ale unui fișier, tăiate pe gazdă.
==============================================

La T2 agentul trimite câteva regiuni, cerute după nume (contracts/PROTOCOL.md
§2.3). Modulul spune unde stă fiecare în fișier și cât din ea încape în plafon.
Nu judecă nimic: regiunile merg mai departe la reconstruct și scan_regions, din
app/analysis.

De ce stă aici și nu în pdp/: testul de putere (PROTOCOL §2.4) hotărăște întâi
dacă T2 rămâne pe scară. Codul din pdp/ intră în amprenta motorului, deci o
schimbare acolo ar cere o versiune nouă și un oracol nou, pentru o treaptă care
poate nu rămâne.

Cum se taie
-----------
    1. familia se recunoaște ca la T1, cu pdp.family.recognize;
    2. fiecare regiune a familiei își spune locul, ca bucăți [început, sfârșit);
       una care lipsește n-are nicio bucată;
    3. plafonul se împarte egal: regiunile mai scurte decât cota intră întregi,
       iar ce nu folosesc trece la celelalte;
    4. din cele mai lungi rămâne începutul; din tail rămâne sfârșitul.

Două regiuni se pot suprapune, de exemplu importurile și codul unui PE cu o
singură secțiune. Octeții comuni se trimit de două ori și se numără de două ori,
fiindcă protocolul trimite fiecare regiune cu numele ei.
"""

import io
import zipfile
from dataclasses import dataclass
from typing import Any, List, Optional, Sequence, Tuple

import pefile

from pdp.family import open_ole, recognize
from pdp.msi import TABLE_PREFIX, decode_stream_name
from pdp.schema import Family

# Plafonul unei cereri și începutul trimis la msi și arhive (PROTOCOL §2.3).
BUDGET_BYTES = 64 * 1024
CONTAINER_HEADER_BYTES = 512

# Sfârșitul unui lanț de sectoare într-un container OLE (MS-CFB §2.1).
END_OF_CHAIN = 0xFFFFFFFE

Span = Tuple[int, int]      # [început, sfârșit) în fișier


@dataclass(frozen=True)
class Region:
    """O bucată de trimis. Un flux OLE fragmentat dă mai multe, cu același nume."""

    name: str
    offset: int
    content: bytes


@dataclass(frozen=True)
class _Place:
    """O regiune înainte de tăiere, întreagă."""

    name: str
    spans: Tuple[Span, ...]
    keep_end: bool = False

    @property
    def length(self) -> int:
        return sum(end - start for start, end in self.spans)


class _Unreadable(Exception):
    """Structura nu se poate citi: se trimit head și tail."""


def resolve(data: bytes, extension: str, budget: int = BUDGET_BYTES) -> Tuple[Region, ...]:
    """Regiunile unui fișier, în ordinea din contract, cel mult budget octeți.

    extension e cea de pe endpoint: scripturile și html se recunosc după ea.
    """
    # bytes(5) ar fi cinci zerouri, adică regiunile unui fișier inexistent.
    if not isinstance(data, bytes):
        raise TypeError(f"data trebuie să fie bytes, nu {type(data).__name__}.")

    if not isinstance(extension, str):
        raise TypeError(f"extension trebuie să fie str, nu {type(extension).__name__}.")

    # bool e subclasă a lui int: True ar trece drept un plafon de un octet.
    if type(budget) is not int:
        raise TypeError(f"budget trebuie să fie int, nu {type(budget).__name__}.")

    if budget <= 0:
        raise ValueError(f"budget trebuie să fie pozitiv, nu {budget}.")

    places = _places(data, extension)
    quotas = share([place.length for place in places], budget)

    return tuple(
        Region(place.name, start, data[start:end])
        for place, quota in zip(places, quotas)
        for start, end in _cut(place, quota)
    )


def share(lengths: Sequence[int], budget: int) -> List[int]:
    """Cât primește fiecare regiune din plafon, împărțit egal.

    Cele care încap în cotă intră întregi, iar cota se recalculează pe ce a
    rămas, până când toate cele rămase sunt mai lungi decât ea.
    """
    granted = [0] * len(lengths)
    waiting = list(range(len(lengths)))
    left = budget

    while waiting:
        quota = left // len(waiting)
        fitting = [index for index in waiting if lengths[index] <= quota]

        if not fitting:
            for index in waiting:
                granted[index] = quota
            break

        for index in fitting:
            granted[index] = lengths[index]
            left -= lengths[index]
        waiting = [index for index in waiting if lengths[index] > quota]

    return granted


def _cut(place: _Place, quota: int) -> List[Span]:
    """Bucățile care încap în cotă, de la începutul regiunii sau de la sfârșit."""
    kept: List[Span] = []
    spans = reversed(place.spans) if place.keep_end else iter(place.spans)

    for start, end in spans:
        if quota <= 0:
            break
        taken = min(quota, end - start)
        kept.append((end - taken, end) if place.keep_end else (start, start + taken))
        quota -= taken

    return kept[::-1] if place.keep_end else kept


# --- Locul fiecărei regiuni -----------------------------------------------------

def _places(data: bytes, extension: str) -> List[_Place]:
    family, _ = recognize(data, extension)
    resolver = {
        Family.PE: _pe_places,
        Family.MSI: _msi_places,
        Family.ARCHIVE: _archive_places,
    }.get(family)

    if resolver is not None:
        try:
            return resolver(data)
        except _Unreadable:
            pass

    whole = _clipped(data, 0, len(data))
    return [_Place("head", whole), _Place("tail", whole, keep_end=True)]


def _clipped(data: bytes, start: int, end: int) -> Tuple[Span, ...]:
    """Intervalul, tăiat la fișier; gol dacă nu rămâne niciun octet.

    Pozițiile vin din anteturi, deci pot arăta oriunde.
    """
    end = min(end, len(data))
    return ((start, end),) if start < end else ()


def _pe_places(data: bytes) -> List[_Place]:
    try:
        pe = pefile.PE(data=data, fast_load=True)
        # Câmpurile structurilor se creează la rulare, deci tipurile lor nu se știu.
        optional: Any = pe.OPTIONAL_HEADER
        sections: List[Any] = list(pe.sections)
        headers_end = optional.SizeOfHeaders
        entry_point = optional.AddressOfEntryPoint
        imports, _ = _directory(optional, "IMAGE_DIRECTORY_ENTRY_IMPORT")
        resources, _ = _directory(optional, "IMAGE_DIRECTORY_ENTRY_RESOURCE")
        # La tabela de certificate, adresa e un offset în fișier, nu un RVA.
        certificate, certificate_size = _directory(optional, "IMAGE_DIRECTORY_ENTRY_SECURITY")
    except Exception as error:
        # Orice eșec al lui pefile, ca în pdp/pe.py.
        raise _Unreadable(f"pefile: {error!r}") from error

    def to_section_end(rva: int) -> Tuple[Span, ...]:
        """De la adresa dată până la sfârșitul secțiunii ei, pe disc. Gol pentru
        adresa 0, care înseamnă „lipsește", și pentru una aflată doar în memorie."""
        if not rva:
            return ()
        for section in sections:
            inside = rva - section.VirtualAddress
            if 0 <= inside < (section.Misc_VirtualSize or section.SizeOfRawData):
                return _clipped(
                    data,
                    section.PointerToRawData + inside,
                    section.PointerToRawData + section.SizeOfRawData,
                )
        return ()

    overlay = max([headers_end] + [
        section.PointerToRawData + section.SizeOfRawData
        for section in sections if section.SizeOfRawData
    ])
    has_certificate = certificate > 0 and certificate_size > 0
    overlay_end = certificate if has_certificate and certificate >= overlay else len(data)

    return [
        _Place("headers", _clipped(data, 0, headers_end)),
        _Place("imports", to_section_end(imports)),
        _Place("resources", to_section_end(resources)),
        _Place("entry_head", to_section_end(entry_point)),
        _Place("overlay_head", _clipped(data, overlay, overlay_end)),
        _Place("certificate", _clipped(data, certificate, certificate + certificate_size)
               if has_certificate else ()),
    ]


def _directory(optional: Any, name: str) -> Tuple[int, int]:
    """Adresa și mărimea unui director de date; (0, 0) dacă antetul nu-l are."""
    index = pefile.DIRECTORY_ENTRY[name]
    directories = optional.DATA_DIRECTORY
    if index >= len(directories):
        return 0, 0
    return directories[index].VirtualAddress, directories[index].Size


def _msi_places(data: bytes) -> List[_Place]:
    try:
        ole: Any = open_ole(data)
    except Exception as error:
        raise _Unreadable(f"olefile: {error!r}") from error

    try:
        directory = _sectors(ole, ole.first_dir_sector)
        actions = _custom_actions(ole)
    except Exception as error:
        raise _Unreadable(f"olefile: {error!r}") from error
    finally:
        ole.close()

    return [
        _Place("headers", _clipped(data, 0, CONTAINER_HEADER_BYTES)),
        _Place("ole_directory", _in_file(data, directory)),
        _Place("custom_actions", _in_file(data, actions)),
    ]


def _custom_actions(ole: Any) -> Tuple[Span, ...]:
    """Unde stă fluxul tabelei CustomAction; gol dacă baza n-o are."""
    wanted = TABLE_PREFIX + "CustomAction"
    entry = next((
        ole.direntries[ole._find(path)]
        for path in ole.listdir(streams=True, storages=False)
        if len(path) == 1 and decode_stream_name(path[0]) == wanted
    ), None)

    if entry is None or not entry.size:
        return ()

    if entry.size >= ole.minisectorcutoff:
        return _first_bytes(_sectors(ole, entry.isectStart), entry.size)

    # Un flux mic stă în sectoare mici, care sunt bucăți din fluxul rădăcinii.
    ole.loadminifat()
    container = _sectors(ole, ole.root.isectStart)
    size = ole.minisectorsize
    pieces: List[Span] = []
    for sector in _chain(ole.minifat, entry.isectStart):
        pieces.extend(_inside(container, sector * size, size))

    return _first_bytes(_joined(pieces), entry.size)


def _chain(table: Sequence[int], sector: int) -> List[int]:
    """Sectoarele unui flux, în ordine. Un lanț rupt sau în cerc se refuză."""
    chain: List[int] = []
    seen = set()

    while sector != END_OF_CHAIN:
        if sector in seen or not 0 <= sector < len(table):
            raise ValueError(f"lanț de sectoare stricat la {sector}")
        seen.add(sector)
        chain.append(sector)
        sector = table[sector]

    return chain


def _sectors(ole: Any, first: int) -> Tuple[Span, ...]:
    """Locul pe disc al unui lanț din FAT. Antetul ocupă cât un sector, deci
    sectorul 0 e al doilea din fișier.

    Bucățile nu se taie aici la fișier: într-unul trunchiat, un sector lipsă din
    mijloc ar muta pozițiile celor de după el.
    """
    size = ole.sectorsize
    return _joined([((sector + 1) * size, (sector + 2) * size) for sector in _chain(ole.fat, first)])


def _in_file(data: bytes, spans: Sequence[Span]) -> Tuple[Span, ...]:
    """Ce există din bucățile unui flux, la sfârșit, după ce li se știe locul."""
    return tuple(span for start, end in spans for span in _clipped(data, start, end))


def _inside(container: Sequence[Span], position: int, size: int) -> List[Span]:
    """Octeții [position, position + size) ai unui flux, ca bucăți din fișier."""
    found: List[Span] = []

    for start, end in container:
        length = end - start
        if position < length and size > 0:
            taken = min(size, length - position)
            found.append((start + position, start + position + taken))
            size -= taken
            position = 0
        else:
            position -= length

    return found


def _joined(spans: Sequence[Span]) -> Tuple[Span, ...]:
    """Lipește bucățile care se continuă una pe alta, fără să schimbe ordinea."""
    joined: List[Span] = []

    for start, end in spans:
        if joined and joined[-1][1] == start:
            joined[-1] = (joined[-1][0], end)
        else:
            joined.append((start, end))

    return tuple(joined)


def _first_bytes(spans: Sequence[Span], size: int) -> Tuple[Span, ...]:
    """Doar fluxul, fără ce rămâne neocupat în ultimul lui sector."""
    return tuple(_cut(_Place("", tuple(spans)), size))


def _archive_places(data: bytes) -> List[_Place]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            # Ține cont și de octeții puși înaintea arhivei.
            directory: Optional[int] = getattr(archive, "start_dir", None)
    except Exception as error:
        raise _Unreadable(f"zipfile: {error!r}") from error

    if directory is None:
        raise AssertionError("zipfile nu mai spune unde începe directorul central")

    return [
        _Place("headers", _clipped(data, 0, CONTAINER_HEADER_BYTES)),
        _Place("central_directory", _clipped(data, directory, len(data))),
    ]
