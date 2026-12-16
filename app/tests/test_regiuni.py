"""
Regiunile T2: unde stă fiecare în fișier și cât din ea încape în plafon.

Fișierele sunt construite aici sau vin din fixture-urile pdp ale agentului;
niciunul nu e din corpus. Ce ar strica o greșeală, fără să se vadă:

    1. octeți luați din alt loc decât spune contractul: testul de putere ar
       judeca altă treaptă decât cea proiectată;
    2. mai mulți octeți decât plafonul: T2 ar părea și mai puternic, și mai scump;
    3. o structură stricată care oprește măsurătoarea sau trimite un loc din
       afara fișierului.
"""

import io
import random
import struct
import zipfile
from types import SimpleNamespace

import olefile
import pytest

from app.analysis.reconstruction import reconstruct
from app.tests.test_analysis_whole_file import fixtures    # noqa: F401  (fixture pytest)
from measurements import regiuni
from measurements.regiuni import BUDGET_BYTES, resolve, share

IMPORT, RESOURCE, SECURITY = 1, 2, 4


def joined(regions):
    """nume → octeții regiunii, cu bucățile puse cap la cap."""
    found = {}
    for region in regions:
        found[region.name] = found.get(region.name, b"") + region.content
    return found


def make_pe(sections, entry_point=0, directories=None, tail=b"", headers_size=0x400, directory_count=16):
    """Un PE32 cu secțiunile date ca (adresă în memorie, mărime în memorie, conținut)."""
    directories = directories or {}
    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0, 0, 0, 0, entry_point, 0x1000, 0x2000, 0x400000, 0x1000, 0x200,
        6, 0, 0, 0, 6, 0, 0, 0x100000, headers_size, 0, 2, 0, 0, 0, 0, 0, 0, directory_count,
    ) + b"".join(struct.pack("<II", *directories.get(index, (0, 0))) for index in range(directory_count))

    table, body, position = b"", b"", 0x400
    for address, memory, content in sections:
        table += struct.pack(
            "<8sIIIIIIHHI", b".sect", memory, address, len(content), position, 0, 0, 0, 0, 0x60000020,
        )
        body += content
        position += len(content)

    start = (
        b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0"
        + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, len(optional), 0x102)
        + optional + table
    )
    return start.ljust(0x400, b"\xAA") + body + tail


# --- Împărțirea plafonului ------------------------------------------------------

@pytest.mark.parametrize("lengths, budget, expected", [
    ([], 100, []),
    ([10, 20], 100, [10, 20]),                      # încap toate
    ([1000, 1000], 100, [50, 50]),                  # niciuna nu încape
    ([10, 1000, 1000], 100, [10, 45, 45]),          # restul trece la celelalte
    ([10, 40, 1000], 100, [10, 40, 50]),            # cota crește de două ori
    ([0, 1000], 100, [0, 100]),                     # una care lipsește nu consumă
    ([1000, 1000, 1000], 100, [33, 33, 33]),        # restul împărțirii nu se folosește
    ([50, 1000], 100, [50, 50]),                    # exact cât cota intră întreagă
    ([5, 5, 5], 2, [0, 0, 0]),                      # plafon mai mic decât numărul lor
])
def test_the_budget_is_shared_equally(lengths, budget, expected):
    assert share(lengths, budget) == expected


def test_sharing_never_favours_a_region():
    generator = random.Random(20261216)

    for _ in range(2000):
        lengths = [generator.choice([0, generator.randrange(1, 300)]) for _ in range(generator.randrange(1, 7))]
        budget = generator.randrange(1, 600)
        granted = share(lengths, budget)
        cut = [size for size, length in zip(granted, lengths) if size < length]

        assert all(size <= length for size, length in zip(granted, lengths))
        assert sum(granted) <= budget
        if cut:
            # Cele tăiate primesc la fel, nimeni nu primește mai mult decât ele,
            # iar nefolosit rămâne doar restul împărțirii.
            assert set(cut) == {max(granted)}
            assert budget - sum(granted) < len(cut)


# --- PE ---------------------------------------------------------------------------

CODE = b"C" * 0x300 + b"entry" + b"c" * 0x0FB
DATA = b"D" * 0x100 + b"imports" + b"d" * 0x0F9 + b"resources" + b"r" * 0x1F7


def test_each_pe_region_starts_where_the_contract_says():
    certificate = b"certificat" * 10
    overlay = b"overlay" * 10
    end_of_sections = 0x400 + len(CODE) + len(DATA)
    data = make_pe(
        [(0x1000, 0x1000, CODE), (0x2000, 0x1000, DATA)],
        entry_point=0x1300,
        directories={
            IMPORT: (0x2100, 40),
            RESOURCE: (0x2200, 16),
            SECURITY: (end_of_sections + len(overlay), len(certificate)),
        },
        tail=overlay + certificate,
    )

    regions = resolve(data, "exe")

    assert [(region.name, region.content) for region in regions] == [
        ("headers", data[:0x400]),
        ("imports", DATA[0x100:]),
        ("resources", DATA[0x200:]),
        ("entry_head", CODE[0x300:]),
        ("overlay_head", overlay),
        ("certificate", certificate),
    ]
    assert all(data[r.offset:r.offset + len(r.content)] == r.content for r in regions)


def test_without_a_certificate_the_overlay_reaches_the_end_of_the_file():
    data = make_pe([(0x1000, 0x1000, CODE)], tail=b"overlay")

    assert joined(resolve(data, "exe")) == {"headers": data[:0x400], "overlay_head": b"overlay"}


@pytest.mark.parametrize("certificate, expected", [
    ((0x800 + 3, 0), b"overlay"),       # fără mărime: nu e un certificat
    ((0x500, 16), b"overlay"),          # în mijlocul unei secțiuni: nu mărginește nimic
    ((0x800 + 3, 4), b"ove"),
])
def test_the_overlay_stops_only_at_a_certificate_behind_it(certificate, expected):
    data = make_pe([(0x1000, 0x1000, CODE)], directories={SECURITY: certificate}, tail=b"overlay")

    assert joined(resolve(data, "exe"))["overlay_head"] == expected


def test_a_section_without_a_memory_size_uses_the_one_on_disk():
    data = make_pe([(0x1000, 0, CODE)], entry_point=0x1300)

    assert joined(resolve(data, "exe"))["entry_head"] == CODE[0x300:]


def test_an_address_past_the_memory_size_is_not_in_the_section():
    # Octeții sunt pe disc, dar Windows nu îi încarcă la adresa aceea.
    data = make_pe([(0x1000, 0x200, CODE)], entry_point=0x1300)

    assert [region.name for region in resolve(data, "exe")] == ["headers"]


def test_a_section_without_bytes_on_disk_does_not_move_the_overlay():
    data = make_pe([(0x1000, 0x1000, CODE), (0x2000, 0x1000, b"")], tail=b"overlay")
    # A doua secțiune spune că stă după overlay, dar nu are niciun octet acolo.
    position = data.rindex(struct.pack("<I", 0x800), 0, 0x400)
    data = data[:position] + struct.pack("<I", 0x804) + data[position + 4:]

    assert joined(resolve(data, "exe"))["overlay_head"] == b"overlay"


def test_address_zero_means_missing_even_if_a_section_starts_there():
    data = make_pe([(0, 0x1000, CODE)])

    assert [region.name for region in resolve(data, "exe")] == ["headers"]


def test_a_pe_may_have_fewer_directories():
    data = make_pe([(0x1000, 0x1000, CODE)], entry_point=0x1300, directory_count=1)

    assert joined(resolve(data, "exe")) == {"headers": data[:0x400], "entry_head": CODE[0x300:]}


def test_long_pe_regions_are_cut_from_their_start():
    code = bytes(range(256)) * 1024
    data = make_pe([(0x1000, len(code), code)], entry_point=0x1010, tail=b"O" * 300_000)

    found = joined(resolve(data, "exe"))

    quota = (BUDGET_BYTES - 0x400) // 2
    assert found["headers"] == data[:0x400]
    assert found["entry_head"] == code[0x10:0x10 + quota]
    assert found["overlay_head"] == b"O" * quota


@pytest.mark.parametrize("directories, entry_point", [
    ({}, 0),                                                        # nu le are
    ({IMPORT: (0x9000, 40), RESOURCE: (0x9000, 40)}, 0x9000),       # în afara secțiunilor
    ({IMPORT: (0x1500, 40), RESOURCE: (0x1FFF, 40)}, 0x1400),       # doar în memorie, nu pe disc
    ({SECURITY: (0xFFFFFFF0, 0xFFFFFFF0)}, 0),                      # certificat în afara fișierului
    ({SECURITY: (0x500, 0)}, 0),                                    # certificat de mărime zero
    ({SECURITY: (0, 0x500)}, 0),                                    # certificat fără loc
])
def test_a_region_that_is_not_in_the_file_is_empty(directories, entry_point):
    data = make_pe([(0x1000, 0x1000, CODE)], entry_point=entry_point, directories=directories)

    assert [region.name for region in resolve(data, "exe")] == ["headers"]


def test_headers_larger_than_the_file_stop_at_its_end():
    data = make_pe([], headers_size=0xFFFFFFFF)

    assert joined(resolve(data, "exe")) == {"headers": data}


def test_an_unreadable_pe_gives_its_two_ends():
    # Semnăturile sunt la locul lor, dar fișierul se termină înaintea antetelor.
    data = b"MZ" + bytes(0x3A) + struct.pack("<I", 100_000)
    data = data.ljust(100_000, b"x") + b"PE\0\0" + b"\x01" * 10

    assert joined(resolve(data, "exe")) == {"head": data[:32768], "tail": data[-32768:]}


# --- Arhivele ---------------------------------------------------------------------

def make_zip(names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, b"text " * 200)
    return buffer.getvalue()


def test_an_archive_gives_its_start_and_its_central_directory():
    data = make_zip(["a.txt", "b.txt", "c.txt"])
    directory = data.index(b"PK\x01\x02")

    regions = resolve(data, "zip")

    assert [(r.name, r.offset, r.content) for r in regions] == [
        ("headers", 0, data[:512]),
        ("central_directory", directory, data[directory:]),
    ]


def test_a_broken_archive_gives_its_two_ends():
    data = make_zip(["a.txt"])[:-30] + b"z" * 100_000

    assert joined(resolve(data, "zip")) == {"head": data[:32768], "tail": data[-32768:]}


# --- msi --------------------------------------------------------------------------

def test_an_msi_gives_the_bytes_olefile_reads(fixtures):    # noqa: F811
    data, _ = fixtures["custom_actions.msi"]
    found = joined(resolve(data, "msi"))

    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        stream = next(
            ole.openstream(path).read() for path in ole.listdir()
            if regiuni.decode_stream_name(path[0]) == regiuni.TABLE_PREFIX + "CustomAction"
        )
        directory = ole._open(ole.first_dir_sector, force_FAT=True).read()

    assert found["headers"] == data[:512]
    assert found["custom_actions"] == stream != b""
    assert found["ole_directory"] == directory != b""


def test_a_fragmented_stream_is_sent_in_the_order_of_the_stream():
    fat = [1, regiuni.END_OF_CHAIN, 3, 0]       # fluxul care începe la 2: 2, 3, 0, 1
    ole = SimpleNamespace(sectorsize=512, fat=fat)

    assert regiuni._sectors(ole, 2) == ((1536, 2560), (512, 1536))


def test_a_large_stream_is_read_from_its_own_sectors():
    entry = SimpleNamespace(size=700, isectStart=2)
    ole = SimpleNamespace(
        sectorsize=512, minisectorcutoff=600, fat=[regiuni.END_OF_CHAIN, regiuni.END_OF_CHAIN, 0],
        direntries=[entry], _find=lambda _path: 0,
        listdir=lambda **_: [[regiuni.TABLE_PREFIX + "CustomAction"]],
    )

    # 700 de octeți: sectorul 2 întreg și 188 din sectorul 0.
    assert regiuni._custom_actions(ole) == ((1536, 2048), (512, 700))


@pytest.mark.parametrize("small_sector, expected", [
    (8, ((512, 576),)),     # al nouălea sector mic: începutul sectorului 0
    (0, ()),                # chiar în sectorul care lipsește
])
def test_a_missing_sector_does_not_move_the_ones_after_it(monkeypatch, small_sector, expected):
    # Fluxul rădăcinii stă în sectoarele 9, 0 și 1, dar fișierul se termină după 1.
    data = bytes(512) + b"0" * 512 + b"1" * 512
    end = regiuni.END_OF_CHAIN
    entry = SimpleNamespace(size=64, isectStart=small_sector)
    ole = SimpleNamespace(
        sectorsize=512, minisectorsize=64, minisectorcutoff=4096, loadminifat=lambda: None,
        fat=[1, end, end, end, end, end, end, end, end, 0], minifat=[end] * 24,
        root=SimpleNamespace(isectStart=9), direntries=[entry], _find=lambda _path: 0,
        listdir=lambda **_: [[regiuni.TABLE_PREFIX + "CustomAction"]],
        first_dir_sector=1, close=lambda: None,
    )
    monkeypatch.setattr(regiuni, "open_ole", lambda _data: ole)

    assert [place.spans for place in regiuni._msi_places(data)] == [((0, 512),), ((1024, 1536),), expected]


def test_what_a_truncated_msi_lost_takes_no_share(fixtures):    # noqa: F811
    # Directorul începe la 8192, iar fluxul tabelei e mult după tăietură.
    data = fixtures["custom_actions.msi"][0][:8192 + 384]

    assert [(r.name, r.offset, len(r.content)) for r in resolve(data, "msi", 800)] == [
        ("headers", 0, 416), ("ole_directory", 8192, 384),
    ]


def test_the_end_of_a_region_in_pieces_keeps_the_order():
    place = regiuni._Place("tail", ((0, 10), (20, 30)), keep_end=True)

    assert regiuni._cut(place, 15) == [(5, 10), (20, 30)]


def test_a_small_stream_is_found_inside_a_fragmented_container():
    container = ((1000, 1100), (5000, 5100))

    assert regiuni._inside(container, 64, 64) == [(1064, 1100), (5000, 5028)]
    assert regiuni._inside(container, 128, 64) == [(5028, 5092)]
    assert regiuni._inside(container, 500, 64) == []


@pytest.mark.parametrize("fat", [
    [1, 0],             # cerc
    [7],                # în afara tabelei
    [0xFFFFFFFF],       # sector liber
    [],                 # tabelă goală
])
def test_a_broken_chain_is_refused(fat):
    with pytest.raises(ValueError, match="lanț"):
        regiuni._chain(fat, 0)


def test_an_msi_with_a_broken_chain_gives_its_two_ends(fixtures, monkeypatch):    # noqa: F811
    data, _ = fixtures["custom_actions.msi"]

    def broken(*_arguments):
        raise ValueError("lanț de sectoare stricat")

    monkeypatch.setattr(regiuni, "_chain", broken)

    assert joined(resolve(data, "msi")) == {"head": data[:32768], "tail": data[-32768:]}


# --- Restul fișierelor ------------------------------------------------------------

@pytest.mark.parametrize("extension", ["ps1", "html", "bin", ""])
def test_other_files_give_their_two_ends(extension):
    data = b"a" * 50_000 + b"b" * 50_000

    regions = resolve(data, extension)

    assert [(r.name, r.offset, len(r.content)) for r in regions] == [
        ("head", 0, 32768), ("tail", 100_000 - 32768, 32768),
    ]


def test_an_empty_file_has_no_regions():
    assert resolve(b"", "txt") == ()


# --- Pe toate fixture-urile -------------------------------------------------------

@pytest.mark.parametrize("budget", [1, 100, 16 * 1024, BUDGET_BYTES])
def test_regions_fit_the_budget_and_rebuild_the_file(fixtures, budget):    # noqa: F811
    for name, (data, _) in fixtures.items():
        regions = resolve(data, name.rpartition(".")[2], budget)

        assert sum(len(region.content) for region in regions) <= budget, name
        assert all(region.content for region in regions), name
        # reconstruct refuză regiunile din afara fișierului și pe cele care se contrazic.
        partial = reconstruct(len(data), [(region.offset, region.content) for region in regions])
        for region in regions:
            end = region.offset + len(region.content)
            assert partial.covers(region.offset, end) and data[region.offset:end] == region.content, name


def test_damaged_files_never_stop_the_measurement(fixtures):    # noqa: F811
    generator = random.Random(20261216)

    for name, (data, _) in fixtures.items():
        for _ in range(60):
            damaged = bytearray(data[:generator.randrange(1, len(data) + 1)])
            for _ in range(generator.randrange(1, 12)):
                damaged[generator.randrange(min(len(damaged), 1024))] = generator.randrange(256)

            content = bytes(damaged)
            regions = resolve(content, name.rpartition(".")[2])
            assert sum(len(region.content) for region in regions) <= BUDGET_BYTES
            reconstruct(len(content), [(region.offset, region.content) for region in regions])


# --- Intrări greșite ----------------------------------------------------------------

@pytest.mark.parametrize("foreign", [None, 5, "text", bytearray(b"x"), memoryview(b"x")])
def test_content_that_is_not_bytes_is_refused(foreign):
    with pytest.raises(TypeError, match="data"):
        resolve(foreign, "exe")


@pytest.mark.parametrize("foreign", [None, 5, b"exe"])
def test_an_extension_that_is_not_text_is_refused(foreign):
    with pytest.raises(TypeError, match="extension"):
        resolve(b"x", foreign)


@pytest.mark.parametrize("budget, error", [
    (None, TypeError), (True, TypeError), (64.0, TypeError), ("64", TypeError), (0, ValueError), (-1, ValueError),
])
def test_a_budget_must_limit_something(budget, error):
    with pytest.raises(error, match="budget"):
        resolve(b"x", "exe", budget)
