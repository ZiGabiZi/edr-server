"""
Reconstrucția rară: regiunile la locul lor, și ce s-a primit de fapt.

Dacă evidența octeților primiți ar greși în plus, o potrivire completată de
zerouri ar trece drept dovadă. Regiunile vin de la agent, deci cele imposibile
se refuză, nu se repară.
"""

import random

import pytest

from app.analysis.reconstruction import Reconstruction, reconstruct


def test_regions_sit_at_their_offsets_with_zeros_between():
    partial = reconstruct(12, [(8, b"XY"), (1, b"abc")])

    assert partial == Reconstruction(b"\0abc\0\0\0\0XY\0\0", ((1, 4), (8, 10)))


def test_without_regions_nothing_was_received():
    partial = reconstruct(4, [])

    assert partial == Reconstruction(bytes(4), ())
    assert not partial.covers(0, 1)


def test_an_empty_file_has_nothing_to_receive():
    assert reconstruct(0, []) == Reconstruction(b"", ())
    assert reconstruct(0, [(0, b"")]) == Reconstruction(b"", ())


def test_touching_regions_are_one():
    partial = reconstruct(8, [(0, b"ab"), (2, b"cd")])

    assert partial.received == ((0, 4),)
    assert partial.covers(1, 3)


@pytest.mark.parametrize("regions, received", [
    ([(0, b"abcd"), (2, b"cdef")], ((0, 6),)),
    ([(0, b"abcdef"), (2, b"cd")], ((0, 6),)),          # una în alta
    ([(0, b"abcdef"), (2, b"cd"), (5, b"fg")], ((0, 7),)),
    ([(2, b"cd"), (2, b"cdef"), (2, b"c")], ((2, 6),)),
])
def test_regions_that_agree_may_overlap(regions, received):
    partial = reconstruct(8, regions)

    assert partial.received == received
    assert all(partial.data[offset:offset + len(content)] == content for offset, content in regions)


@pytest.mark.parametrize("regions", [
    [(0, b"abcd"), (2, b"XXef")],
    [(0, b"abcdef"), (2, b"cX")],
    [(0, b"abcd"), (0, b"abcX")],
    [(0, b"ab"), (1, b"\0")],       # un zero primit e și el un octet al fișierului
])
def test_regions_that_disagree_are_refused(regions):
    with pytest.raises(ValueError, match="contrazice"):
        reconstruct(8, regions)


def test_a_received_zero_is_not_a_missing_byte():
    partial = reconstruct(4, [(0, b"\0\0")])

    assert partial.data == bytes(4)
    assert partial.covers(0, 2) and not partial.covers(0, 3)


def test_random_regions_are_counted_byte_by_byte():
    rng = random.Random(20261215)

    for _ in range(300):
        size = rng.randrange(1, 40)
        whole = rng.randbytes(size)
        regions = []
        for _ in range(rng.randrange(5)):
            offset = rng.randrange(size + 1)
            regions.append((offset, whole[offset:offset + rng.randrange(12)]))

        have = {index for offset, content in regions for index in range(offset, offset + len(content))}
        partial = reconstruct(size, regions)

        assert partial.data == bytes(whole[index] if index in have else 0 for index in range(size))
        for start in range(size):
            for end in range(start + 1, size + 1):
                assert partial.covers(start, end) == all(index in have for index in range(start, end))


# --- Intrări greșite ----------------------------------------------------------

@pytest.mark.parametrize("foreign", [None, "8", 8.0, True])
def test_size_and_offset_must_be_whole_numbers(foreign):
    with pytest.raises(TypeError, match="size"):
        reconstruct(foreign, [])
    with pytest.raises(TypeError, match="offset"):
        reconstruct(8, [(foreign, b"ab")])


@pytest.mark.parametrize("foreign", [None, "ab", bytearray(b"ab"), [97, 98], 2])
def test_the_bytes_of_a_region_must_be_bytes(foreign):
    with pytest.raises(TypeError, match="bytes"):
        reconstruct(8, [(0, foreign)])


def test_negative_numbers_are_refused():
    with pytest.raises(ValueError, match="size"):
        reconstruct(-1, [])
    with pytest.raises(ValueError, match="offset"):
        reconstruct(8, [(-2, b"ab")])


@pytest.mark.parametrize("offset, content", [(7, b"ab"), (8, b"a"), (9, b""), (2 ** 40, b"a")])
def test_a_region_outside_the_file_is_refused(offset, content):
    with pytest.raises(ValueError, match="iese din fișierul"):
        reconstruct(8, [(offset, content)])
