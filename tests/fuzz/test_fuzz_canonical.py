"""Fuzz: canonical CBOR decode/encode and CID derivation (``core/canonical.py``)."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.core import canonical

pytestmark = pytest.mark.fuzz

SEEDS = [canonical.encode(v) for v in (
    None, True, False, 0, 23, 24, 255, 256, 65535, 65536, 2**32, 2**64 - 1, -1, -24, -25, -(2**64),
    b"", b"\x00" * 24, "", "é€🜍" * 4, [], [[]], {}, {"a": 1, 2: b"x", b"k": [None]},
    {"kind": "knit", "from": "02" + "ab" * 32, "amount": 10, "nested": {"x": [1, 2, {"y": "z"}]}},
)]


@given(fz.canon_values)
def test_value_round_trips(value):
    fz.check_canonical_value(value)


@given(fz.junk_objects)
def test_encode_rejects_only_with_canonical_error(obj):
    fz.check_encode_junk(obj)


@given(st.binary(max_size=2048))
def test_random_bytes(data):
    fz.check_canonical_bytes(data)


@given(fz.cbor_soup)
def test_cbor_shaped_bytes(data):
    fz.check_canonical_bytes(data)


@given(fz.mutated(SEEDS))
def test_mutated_canonical_bytes(data):
    fz.check_canonical_bytes(data)


@given(fz.canon_values.map(canonical.encode).flatmap(
    lambda b: fz.mutations.map(lambda ops: fz.mutate(b, ops))))
def test_mutated_generated_values(data):
    fz.check_canonical_bytes(data)


@pytest.mark.parametrize("data", [
    b"\x9b" + b"\xff" * 8,                 # array claiming 2**64-1 items
    b"\x9a\xff\xff\xff\xff",               # array claiming 2**32-1 items, none present
    b"\x5b" + b"\xff" * 8,                 # byte string claiming 2**64-1 bytes
    b"\x7a\xff\xff\xff\xff",               # text string claiming 4 GiB
    b"\xbb" + b"\xff" * 8,                 # map claiming 2**64-1 entries
    b"\x81" * 100_000 + b"\x00",           # nesting far beyond MAX_DEPTH
    b"\xa1" * 100_000 + b"\x00",
    b"\x9a\x00\x3d\x09\x00" + b"\x00" * 4_000_000,   # 4M tiny leaves in one buffer
])
def test_size_and_depth_caps_are_typed_and_fast(data):
    with fz.time_cap("hostile decode"):
        with pytest.raises(canonical.CanonicalError):
            canonical.decode(data)
