"""The canonical encoder's fast paths (#422) produce exactly the bytes of the plain encoder.

``canonical.encode`` takes exact-type shortcuts and caches the encoding of short map keys. The
bytes are hash-critical, so they are checked against an independent, deliberately plain
reference encoder (RFC 8949 section 4.2, the isinstance chain the module used before the
shortcuts) on random values, on subclasses, on the depth limit and on every kind of rejection.
"""

from __future__ import annotations

import collections
import enum
import random

import pytest

from knitweb.core import canonical
from knitweb.core.canonical import CanonicalError


def _head(major: int, n: int) -> bytes:
    mt = major << 5
    if n < 24:
        return bytes([mt | n])
    for width, code, limit in ((1, 24, 1 << 8), (2, 25, 1 << 16), (4, 26, 1 << 32), (8, 27, 1 << 64)):
        if n < limit:
            return bytes([mt | code]) + n.to_bytes(width, "big")
    raise CanonicalError("integer too large for CBOR (>64 bit)")


def reference_encode(value, depth: int = 0) -> bytes:
    if depth > canonical.MAX_DEPTH:
        raise CanonicalError("too deep")
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(reference_encode(v, depth + 1) for v in value)
    if isinstance(value, dict):
        pairs = []
        for k, v in value.items():
            if not isinstance(k, (str, int, bytes)) or isinstance(k, bool):
                raise CanonicalError("bad key")
            pairs.append((reference_encode(k, depth + 1), reference_encode(v, depth + 1)))
        pairs.sort(key=lambda p: p[0])
        return _head(5, len(pairs)) + b"".join(ek + ev for ek, ev in pairs)
    raise CanonicalError("unsupported")


class _Level(enum.IntEnum):
    LOW = 5
    HIGH = 300


class _Text(str):
    pass


class _Blob(bytes):
    pass


class _Map(dict):
    pass


class _Seq(list):
    pass


_Pair = collections.namedtuple("_Pair", "a b")


def _outcome(fn, value):
    try:
        return ("ok", fn(value))
    except CanonicalError:
        return ("rejected",)
    except UnicodeEncodeError:
        return ("unicode",)


def _random_text(rng: random.Random) -> str:
    n = rng.choice([0, 1, 3, 10, 23, 24, 25, 70, 300])
    return "".join(rng.choice("abcXYZ0_/ é€中🜍") for _ in range(n))


def _random_value(rng: random.Random, depth: int = 0):
    # Only the top level gets the wide containers (24+ items change the head size); below it
    # the values stay small, so the nesting does not grow into millions of nodes.
    sizes = [0, 1, 2, 5, 24, 30] if depth == 0 else [0, 1, 2, 3]
    kinds = ["int", "str", "bytes", "bool", "none", "text", "blob", "level", "float", "object"]
    if depth < 4:
        kinds += ["list", "dict", "tuple", "seq", "map", "pair"] * 2
    kind = rng.choice(kinds)
    if kind == "int":
        return rng.choice([0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1, 2**64,
                           -1, -24, -25, -(2**63), -(2**64), -(2**64) - 1, rng.randrange(-10**6, 10**6)])
    if kind == "str":
        return _random_text(rng)
    if kind == "bytes":
        return bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 23, 24, 25, 300])))
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "text":
        return _Text(_random_text(rng))
    if kind == "blob":
        return _Blob(b"abc")
    if kind == "level":
        return rng.choice(list(_Level))
    if kind == "float":
        return rng.choice([0.5, float("nan"), float("inf")])
    if kind == "object":
        return object()
    if kind == "list":
        return [_random_value(rng, depth + 1) for _ in range(rng.choice(sizes))]
    if kind == "seq":
        return _Seq(_random_value(rng, depth + 1) for _ in range(rng.choice([0, 2])))
    if kind == "tuple":
        return tuple(_random_value(rng, depth + 1) for _ in range(rng.choice([0, 1, 3])))
    if kind == "pair":
        return _Pair(_random_value(rng, depth + 1), _random_value(rng, depth + 1))
    out = {}
    for _ in range(rng.choice([0, 1, 2, 5, 12, 30] if depth == 0 else [0, 1, 2, 3])):
        key = rng.choice([
            _random_text(rng), _random_text(rng), rng.choice([0, 1, 24, 256, -1, 2**32]),
            bytes(rng.randrange(256) for _ in range(rng.randint(0, 4))),
            _Text(_random_text(rng)), True, 1.5, None, (1,),
        ])
        out[key] = _random_value(rng, depth + 1)
    return _Map(out) if kind == "map" else out


@pytest.mark.property
def test_encode_matches_the_reference_encoder_on_random_values():
    rng = random.Random(422)
    accepted = rejected = 0
    for _ in range(6000):
        value = _random_value(rng)
        got, want = _outcome(canonical.encode, value), _outcome(reference_encode, value)
        assert got == want
        accepted += got[0] == "ok"
        rejected += got[0] != "ok"
    assert accepted > 1000 and rejected > 500  # both sides of the comparison were exercised


@pytest.mark.property
@pytest.mark.parametrize("depth", [62, 63, 64, 65, 66])
def test_the_depth_limit_is_unchanged(depth):
    nested_list = nested_map = empty = 1
    for _ in range(depth):
        nested_list, nested_map = [nested_list], {"k": nested_map}
    nested_keyed = {1: 1}
    for _ in range(depth):
        nested_keyed = {"k": nested_keyed}
    empty = []
    for _ in range(depth):
        empty = [empty]
    for value in (nested_list, nested_map, nested_keyed, empty):
        assert _outcome(canonical.encode, value) == _outcome(reference_encode, value)


@pytest.mark.property
def test_cid_of_encoded_is_the_cid_of_the_value():
    rng = random.Random(7)
    for _ in range(300):
        value = {"a": _random_text(rng), "n": rng.randrange(2**40), "l": [rng.randrange(9)] * 3}
        assert canonical.cid_of_encoded(canonical.encode(value)) == canonical.cid(value)


@pytest.mark.property
def test_the_map_key_cache_is_bounded_and_changes_no_bytes(monkeypatch):
    monkeypatch.setattr(canonical, "_KEY_CACHE", {})
    monkeypatch.setattr(canonical, "_KEY_CACHE_MAX", 8)
    for i in range(100):  # 100 distinct keys through a cache of 8
        value = {f"key-{i}": i, "common": [i], "x" * 200: 1}  # a long key is never cached
        assert canonical.encode(value) == reference_encode(value)
        assert len(canonical._KEY_CACHE) <= 8
    assert "x" * 200 not in canonical._KEY_CACHE


@pytest.mark.property
def test_decode_of_every_encoding_and_of_corrupted_bytes_is_still_strict():
    rng = random.Random(1422)
    for _ in range(800):
        value = _random_value(rng)
        if _outcome(reference_encode, value)[0] != "ok":
            continue
        data = reference_encode(value)
        assert canonical.encode(canonical.decode(data)) == data
        for _ in range(4):
            mutated = bytearray(data)
            if mutated:
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            try:
                decoded = canonical.decode(bytes(mutated))
                again = canonical.encode(decoded)
            except (CanonicalError, UnicodeDecodeError, TypeError):
                continue  # rejected, or decoded to a value that is not itself encodable
            assert again == bytes(mutated)  # only canonical bytes decode
        with pytest.raises(CanonicalError):
            canonical.decode(data + b"\x00")
