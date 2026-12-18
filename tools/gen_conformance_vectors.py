"""Generate and check the cross-client conformance vector set in ``spec/vectors/``.

One set of JSON vectors, versioned (``v1/``, ``v2/``, ...), run by every client: pulse Python
(``tests/test_conformance_vectors.py``) and ``web/lightnode.js`` (``tests/js/conformance.test.mjs``)
in this repository, and other repositories that fetch the set pinned by commit SHA. The rules
(immutability, the case format, the capabilities) are in ``spec/vectors/README.md``.

    python tools/gen_conformance_vectors.py --version v2     # write spec/vectors/v2 (refuses if it exists)
    python tools/gen_conformance_vectors.py --check          # regenerate every version in memory, compare with the files
    python tools/gen_conformance_vectors.py --immutable-since origin/main
                                                             # no file of a released version changed

Everything is deterministic: fixed keys, RFC 6979 signatures (low-s, plus the high-s twin where a
case wants one), no clock and no randomness. ``--check`` therefore reproduces the committed files
byte for byte, and any change to a released version shows up as a diff.

The expected values do not come from the code under test alone:

* the RFC 8949 appendix A examples carry hand-copied bytes;
* ``ref_encode`` below is a second, independent encoder, and every canonical case is checked against it;
* addresses are recomputed with ``hashlib`` and checked against ``crypto.address``;
* signatures are made and checked with ``cryptography`` directly, not through ``knitweb.core.crypto``,
  and one signature is the published RFC 6979 secp256k1 test vector.

To add cases, add a ``build_v2`` and leave ``build_v1`` alone: a released version never changes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from knitweb.core import canonical, crypto

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "spec" / "vectors"

# Capabilities a client may lack. A case lists the ones its *accept* path needs in ``requires``.
CAPABILITIES = {
    "map-key-non-text": "maps whose keys are integers or byte strings (JS objects only have text keys)",
}

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 2**256 - 2**32 - 977
HALF_N = N // 2
TWO53 = 2**53


# ---------------------------------------------------------------------------
# JSON tagging (the file format; see the README)
# ---------------------------------------------------------------------------

class Utf16(str):
    """A text value written as UTF-16 code units, so a lone surrogate survives any JSON reader."""


def _has_lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def tag(value):
    """Python value -> JSON-safe tagged value."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, int):
        return value if -TWO53 < value < TWO53 else {"$int": str(value)}
    if isinstance(value, float):
        return {"$float": repr(value)}
    if isinstance(value, str):
        if _has_lone_surrogate(value):
            return {"$utf16": value.encode("utf-16-be", "surrogatepass").hex()}
        return value
    if isinstance(value, list):
        return [tag(item) for item in value]
    if isinstance(value, dict):
        if all(isinstance(k, str) and not _has_lone_surrogate(k) for k in value):
            return {k: tag(v) for k, v in value.items()}
        return {"$map": [[tag(k), tag(v)] for k, v in value.items()]}
    raise TypeError(f"cannot tag {type(value).__name__}")


def needs_non_text_keys(value) -> bool:
    if isinstance(value, dict):
        return any(not isinstance(k, str) for k in value) or any(needs_non_text_keys(v) for v in value.values())
    if isinstance(value, list):
        return any(needs_non_text_keys(v) for v in value)
    return False


# ---------------------------------------------------------------------------
# An independent canonical encoder, used to cross-check canonical.encode
# ---------------------------------------------------------------------------

def _ref_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for minor, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | minor]) + n.to_bytes(width, "big")
    raise ValueError("too large")


def ref_encode(value) -> bytes:
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return _ref_head(0, value) if value >= 0 else _ref_head(1, -1 - value)
    if isinstance(value, bytes):
        return _ref_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _ref_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _ref_head(4, len(value)) + b"".join(ref_encode(v) for v in value)
    if isinstance(value, dict):
        pairs = sorted((ref_encode(k), ref_encode(v)) for k, v in value.items())
        return _ref_head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise ValueError(type(value))


def ref_cid(body: bytes) -> str:
    """CIDv1, dag-cbor, sha2-256, base32: from hashlib and base64 only."""
    raw = bytes([0x01, 0x71, 0x12, 0x20]) + hashlib.sha256(body).digest()
    return "b" + base64.b32encode(raw).decode("ascii").lower().rstrip("=")


def ref_address(pub_hex: str) -> str:
    fingerprint = hashlib.sha256(hashlib.sha256(bytes.fromhex(pub_hex)).digest()).digest()[:20]
    return "pls1" + base64.b32encode(b"\x00" + fingerprint).decode("ascii").lower().rstrip("=")


# ---------------------------------------------------------------------------
# Keys and signatures (deterministic)
# ---------------------------------------------------------------------------

class Key:
    def __init__(self, label: str):
        self.label = label
        digest = hashlib.sha256(b"knitweb-conformance/v1/key/" + label.encode()).digest()
        self.secret = int.from_bytes(digest, "big") % (N - 1) + 1
        self.private = ec.derive_private_key(self.secret, ec.SECP256K1())
        self.pub = self.private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()
        self.address = ref_address(self.pub)
        assert self.address == crypto.address(self.pub)

    def rs(self, message: bytes) -> tuple[int, int]:
        der = self.private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r, s

    def sign(self, message: bytes) -> str:
        """Low-s DER signature, lowercase hex (the form ``crypto.sign`` produces)."""
        r, s = self.rs(message)
        return encode_dss_signature(r, min(s, N - s)).hex()

    def sign_high(self, message: bytes) -> str:
        """The high-s twin of :meth:`sign`: valid today, refused if #434 is ever decided that way."""
        r, s = self.rs(message)
        return encode_dss_signature(r, max(s, N - s)).hex()


def check_signature(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    """Verify with ``cryptography`` directly (no knitweb code)."""
    from cryptography.exceptions import InvalidSignature
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(pub_hex))
        key.verify(bytes.fromhex(sig_hex), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def flip_bit(hex_text: str, byte_index: int = -1) -> str:
    raw = bytearray(bytes.fromhex(hex_text))
    raw[byte_index] ^= 0x01
    return raw.hex()


def der_int(raw: bytes) -> bytes:
    return b"\x02" + bytes([len(raw)]) + raw


def der_seq(body: bytes) -> bytes:
    return b"\x30" + bytes([len(body)]) + body


def minimal_int(x: int) -> bytes:
    raw = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


# ---------------------------------------------------------------------------
# Case builders
# ---------------------------------------------------------------------------

class Suite:
    def __init__(self, name: str, note: str):
        self.name = name
        self.note = note
        self.cases: list[dict] = []
        self.seen: set[str] = set()

    def add(self, op: str, name: str, **fields) -> dict:
        case_id = f"{self.name}/{op}/{name}"
        assert case_id not in self.seen, case_id
        self.seen.add(case_id)
        case = {"id": case_id, "op": op, **fields}
        self.cases.append(case)
        return case

    def document(self, version: int) -> dict:
        return {"version": version, "suite": self.name, "note": self.note, "cases": self.cases}


def utf16(units: str) -> str:
    """A Python str from UTF-16 code units given as hex (4 digits each)."""
    return bytes.fromhex(units).decode("utf-16-be", "surrogatepass")


def build_canonical() -> Suite:
    s = Suite("canonical", "Canonical CBOR: encode, strict decode, and what must be refused.")

    def accept(name, value, source=None, expect_hex=None, why=None):
        body = canonical.encode(value)
        assert body == ref_encode(value), name
        if expect_hex is not None:
            assert body.hex() == expect_hex, (name, body.hex(), expect_hex)
        assert canonical.decode(body) == value or value != value
        fields = {"value": tag(value), "cbor": body.hex(), "cid": canonical.cid(value), "expect": "accept"}
        assert canonical.cid(value) == ref_cid(body)
        if needs_non_text_keys(value):
            fields["requires"] = ["map-key-non-text"]
        if source:
            fields["source"] = source
        s.add("encode", name, **fields)

    # RFC 8949 appendix A, hand-copied bytes.
    rfc = "RFC 8949 appendix A"
    for name, value, hexed in [
        ("rfc-0", 0, "00"), ("rfc-1", 1, "01"), ("rfc-10", 10, "0a"), ("rfc-23", 23, "17"),
        ("rfc-24", 24, "1818"), ("rfc-25", 25, "1819"), ("rfc-100", 100, "1864"),
        ("rfc-1000", 1000, "1903e8"), ("rfc-1000000", 1000000, "1a000f4240"),
        ("rfc-1e12", 1000000000000, "1b000000e8d4a51000"),
        ("rfc-u64max", 18446744073709551615, "1bffffffffffffffff"),
        ("rfc-i64min", -18446744073709551616, "3bffffffffffffffff"),
        ("rfc-neg1", -1, "20"), ("rfc-neg10", -10, "29"), ("rfc-neg100", -100, "3863"),
        ("rfc-neg1000", -1000, "3903e7"),
        ("rfc-bytes-empty", b"", "40"), ("rfc-bytes-4", b"\x01\x02\x03\x04", "4401020304"),
        ("rfc-text-empty", "", "60"), ("rfc-text-a", "a", "6161"), ("rfc-text-ietf", "IETF", "6449455446"),
        ("rfc-text-escapes", '"\\', "62225c"), ("rfc-text-u-umlaut", "\u00fc", "62c3bc"),
        ("rfc-text-water", "\u6c34", "63e6b0b4"), ("rfc-text-astral", "\U00010151", "64f0908591"),
        ("rfc-array-empty", [], "80"), ("rfc-array-123", [1, 2, 3], "83010203"),
        ("rfc-array-nested", [1, [2, 3], [4, 5]], "8301820203820405"),
        ("rfc-array-25", list(range(1, 26)), "98190102030405060708090a0b0c0d0e0f101112131415161718181819"),
        ("rfc-map-empty", {}, "a0"), ("rfc-map-int-keys", {1: 2, 3: 4}, "a201020304"),
        ("rfc-map-text-keys", {"a": 1, "b": [2, 3]}, "a26161016162820203"),
        ("rfc-array-map", ["a", {"b": "c"}], "826161a161626163"),
        ("rfc-map-five", {"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}, "a56161614161626142616361436164614461656145"),
        ("rfc-false", False, "f4"), ("rfc-true", True, "f5"), ("rfc-null", None, "f6"),
    ]:
        accept(name, value, source=rfc, expect_hex=hexed)

    # Integers around every head width, both signs.
    for name, value in [
        ("u255", 255), ("u256", 256), ("u65535", 65535), ("u65536", 65536), ("u32max", 2**32 - 1),
        ("u32plus", 2**32), ("u2p53-1", 2**53 - 1), ("u2p53", 2**53), ("u2p63", 2**63),
        ("neg24", -24), ("neg25", -25), ("neg256", -256), ("neg257", -257), ("neg65536", -65536),
        ("neg65537", -65537), ("neg-2p53", -(2**53)), ("neg-2p63", -(2**63)),
    ]:
        accept(f"int-{name}", value)

    # Strings and byte strings across the 23/24 and 255/256 length boundaries; text is UTF-8.
    for n in (23, 24, 255, 256):
        accept(f"text-len-{n}", "k" * n)
        accept(f"bytes-len-{n}", bytes(i % 256 for i in range(n)))
    for name, value in [
        ("nul", "\u0000"), ("bom-leading", "\ufeffa"), ("bom-only", "\ufeff"), ("noncharacter-ffff", "\uffff"),
        ("below-surrogates", "\ud7ff"), ("above-surrogates", "\ue000"), ("max-codepoint", "\U0010ffff"),
        ("astral-pair", "\U0001f600"), ("mixed", "\u00fc\u20ac\U0001F600 x"), ("nfc-e-acute", "\u00e9"),
        ("nfd-e-acute", "e\u0301"),
    ]:
        accept(f"text-{name}", value)

    # Containers across the length boundaries; map keys sort by their encoded bytes.
    accept("array-23", list(range(23)))
    accept("array-24", list(range(24)))
    accept("array-256", [0] * 256)
    accept("map-24", {f"k{i:02d}": i for i in range(24)})
    accept("map-order-text", {"b": 1, "a": 2, "aa": 3, "B": 4, "\u00e9": 5})
    accept("map-order-length-first", {"z": 1, "aa": 2, "b": 3})
    accept("map-empty-key", {"": 0, "a": 1})
    accept("map-int-keys-order", {10: "a", 1: "b", -1: "c", 256: "d", -257: "e"})
    accept("map-mixed-key-types", {"a": 1, 1: 2, b"x": 3, -1: 4})
    accept("map-bytes-keys", {b"\x01": 1, b"": 2, b"\x01\x00": 3})
    accept("map-js-prototype-names", {"__proto__": 1, "constructor": 2, "toString": 3, "hasOwnProperty": 4})
    accept("map-proto-nested", {"__proto__": {"__proto__": [1], "x": None}})
    accept("map-key-supplementary", {"\U0001f600": 1, "\uffff": 2, "\ud7ff": 3})
    nested: list = []
    for _ in range(64):
        nested = [nested]
    accept("depth-64", nested)
    accept("record-node-profile", {
        "type": "node-profile", "ns": "knitweb-lightnode:v1", "kind": "browser-light",
        "budget": {"duty_pct": 5, "max_threads": 1}, "jobs": ["verify", "heartbeat"],
        "schedule": {"idle_only": True, "charging_only": True}, "prev": None,
        "created_at": 1797552000000, "blob": b"\xde\xad\xbe\xef",
    })

    # Values that have no canonical encoding.
    def encode_reject(name, value, why, source=None):
        try:
            canonical.encode(value)
        except canonical.CanonicalError:
            pass
        else:
            raise AssertionError(f"canonical.encode accepted {name}")
        fields = {"value": tag(value), "expect": "reject", "why": why}
        if source:
            fields["source"] = source
        s.add("encode_reject", name, **fields)

    for name, value in [("half", 0.5), ("negative", -2.5), ("nan", float("nan")), ("inf", float("inf")),
                        ("neg-inf", float("-inf")), ("tiny", 5e-324)]:
        encode_reject(f"float-{name}", value, "float")
    encode_reject("float-in-list", [1, [0.25]], "float")
    encode_reject("float-in-map", {"rate": 0.19}, "float")
    encode_reject("int-2p64", 2**64, "integer-too-large")
    encode_reject("int-neg-2p64-1", -(2**64) - 1, "integer-too-large")
    for name, units in [("high", "d800"), ("high-max", "dbff"), ("low", "dc00"), ("low-max", "dfff"),
                        ("two-highs", "d800d800"), ("reversed-pair", "dc00d800"), ("after-text", "0061d800"),
                        ("before-text", "dfff0061")]:
        encode_reject(f"lone-surrogate-{name}", utf16(units), "lone-surrogate", "#429 (fuzz): UnicodeEncodeError instead of CanonicalError")
    encode_reject("lone-surrogate-in-list", [utf16("d800")], "lone-surrogate")
    encode_reject("lone-surrogate-in-map-value", {"k": utf16("dc00")}, "lone-surrogate")
    encode_reject("lone-surrogate-as-map-key", {utf16("d800"): 1}, "lone-surrogate")
    encode_reject("map-key-true", {True: 1}, "map-key-type", "#429 (fuzz): True aliased 1")
    encode_reject("map-key-false", {False: 1}, "map-key-type", "#429 (fuzz): False aliased 0")
    encode_reject("map-key-null", {None: 1}, "map-key-type", "#429 (fuzz)")
    encode_reject("map-key-float", {0.5: 1}, "map-key-type")
    nested = []
    for _ in range(65):
        nested = [nested]
    encode_reject("depth-65", nested, "too-deep")

    # Bytes that are not the canonical encoding of any value (the strict decoder refuses all of them).
    def decode_reject(name, hexed, why, source=None):
        try:
            canonical.decode(bytes.fromhex(hexed))
        except canonical.CanonicalError:
            pass
        else:
            raise AssertionError(f"canonical.decode accepted {name}")
        fields = {"cbor": hexed, "expect": "reject", "why": why}
        if source:
            fields["source"] = source
        s.add("decode_reject", name, **fields)

    nm = "non-minimal-integer"
    for name, hexed in [
        ("uint-23-in-1-byte", "1817"), ("uint-23-in-2-bytes", "190017"), ("uint-255-in-2-bytes", "1900ff"),
        ("uint-255-in-4-bytes", "1a000000ff"), ("uint-65535-in-4-bytes", "1a0000ffff"),
        ("uint-1-in-8-bytes", "1b0000000000000001"), ("uint-2p32m1-in-8-bytes", "1b00000000ffffffff"),
        ("uint-0-in-1-byte", "1800"), ("neg-0-in-1-byte", "3800"), ("neg-23-in-1-byte", "3817"),
        ("neg-0-in-8-bytes", "3b0000000000000000"),
    ]:
        decode_reject(f"{name}", hexed, nm)
    for name, hexed in [
        ("bytes-0-in-1-byte", "5800"), ("text-1-in-1-byte", "780161"), ("text-0-in-2-bytes", "790000"),
        ("array-0-in-1-byte", "9800"), ("array-1-in-2-bytes", "99000101"), ("map-0-in-1-byte", "b800"),
        ("map-1-in-4-bytes", "ba00000001" + "6161" + "01"),
    ]:
        decode_reject(f"length-{name}", hexed, "non-minimal-length")
    for name, hexed in [
        ("array", "9fff"), ("array-with-items", "9f0102ff"), ("map", "bf6161 01ff".replace(" ", "")),
        ("bytes", "5f41ff"), ("text", "7f6161ff"), ("break-alone", "ff"),
    ]:
        decode_reject(f"indefinite-{name}", hexed, "indefinite-length")
    for name, hexed in [
        ("unsorted-two-keys", "a2617a01616102"), ("unsorted-text-before-int", "a2616101 0102".replace(" ", "")),
        ("longer-key-first", "a2626161 01 6162 02".replace(" ", "")),
    ]:
        decode_reject(f"map-{name}", hexed, "map-keys-not-sorted")
    decode_reject("map-duplicate-key", "a26161016161 02".replace(" ", ""), "duplicate-map-key")
    decode_reject("map-duplicate-int-key", "a2010201 03".replace(" ", ""), "duplicate-map-key")
    for name, hexed in [("one-byte", "0000"), ("after-false", "f4f4"), ("after-map", "a0 00".replace(" ", "")),
                        ("after-text", "6161 61".replace(" ", ""))]:
        decode_reject(f"trailing-{name}", hexed, "trailing-bytes")
    for name, hexed in [("half", "f93c00"), ("single", "fa3f800000"), ("double", "fb3ff0000000000000"),
                        ("half-inf", "f97c00"), ("half-nan", "f97e00"), ("double-in-array", "81fb3ff0000000000000")]:
        decode_reject(f"float-{name}", hexed, "float")
    for name, hexed in [("undefined", "f7"), ("0", "e0"), ("19", "f3"), ("one-byte-0", "f800"),
                        ("one-byte-32", "f820"), ("one-byte-255", "f8ff")]:
        decode_reject(f"simple-{name}", hexed, "unsupported-simple-value")
    for name, hexed in [("unsigned", "c000"), ("cid-42", "d82a4100"), ("epoch", "c11a514b67b0"), ("bignum", "c24101")]:
        decode_reject(f"tag-{name}", hexed, "tag")
    for name, hexed in [("uint-1c", "1c"), ("uint-1d", "1d"), ("uint-1e", "1e"), ("neg-3c", "3c"),
                        ("bytes-5c", "5c"), ("array-9e", "9e")]:
        decode_reject(f"reserved-minor-{name}", hexed, "reserved-additional-info")
    for name, hexed in [("empty", ""), ("head-1", "18"), ("head-2", "19ff"), ("head-4", "1a0000"), ("head-8", "1b00000000"),
                        ("bytes", "4201"), ("text", "6261"), ("array", "8201"), ("map-no-value", "a161 61".replace(" ", "")),
                        ("map-no-key", "a1"), ("nested", "8181")]:
        decode_reject(f"truncated-{name}", hexed, "truncated")
    for name, hexed in [("bytes-2gib", "5a7fffffff"), ("text-2gib", "7a7fffffff"), ("array-2p32", "9b0000000100000000"),
                        ("array-2gi", "9a7fffffff"), ("map-2p32", "bb0000000100000000"), ("bytes-2p64m1", "5bffffffffffffffff")]:
        decode_reject(f"hostile-length-{name}", hexed, "hostile-length")
    decode_reject("depth-65", "81" * 65 + "80", "too-deep")
    for name, hexed, src in [
        ("map-key-null", "a1f600", "tests/fuzz/corpus/canonical/map-key-null.hex"),
        ("map-key-false", "a1f400", None),
        ("map-key-true", "a1f500", None),
        ("map-key-true-aliases-1", "a20100f500", "tests/fuzz/corpus/canonical/map-key-true-aliases-1.hex"),
        ("map-key-false-aliases-0", "a20000f400", "tests/fuzz/corpus/canonical/map-key-false-aliases-0.hex"),
        ("map-key-list", "a18000", "tests/fuzz/corpus/canonical/map-key-list.hex"),
        ("map-key-map", "a1a000", "tests/fuzz/corpus/canonical/map-key-map.hex"),
        ("map-key-float", "a1f93c0000", None),
    ]:
        decode_reject(name, hexed, "map-key-type", src and f"#429 (fuzz): {src}")
    for name, hexed, src in [
        ("invalid-utf8-ffff", "62ffff", "tests/fuzz/corpus/canonical/invalid-utf8-text.hex"),
        ("encoded-surrogate-d800", "63eda080", "#429 (fuzz): a surrogate written as UTF-8"),
        ("encoded-surrogate-dfff", "63edbfbf", None),
        ("overlong-nul", "62c080", None), ("overlong-slash", "62c0af", None),
        ("stray-continuation", "6180", None), ("truncated-sequence", "63f09f98", None),
        ("above-max-codepoint", "64f4908080", None), ("five-byte-form", "65f888808080", None),
        ("as-map-key", "a162ffff01", "#429 (fuzz): wire-frame/invalid-utf8-key"),
    ]:
        decode_reject(f"text-{name}", hexed, "invalid-utf8", src)
    return s


def build_cid() -> Suite:
    s = Suite("cid", "CIDv1: version 1, dag-cbor 0x71, sha2-256 0x12, 32 byte digest, multibase base32 lower case, no padding.")
    for name, body in [
        ("empty", b""), ("abc", b"abc"), ("nul", b"\x00"),
        ("len-55", b"a" * 55), ("len-56", b"a" * 56), ("len-63", b"a" * 63), ("len-64", b"a" * 64),
        ("len-65", b"a" * 65), ("len-1000", bytes(range(256)) * 3 + bytes(232)),
        ("canonical-null", canonical.encode(None)), ("canonical-empty-map", canonical.encode({})),
    ]:
        digest = hashlib.sha256(body).hexdigest()
        cid = ref_cid(body)
        assert cid == canonical.cid_of_encoded(body)
        s.add("cid_of_bytes", name, bytes=body.hex(), digest=digest, cid=cid, expect="accept")
    assert hashlib.sha256(b"").hexdigest() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    return s


def build_keys() -> Suite:
    s = Suite("keys", "Public key notation (#384): 33-byte compressed point, lower case hex, nothing else. Format check only.")
    alice, bob = Key("alice"), Key("bob")
    g = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    off_curve = off_curve_pub()
    for name, pub in [("alice", alice.pub), ("bob", bob.pub), ("generator", g),
                      ("format-only-off-curve", off_curve), ("format-only-zero-x", "02" + "00" * 32),
                      ("format-only-max-x", "03" + "ff" * 32)]:
        assert pub == pub.lower()
        s.add("address", name, pub=pub, expect="accept", address=ref_address(pub))
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(alice.pub))
    uncompressed = point.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    pub = alice.pub
    for name, value in [
        ("upper", pub.upper()), ("mixed-case", pub[:34] + pub[34:].upper()), ("uncompressed", uncompressed),
        ("hybrid-prefix-06", "06" + pub[2:]), ("spaced", " ".join(pub[i:i + 2] for i in range(0, len(pub), 2))),
        ("trailing-newline", pub + "\n"), ("leading-space", " " + pub), ("trailing-space", pub + " "),
        ("0x-prefix", "0x" + pub), ("x-only", pub[2:]), ("too-long", pub + "00"), ("odd-length", pub[:-1]),
        ("non-hex", pub[:-1] + "g"), ("prefix-00", "00" + pub[2:]), ("prefix-04-compressed-length", "04" + pub[2:]),
        ("empty", ""), ("null", None), ("number", 2), ("list", [pub]),
        ("fullwidth-digits", "\uff10" + pub[1:]),
    ]:
        if isinstance(value, str):
            assert value != pub
        s.add("address", f"reject-{name}", pub=value, expect="reject")
    return s


def off_curve_pub() -> str:
    x = 1
    while pow((x**3 + 7) % P, (P - 1) // 2, P) == 1:
        x += 1
    return "02" + x.to_bytes(32, "big").hex()


def build_signatures() -> Suite:
    s = Suite("signatures", "secp256k1 ECDSA over SHA-256 of the message, DER, lower case hex. Both s forms verify today (#434).")
    alice, bob = Key("alice"), Key("bob")
    msgs = {
        "record": canonical.encode({"ns": "conformance", "n": 7}),
        "empty": b"",
        "long": bytes(range(256)) * 4,
    }

    def verify(name, pub, msg, sig, expect, why=None, low_s=None):
        fields = {"pub": pub, "msg": msg.hex(), "sig": sig, "expect": expect}
        if expect == "reject" and why != "noncanonical-notation":
            assert not check_signature(pub, msg, sig), f"cryptography accepts {name}"
        if expect != "reject":
            assert check_signature(pub, msg, sig), f"cryptography rejects {name}"
        if why:
            fields["why"] = why
        if low_s is not None:
            fields["low_s"] = low_s
        s.add("verify", name, **fields)

    # Known answer: RFC 6979 / Bitcoin test vector, private key 1, message "Satoshi Nakamoto".
    one = ec.derive_private_key(1, ec.SECP256K1())
    one_pub = one.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()
    r, sv = decode_dss_signature(one.sign(b"Satoshi Nakamoto", ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    sv = min(sv, N - sv)
    assert r.to_bytes(32, "big").hex() + sv.to_bytes(32, "big").hex() == (
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
        "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5")
    sat = encode_dss_signature(r, sv).hex()
    assert check_signature(one_pub, b"Satoshi Nakamoto", sat)
    verify("known-answer-rfc6979", one_pub, b"Satoshi Nakamoto", sat, "accept", "rfc6979-test-vector", True)

    for name, msg in msgs.items():
        low, high = alice.sign(msg), alice.sign_high(msg)
        assert check_signature(alice.pub, msg, low) and check_signature(alice.pub, msg, high)
        assert low != high and decode_dss_signature(bytes.fromhex(low))[1] <= HALF_N
        verify(f"low-s-{name}", alice.pub, msg, low, "accept", low_s=True)
        verify(f"high-s-{name}", alice.pub, msg, high, "accept-for-now", "high-s-twin", False)
        s.add("canonical_signature", f"high-folds-to-low-{name}", sig=high, expect="accept", low=low)
        s.add("canonical_signature", f"low-unchanged-{name}", sig=low, expect="accept", low=low)

    msg = msgs["record"]
    sig = alice.sign(msg)
    r, sv = decode_dss_signature(bytes.fromhex(sig))
    other = canonical.encode({"ns": "conformance", "n": 8})
    verify("tampered-message", alice.pub, other, sig, "reject", "message")
    verify("wrong-key", bob.pub, msg, sig, "reject", "key")
    verify("other-keys-signature", alice.pub, msg, bob.sign(msg), "reject", "key")
    verify("truncated-signature", alice.pub, msg, sig[:-2], "reject", "der")
    verify("flipped-bit-in-s", alice.pub, msg, flip_bit(sig), "reject", "signature")
    verify("flipped-bit-in-r", alice.pub, msg, flip_bit(sig, 6), "reject", "signature")
    verify("swapped-r-and-s", alice.pub, msg, encode_dss_signature(sv, r).hex(), "reject", "signature")

    # Notation: one spelling per key and signature (#384).
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(alice.pub))
    uncompressed = point.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
    for name, pub in [("pub-upper", alice.pub.upper()), ("pub-mixed-case", alice.pub[:34] + alice.pub[34:].upper()),
                      ("pub-uncompressed", uncompressed),
                      ("pub-spaced", " ".join(alice.pub[i:i + 2] for i in range(0, len(alice.pub), 2))),
                      ("pub-trailing-newline", alice.pub + "\n"), ("pub-null", None), ("pub-number", 3)]:
        verify(name, pub, msg, sig, "reject", "noncanonical-notation")
    for name, value in [("sig-upper", sig.upper()), ("sig-trailing-newline", sig + "\n"), ("sig-leading-space", " " + sig),
                        ("sig-0x-prefix", "0x" + sig), ("sig-null", None), ("sig-number", 5), ("sig-empty", ""),
                        ("sig-odd-length", sig[:-1])]:
        verify(name, alice.pub, msg, value, "reject", "noncanonical-notation")
    verify("sig-upper-high-s", alice.pub, msg, alice.sign_high(msg).upper(), "reject", "noncanonical-notation")

    # Keys that are canonical notation but not a point on the curve: verify is False, never an error.
    off = off_curve_pub()
    verify("pub-off-curve", off, msg, sig, "reject", "not-on-curve")
    verify("pub-x-not-below-p", "02" + "ff" * 32, msg, sig, "reject", "not-on-curve")
    verify("pub-zero-x", "02" + "00" * 32, msg, sig, "reject", "not-on-curve")

    # DER and scalar range.
    rb, sb = minimal_int(r), minimal_int(sv)
    good = der_seq(der_int(rb) + der_int(sb))
    assert good.hex() == sig
    n_bytes = minimal_int(N)
    one_b = minimal_int(1)
    for name, raw, why in [
        ("s-zero", der_seq(der_int(rb) + der_int(b"\x00")), "scalar-range"),
        ("r-zero", der_seq(der_int(b"\x00") + der_int(sb)), "scalar-range"),
        ("s-equals-n", der_seq(der_int(rb) + der_int(n_bytes)), "scalar-range"),
        ("r-equals-n", der_seq(der_int(n_bytes) + der_int(sb)), "scalar-range"),
        ("s-above-n", der_seq(der_int(rb) + der_int(minimal_int(N + 1))), "scalar-range"),
        ("r-max-256-bits", der_seq(der_int(minimal_int(2**256 - 1)) + der_int(sb)), "scalar-range"),
        ("r-non-minimal-pad", der_seq(der_int(b"\x00" + rb) + der_int(sb)), "der-non-minimal"),
        ("s-non-minimal-pad", der_seq(der_int(rb) + der_int(b"\x00" + sb)), "der-non-minimal"),
        ("r-negative", der_seq(der_int(bytes([rb[-32] | 0x80]) + rb[-31:]) + der_int(sb)), "der-negative"),
        ("s-negative", der_seq(der_int(rb) + der_int(bytes([sb[-32] | 0x80]) + sb[-31:])), "der-negative"),
        ("long-form-sequence-length", b"\x30\x81" + bytes([len(good) - 2]) + good[2:], "der-non-minimal"),
        ("long-form-integer-length", der_seq(b"\x02\x81" + bytes([len(rb)]) + rb + der_int(sb)), "der-non-minimal"),
        ("trailing-byte", good + b"\x00", "der-trailing"),
        ("sequence-length-one-short", bytes([good[0], good[1] - 1]) + good[2:], "der-length"),
        ("sequence-length-one-long", bytes([good[0], good[1] + 1]) + good[2:] + b"\x00", "der-length"),
        ("integer-length-overflow", der_seq(b"\x02" + bytes([len(rb) + 1]) + rb + der_int(sb)), "der-length"),
        ("wrong-integer-tag", der_seq(b"\x03" + good[3:4] + good[4:4 + len(rb)] + der_int(sb)), "der-tag"),
        ("wrong-sequence-tag", b"\x31" + good[1:], "der-tag"),
        ("indefinite-length", b"\x30\x80" + good[2:] + b"\x00\x00", "der-length"),
        ("one-integer-only", der_seq(der_int(rb)), "der-structure"),
        ("three-integers", der_seq(der_int(rb) + der_int(sb) + der_int(one_b)), "der-structure"),
        ("raw-r-and-s", r.to_bytes(32, "big") + sv.to_bytes(32, "big"), "not-der"),
        ("single-byte", b"\x30", "der-structure"),
    ]:
        verify(f"der-{name}", alice.pub, msg, raw.hex(), "reject", why)
        s.add("canonical_signature", f"reject-{name}", sig=raw.hex(), expect="reject")
    ones = der_seq(der_int(one_b) + der_int(one_b)).hex()
    verify("der-r-one-s-one", alice.pub, msg, ones, "reject", "signature")
    s.add("canonical_signature", "accept-r-one-s-one", sig=ones, expect="accept", low=ones)
    for name, value in [("upper", sig.upper()), ("empty", ""), ("null", None), ("number", 7), ("spaced", sig[:4] + " " + sig[4:])]:
        s.add("canonical_signature", f"reject-{name}", sig=value, expect="reject")

    # A real, public secp256k1 head of the FinField ops feed (frozen): a live high-s signature.
    feed = "02d1e7dcd40d6943af235b6726614c3a05620acb9dc472f78629145651305df68b"
    head = canonical.encode({"ns": "knit-feed:v1", "feed": feed,
                             "root": "8d05b6904d6354b46ed5c15230df29296dea68c580394ac2b08ab2f1896775d3",
                             "length": 1731, "fork": 0})
    head_sig = ("3046022100f58f771ad2598012ed4d81cca3387d31affea4a872b177386c92c9584b7c4f83022100"
                "d834aed494684be9a030fe1ce835f0a9ec70e36e7c96fdc24dd1d659fb9fbc87")
    assert check_signature(feed, head, head_sig)
    verify("live-feed-head-high-s", feed, head, head_sig, "accept-for-now", "high-s-twin", False)
    changed = head.replace(b"8d05", b"9d05")
    assert changed != head
    verify("live-feed-head-changed-root", feed, changed, head_sig, "reject", "message")
    low_head = canonical_low(head_sig)
    assert check_signature(feed, head, low_head)
    verify("live-feed-head-low-s-twin", feed, head, low_head, "accept", low_s=True)
    s.add("canonical_signature", "live-feed-head-folds-to-low", sig=head_sig, expect="accept", low=low_head)
    return s


def canonical_low(sig_hex: str) -> str:
    r, sv = decode_dss_signature(bytes.fromhex(sig_hex))
    return encode_dss_signature(r, min(sv, N - sv)).hex()


def build_node_records() -> Suite:
    s = Suite("node_records", "Light-node records signed over the canonical bytes of the record without sig: Ed25519 and ECDSA P-256 (WebCrypto raw r||s).")
    b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    def did_key(codec: bytes, pub: bytes) -> str:
        raw = codec + pub
        n, out = int.from_bytes(raw, "big"), ""
        while n:
            n, rem = divmod(n, 58)
            out = b58[rem] + out
        return "did:key:z" + "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out

    body = {
        "type": "node-profile", "ns": "knitweb-lightnode:v1", "version": 1, "kind": "browser-light",
        "channel": "web", "jobs": ["verify", "heartbeat"], "budget": {"duty_pct": 5, "max_threads": 1},
        "schedule": {"idle_only": True, "charging_only": True}, "platform": {"brand": "unknown", "platform": "macOS"},
        "software": "knitweb-lightnode/0.1.0", "status": "active", "delegation": None, "prev": None,
        "created_at": 1797552000000,
    }
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
    ed_pub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ed_body = dict(body, node_id=did_key(b"\xed\x01", ed_pub), pubkey={"alg": "ed25519", "key": ed_pub.hex()})
    ed_rec = dict(ed_body, sig=ed.sign(canonical.encode(ed_body)).hex())

    p256 = ec.derive_private_key(0x1234567, ec.SECP256R1())
    uncompressed = p256.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    compressed = p256.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    p_body = dict(body, node_id=did_key(b"\x80\x24", compressed), pubkey={"alg": "ecdsa-p256", "key": uncompressed.hex()})
    r, sv = decode_dss_signature(p256.sign(canonical.encode(p_body), ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    p_rec = dict(p_body, sig=(r.to_bytes(32, "big") + sv.to_bytes(32, "big")).hex())

    def add(name, record, expect, why=None):
        fields = {"alg": record["pubkey"]["alg"], "record": tag(record), "cid": canonical.cid(record), "expect": expect}
        if why:
            fields["why"] = why
        s.add("node_record", name, **fields)

    add("ed25519", ed_rec, "accept")
    add("ecdsa-p256", p_rec, "accept")
    add("ed25519-tampered-budget", dict(ed_rec, budget={"duty_pct": 25, "max_threads": 1}), "reject", "content")
    add("ecdsa-p256-tampered-budget", dict(p_rec, budget={"duty_pct": 25, "max_threads": 1}), "reject", "content")
    add("ed25519-flipped-signature-bit", dict(ed_rec, sig=flip_bit(ed_rec["sig"])), "reject", "signature")
    add("ecdsa-p256-flipped-signature-bit", dict(p_rec, sig=flip_bit(p_rec["sig"])), "reject", "signature")
    add("ed25519-signature-of-the-other-record", dict(ed_rec, sig=p_rec["sig"]), "reject", "signature")
    add("ed25519-key-of-another-node", dict(ed_rec, pubkey={"alg": "ed25519", "key": flip_bit(ed_pub.hex(), 0)}), "reject", "key")
    return s


# --- records -----------------------------------------------------------------------------------

def knowledge(author: str, **over) -> dict:
    return dict({"kind": "knowledge", "title": "Conformance", "body": "A fact, \u00fc \u20ac.", "author": author,
                 "tags": ["a", "b"]}, **over)


def build_signed_records() -> Suite:
    s = Suite("signed_records", "check_record: a signed, content-addressed record. Reasons are checked in this order: record-not-a-dict, non-canonical-record, cid-mismatch, bad-author-pub, author-mismatch, bad-signature.")
    alice, bob = Key("alice"), Key("bob")
    rec = knowledge(alice.address)
    body = canonical.encode(rec)
    cid, sig = canonical.cid(rec), alice.sign(body)

    def case(name, record, cid_, pub, sig_, expect, reason, field="author"):
        extra = {"why": "high-s-twin"} if expect == "accept-for-now" else {}
        s.add("check_record", name, record=tag(record), cid=cid_, author_pub=pub, sig=sig_, author_field=field,
              expect=expect, reason=reason, **extra)

    case("valid-knowledge", rec, cid, alice.pub, sig, "accept", "ok")
    res = {"kind": "resource", "resource_kind": "gpu", "capacity": 8, "price_per_epoch": 1000, "provider": alice.address}
    case("valid-resource-provider-field", res, canonical.cid(res), alice.pub, alice.sign(canonical.encode(res)), "accept", "ok", "provider")
    case("valid-high-s", rec, cid, alice.pub, alice.sign_high(body), "accept-for-now", "ok")
    case("cid-of-another-record", rec, canonical.cid(knowledge(alice.address, title="Other")), alice.pub, sig, "reject", "cid-mismatch")
    tampered = knowledge(alice.address, body="changed")
    case("tampered-record-old-cid", tampered, cid, alice.pub, sig, "reject", "cid-mismatch")
    case("tampered-record-new-cid", tampered, canonical.cid(tampered), alice.pub, sig, "reject", "bad-signature")
    case("signature-of-another-key", rec, cid, alice.pub, bob.sign(body), "reject", "bad-signature")
    case("signature-upper-case", rec, cid, alice.pub, sig.upper(), "reject", "bad-signature")
    case("signature-empty", rec, cid, alice.pub, "", "reject", "bad-signature")
    bobs = knowledge(bob.address)
    case("author-is-another-address", bobs, canonical.cid(bobs), alice.pub, alice.sign(canonical.encode(bobs)), "reject", "author-mismatch")
    case("author-field-absent", rec, cid, alice.pub, sig, "reject", "author-mismatch", "provider")
    case("author-pub-upper-case", rec, cid, alice.pub.upper(), sig, "reject", "bad-author-pub")
    case("author-pub-uncompressed", rec, cid, "04" + "11" * 64, sig, "reject", "bad-author-pub")
    case("author-pub-empty", rec, cid, "", sig, "reject", "bad-author-pub")
    case("author-pub-null", rec, cid, None, sig, "reject", "bad-author-pub")
    float_rec = dict(rec, price=0.5)
    case("record-with-float", float_rec, cid, alice.pub, sig, "reject", "non-canonical-record")
    case("record-with-lone-surrogate", dict(rec, title=utf16("d800")), cid, alice.pub, sig, "reject", "non-canonical-record")
    case("record-is-a-list", [rec], cid, alice.pub, sig, "reject", "record-not-a-dict")
    case("record-is-null", None, cid, alice.pub, sig, "reject", "record-not-a-dict")
    case("record-is-text", "text", cid, alice.pub, sig, "reject", "record-not-a-dict")
    return s


def build_attestations() -> Suite:
    s = Suite("attestations", "Attestation envelopes {record, author_pub, sig}: verify (author field binds the address, signature over the canonical record) and cid (the record's, not the envelope's).")
    alice, bob, carol = Key("alice"), Key("bob"), Key("carol")

    def case(name, record, pub, sig, expect, field="author", why=None):
        fields = {"record": tag(record), "author_pub": pub, "sig": sig, "author_field": field, "expect": expect}
        try:
            fields["cid"] = canonical.cid(record)   # the record's, not the envelope's; none if it cannot be encoded
        except canonical.CanonicalError:
            pass
        if why:
            fields["why"] = why
        s.add("attestation", name, **fields)

    rec = knowledge(alice.address)
    body = canonical.encode(rec)
    case("knowledge", rec, alice.pub, alice.sign(body), "accept")
    case("knowledge-high-s", rec, alice.pub, alice.sign_high(body), "accept-for-now", why="high-s-twin")
    res = {"kind": "resource", "resource_kind": "storage", "capacity": 1000, "price_per_epoch": 5, "provider": bob.address}
    case("resource-provider", res, bob.pub, bob.sign(canonical.encode(res)), "accept", "provider")
    work = {"kind": "pls-work-attestation", "issuance": canonical.cid({"i": 1}), "job": canonical.cid({"j": 1}),
            "job_digest": "ab" * 32, "verdict": "useful", "attester": carol.address}
    case("work-attester", work, carol.pub, carol.sign(canonical.encode(work)), "accept", "attester")
    case("tampered-record", dict(rec, title="x"), alice.pub, alice.sign(body), "reject", why="content")
    case("signed-by-another-key", rec, alice.pub, bob.sign(body), "reject", why="signature")
    case("key-of-another-author", rec, bob.pub, bob.sign(body), "reject", why="author")
    case("wrong-author-field", rec, alice.pub, alice.sign(body), "reject", "provider", why="author")
    case("public-key-upper-case", rec, alice.pub.upper(), alice.sign(body), "reject", why="notation")
    case("signature-upper-case", rec, alice.pub, alice.sign(body).upper(), "reject", why="notation")
    case("record-has-a-float", dict(rec, n=0.5), alice.pub, alice.sign(body), "reject", why="non-canonical")
    case("record-is-a-list", [1], alice.pub, alice.sign(body), "reject", why="not-a-dict")
    return s


def checkpoint(epoch: int, parent, state: str, witnesses=None) -> dict:
    rec = {"kind": "checkpoint", "epoch": epoch, "parent": parent, "state": state}
    if witnesses is not None:
        rec["witnesses"] = witnesses
    return rec


def vote(source: dict, target: dict, witness: str, network: int = 1) -> dict:
    return {"kind": "checkpoint-vote", "network": network,
            "source": {"epoch": source["epoch"], "cid": canonical.cid(source)},
            "target": {"epoch": target["epoch"], "cid": canonical.cid(target)}, "witness": witness}


def chain():
    g = checkpoint(0, None, canonical.cid({"state": "genesis"}))
    c1 = checkpoint(1, canonical.cid(g), canonical.cid({"state": 1}))
    c2 = checkpoint(2, canonical.cid(c1), canonical.cid({"state": 2}))
    c3 = checkpoint(3, canonical.cid(c2), canonical.cid({"state": 3}))
    c3b = checkpoint(3, canonical.cid(c2), canonical.cid({"state": "3b"}))
    c4 = checkpoint(4, canonical.cid(c3), canonical.cid({"state": 4}))
    return g, c1, c2, c3, c3b, c4


def build_checkpoint_votes() -> Suite:
    s = Suite("checkpoint_votes", "checkpoint-vote records: structure (vote_epochs) and the signed envelope (author field witness).")
    carol, alice = Key("carol"), Key("alice")
    g, c1, c2, c3, c3b, c4 = chain()
    for name, rec in [("genesis", g), ("epoch-1", c1), ("epoch-3-fork", c3b),
                      ("with-witnesses", checkpoint(5, canonical.cid(c4), canonical.cid({"state": 5}), sorted([carol.pub, alice.pub])))]:
        s.add("cid_of_record", f"checkpoint-{name}", record=tag(rec), cid=canonical.cid(rec), expect="accept")

    v = vote(c2, c3, carol.address)
    for name, record, epochs in [
        ("well-formed", v, [2, 3]), ("genesis-source", vote(g, c1, carol.address), [0, 1]),
        ("network-zero", vote(c2, c3, carol.address, 0), [2, 3]),
        ("target-not-after-source", vote(c3, c2, carol.address), [3, 2]),
        ("same-epoch", vote(c3, c3b, carol.address), [3, 3]),
    ]:
        s.add("vote_epochs", name, record=tag(record), epochs=epochs, expect="accept")
    bad: dict[str, object] = {
        "extra-field": dict(v, extra=1),
        "missing-witness": {k: x for k, x in v.items() if k != "witness"},
        "other-kind": dict(v, kind="knit-debit"),
        "no-kind": {k: x for k, x in v.items() if k != "kind"},
        "network-is-true": dict(v, network=True),
        "network-is-text": dict(v, network="1"),
        "witness-is-number": dict(v, witness=5),
        "source-extra-field": dict(v, source=dict(v["source"], x=1)),
        "source-missing-cid": dict(v, source={"epoch": 2}),
        "source-is-null": dict(v, source=None),
        "target-epoch-negative": dict(v, target=dict(v["target"], epoch=-1)),
        "target-epoch-true": dict(v, target=dict(v["target"], epoch=True)),
        "target-epoch-text": dict(v, target=dict(v["target"], epoch="3")),
        "target-cid-empty": dict(v, target=dict(v["target"], cid="")),
        "target-cid-number": dict(v, target=dict(v["target"], cid=3)),
        "record-is-a-list": [v],
        "record-is-null": None,
    }
    for name, record in bad.items():
        s.add("vote_epochs", f"reject-{name}", record=tag(record), epochs=None, expect="reject")

    body = canonical.encode(v)
    for name, rec_, pub, sig, expect, why in [
        ("valid", v, carol.pub, carol.sign(body), "accept", None),
        ("valid-high-s", v, carol.pub, carol.sign_high(body), "accept-for-now", "high-s-twin"),
        ("tampered-target", dict(v, target=vote(c2, c3b, carol.address)["target"]), carol.pub, carol.sign(body), "reject", "content"),
        ("signed-by-another-key", v, carol.pub, alice.sign(body), "reject", "signature"),
        ("witness-is-another-address", vote(c2, c3, alice.address), carol.pub, carol.sign(canonical.encode(vote(c2, c3, alice.address))), "reject", "author"),
    ]:
        fields = {"record": tag(rec_), "author_pub": pub, "sig": sig, "author_field": "witness", "cid": canonical.cid(rec_), "expect": expect}
        if why:
            fields["why"] = why
        s.add("attestation", f"vote-{name}", **fields)
    return s


def knit_debit(knit: str, witness: str, nonce: int = 7, sender: str = "", network: int = 1) -> dict:
    return {"kind": "knit-debit", "knit": knit, "from": sender, "network": network, "from_nonce": nonce, "witness": witness}


def build_vote_slashing() -> Suite:
    s = Suite("vote_slashing", "Evidence that a witness signed two slashable records: double vote, surround vote, double debit. False work and false attestation need re-execution and are not in v1 except for the refusal without it.")
    alice, carol, dave = Key("alice"), Key("carol"), Key("dave")
    g, c1, c2, c3, c3b, c4 = chain()
    w = carol.address

    pairs: list[tuple[str, dict, dict, object]] = [
        ("double-vote", vote(c2, c3, w), vote(c2, c3b, w), "double-vote"),
        ("double-vote-other-sources", vote(c1, c3, w), vote(c2, c3b, w), "double-vote"),
        ("surround-vote", vote(g, c4, w), vote(c1, c3, w), "surround-vote"),
        ("surround-vote-reversed", vote(c1, c3, w), vote(g, c4, w), "surround-vote"),
        ("identical-votes", vote(c2, c3, w), vote(c2, c3, w), None),
        ("different-witness", vote(c2, c3, w), vote(c2, c3b, dave.address), None),
        ("different-network", vote(c2, c3, w), vote(c2, c3b, w, 2), None),
        ("disjoint-epochs", vote(g, c1, w), vote(c2, c3, w), None),
        ("chained-votes", vote(c1, c2, w), vote(c2, c3, w), None),
        ("same-source-later-target", vote(c1, c2, w), vote(c1, c3, w), None),
        ("same-target-later-source-is-double", vote(c1, c3, w), vote(c2, c3, w), "double-vote"),
        ("equal-span-edges-not-strict", vote(c1, c4, w), vote(c1, c3, w), None),
        ("malformed-vote", dict(vote(c2, c3, w), extra=1), vote(c2, c3b, w), None),
    ]
    sender = alice.pub
    pairs += [
        ("double-debit", knit_debit("bk1", w, sender=sender), knit_debit("bk2", w, sender=sender), "double-debit"),
        ("same-knit-twice", knit_debit("bk1", w, sender=sender), knit_debit("bk1", w, sender=sender), None),
        ("debit-other-nonce", knit_debit("bk1", w, 7, sender), knit_debit("bk2", w, 8, sender), None),
        ("debit-other-witness", knit_debit("bk1", w, sender=sender), knit_debit("bk2", dave.address, sender=sender), None),
        ("debit-other-network", knit_debit("bk1", w, sender=sender), knit_debit("bk2", w, sender=sender, network=2), None),
        ("debit-other-sender", knit_debit("bk1", w, sender=sender), knit_debit("bk2", w, sender=carol.pub), None),
        ("vote-and-debit", vote(c2, c3, w), knit_debit("bk1", w, sender=sender), None),
        ("malformed-debit", dict(knit_debit("bk1", w, sender=sender), nonce=1), knit_debit("bk2", w, sender=sender), None),
        ("negative-nonce-debit", knit_debit("bk1", w, -1, sender), knit_debit("bk2", w, -1, sender), None),
    ]
    for name, a, b, offence in pairs:
        s.add("slashable_offence", name, a=tag(a), b=tag(b), offence=offence, expect="accept" if offence else "reject")

    def evidence(offence, a, b, key=carol, sigs=None, reporter=None):
        recs = sorted([a, b], key=canonical.cid)
        out = [{"record": r, "sig": (sigs or {}).get(canonical.cid(r), key.sign(canonical.encode(r)))} for r in recs]
        return {"kind": "vote-slashing", "offence": offence, "author_pub": key.pub,
                "vote_a": out[0], "vote_b": out[1], "reporter": reporter or alice.address}

    def case(name, record, expect, why=None):
        fields = {"record": tag(record), "cid": canonical.cid(record), "expect": expect}
        if why:
            fields["why"] = why
        s.add("vote_slashing", name, **fields)

    dv = (vote(c2, c3, w), vote(c2, c3b, w))
    sv = (vote(g, c4, w), vote(c1, c3, w))
    dd = (knit_debit("bk1", w, sender=sender), knit_debit("bk2", w, sender=sender))
    case("double-vote", evidence("double-vote", *dv), "accept")
    case("surround-vote", evidence("surround-vote", *sv), "accept")
    case("double-debit", evidence("double-debit", *dd), "accept")
    high = {canonical.cid(r): carol.sign_high(canonical.encode(r)) for r in dv}
    case("double-vote-high-s-signatures", evidence("double-vote", *dv, sigs=high), "accept-for-now", "high-s-twin")

    good = evidence("double-vote", *dv)
    flipped = json.loads(json.dumps(good))
    flipped["vote_a"]["sig"] = flip_bit(flipped["vote_a"]["sig"])
    case("flipped-signature-bit", flipped, "reject", "signature")
    swapped = json.loads(json.dumps(good))
    swapped["vote_b"]["sig"] = swapped["vote_a"]["sig"]
    case("second-signature-is-the-first", swapped, "reject", "signature")
    case("mislabelled-as-surround", evidence("surround-vote", *dv), "reject", "offence")
    case("mislabelled-as-double-debit", evidence("double-debit", *dv), "reject", "offence")
    case("surround-labelled-double", evidence("double-vote", *sv), "reject", "offence")
    case("unknown-offence", evidence("equivocation", *dv), "reject", "offence")
    case("empty-offence", evidence("", *dv), "reject", "offence")
    case("identical-votes", evidence("double-vote", dv[0], dv[0]), "reject", "no-offence")
    case("votes-do-not-conflict", evidence("double-vote", vote(g, c1, w), vote(c2, c3, w)), "reject", "no-offence")
    other_key = evidence("double-vote", *dv)
    other_key["author_pub"] = dave.pub
    case("author-pub-is-not-the-witness", other_key, "reject", "author")
    dave_votes = (vote(c2, c3, dave.address), vote(c2, c3b, w))
    mixed = evidence("double-vote", *dave_votes, key=carol)
    case("one-vote-by-another-witness", mixed, "reject", "author")
    upper = json.loads(json.dumps(good))
    upper["author_pub"] = upper["author_pub"].upper()
    case("author-pub-upper-case", upper, "reject", "notation")
    case("missing-vote-b", {k: x for k, x in good.items() if k != "vote_b"}, "reject", "structure")
    case("vote-a-is-null", dict(good, vote_a=None), "reject", "structure")

    # False work: one signed attestation plus the job; it is never verified without a re-execution.
    job = {"kind": "job", "code": "x"}
    att = {"kind": "pls-work-attestation", "issuance": canonical.cid({"i": 1}), "job": canonical.cid(job),
           "job_digest": "cd" * 32, "verdict": "useful", "attester": w}
    fw = {"kind": "vote-slashing", "offence": "false-work", "author_pub": carol.pub,
          "vote_a": {"record": att, "sig": carol.sign(canonical.encode(att))},
          "vote_b": {"record": job, "sig": ""}, "reporter": alice.address}
    case("false-work-without-reexecution", fw, "reject", "needs-reexecution")
    return s


# ---------------------------------------------------------------------------
# Assembly, writing, checking
# ---------------------------------------------------------------------------

def build_v1() -> dict[str, dict]:
    """Released. Never edit: add a version instead (see the module docstring)."""
    suites = [build_canonical(), build_cid(), build_keys(), build_signatures(), build_node_records(),
              build_signed_records(), build_attestations(), build_checkpoint_votes(), build_vote_slashing()]
    return {f"{suite.name}.json": suite.document(1) for suite in suites}


def repeat(head: str, fill: str, count: int) -> dict:
    """A ``cbor`` field too big to write out: bytes.fromhex(head) + bytes.fromhex(fill) * count."""
    return {"$repeat": {"head": head, "fill": fill, "count": count}}


def build_v2() -> dict[str, dict]:
    """New in v2: the decode limits. ``v1`` is untouched; a later runner version merges by case id.

    The limits are those of ``canonical.py`` (``MAX_STRING_LEN``, ``MAX_ARRAY_LEN``, ``MAX_ITEMS``): the
    largest input is accepted and the first one past it is refused. No decode happens here: the Python
    runner is what checks each case against ``canonical.decode``.
    """
    s = Suite("limits", "Decode limits: 1 MiB per string, 4,000,000 items per array or map, 1,048,576 objects per buffer.")
    max_string, max_items = 1 << 20, 1 << 20

    def head32(major: int, n: int) -> str:
        return (bytes([major << 5 | 26]) + n.to_bytes(4, "big")).hex()

    def head16(major: int, n: int) -> str:
        return (bytes([major << 5 | 25]) + n.to_bytes(2, "big")).hex()

    def accept(name, cbor, kind, length):
        s.add("decode_accept", name, cbor=cbor, check={"type": kind, "length": length}, expect="accept")

    def reject(name, cbor, why):
        s.add("decode_reject", name, cbor=cbor, expect="reject", why=why)

    accept("bytes-at-max-string-len", repeat(head32(2, max_string), "00", max_string), "bytes", max_string)
    reject("bytes-over-max-string-len", repeat(head32(2, max_string + 1), "00", max_string + 1), "string-too-long")
    accept("text-at-max-string-len", repeat(head32(3, max_string), "61", max_string), "text", max_string)
    reject("text-over-max-string-len", repeat(head32(3, max_string + 1), "61", max_string + 1), "string-too-long")

    # Objects per buffer: the container counts as one, every item (and map key and value) as one.
    accept("array-at-max-items", repeat(head32(4, max_items - 1), "00", max_items - 1), "array", max_items - 1)
    reject("array-over-max-items", repeat(head32(4, max_items), "00", max_items), "too-many-items")
    # The count spans containers: 1 + 1023 + 1023 * 1024 = 1,048,576 objects; one more leaf per inner array is over.
    inner_ok = head16(4, 1024) + "00" * 1024
    inner_over = head16(4, 1023) + "00" * 1023
    accept("nested-arrays-at-max-items", repeat(head16(4, 1023), inner_ok, 1023), "array", 1023)
    reject("nested-arrays-over-max-items", repeat(head16(4, 1024), inner_over, 1024), "too-many-items")

    # A claimed length past the cap is refused before any item is read; at the cap it is merely truncated.
    reject("array-claims-over-max-array-len", head32(4, 4_000_001), "container-too-long")
    reject("map-claims-over-max-array-len", head32(5, 4_000_001), "container-too-long")
    reject("array-claims-max-array-len-truncated", repeat(head32(4, 4_000_000), "00", 3), "truncated")
    reject("map-claims-max-array-len-truncated", repeat(head32(5, 4_000_000), "6161" + "00", 1), "truncated")
    return {"limits.json": s.document(2)}


def ref_merkle(leaves: list[bytes]) -> list[list[bytes]]:
    """Duplicate-last SHA-256 levels (``crypto.merkle_root``), from hashlib only; last is [root]."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        level = levels[-1] + ([levels[-1][-1]] if len(levels[-1]) % 2 else [])
        levels.append([hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)])
    return levels


def ref_state(items: list[dict]) -> tuple[list[dict], list[list[bytes]], dict]:
    """A checkpoint state: items sorted by leaf, the Merkle levels and the ``checkpoint-state`` record."""
    items = sorted(items, key=lambda item: hashlib.sha256(ref_encode(item)).digest())
    levels = ref_merkle([hashlib.sha256(ref_encode(item)).digest() for item in items])
    return items, levels, {"kind": "checkpoint-state", "root": levels[-1][0].hex(), "length": len(items)}


def ref_path(levels: list[list[bytes]], index: int) -> list[str]:
    path, pos = [], index
    for level in levels[:-1]:
        sibling = pos ^ 1
        path.append((level[sibling] if sibling < len(level) else level[pos]).hex())
        pos //= 2
    return path


def feed_head(author: Key, root: str, length: int, fork: int = 0) -> dict:
    body = {"ns": "knit-feed:v1", "feed": author.pub, "root": root, "length": length, "fork": fork}
    return {"feed": author.pub, "root": root, "length": length, "fork": fork, "sig": author.sign(ref_encode(body))}


def witness_set_id(network: int, keys: list[str], quorum: int) -> str:
    return ref_cid(ref_encode({"kind": "witness-set", "network": network, "witnesses": sorted(keys), "quorum": quorum}))


def build_finality_proofs() -> Suite:
    """Light-client finality proofs (#453): ``fabric.finality_proof.verify_proof`` and its JS twin."""
    s = Suite("finality_proofs", "Light-client finality proofs: a quorum of the pinned witness set signed the "
              "link from a checkpoint to its direct child, and a Merkle path puts the item under its state.")
    keys = [Key(f"witness-{i}") for i in range(4)]
    by_pub = {k.pub: k for k in keys}
    pubs = sorted(by_pub)
    quorum, network = 3, 1
    trusted = witness_set_id(network, pubs, quorum)
    author, outsider = Key("feed-author"), Key("outsider")

    head = feed_head(author, hashlib.sha256(b"entries").hexdigest(), 12)
    notes = [{"kind": "note", "epoch": 2, "i": i} for i in range(5)]
    items, levels, state = ref_state(notes + [head])

    g = checkpoint(0, None, ref_cid(ref_encode({"state": "genesis"})))
    c1 = checkpoint(1, ref_cid(ref_encode(g)), ref_cid(ref_encode({"state": 1})))

    def signed(cp: dict, child: dict, signers) -> list[list[str]]:
        return [[k.pub, k.sign(ref_encode(vote(cp, child, k.address, network)))]
                for k in sorted(signers, key=lambda k: k.pub)]

    def proof(leaf: dict, *, at: dict = None, child: dict = None, st=None, signers=None, **over) -> dict:
        its, lv, rec = st or (items, levels, state)
        cp = at or checkpoint(2, ref_cid(ref_encode(c1)), ref_cid(ref_encode(rec)))
        child = child or checkpoint(cp["epoch"] + 1, ref_cid(ref_encode(cp)), ref_cid(ref_encode({"state": "next"})))
        signers = [by_pub[p] for p in pubs[:quorum]] if signers is None else signers
        index = its.index(leaf) if leaf in its else 0
        body = {"kind": "finality-proof", "network": network, "witnesses": pubs, "quorum": quorum,
                "checkpoint": cp, "child": child, "votes": signed(cp, child, signers), "state": rec,
                "item": leaf, "index": index, "path": ref_path(lv, index)}
        body.update(over)
        return body

    def add(name, body, expect, reason, *, trusted_set=trusted, net=network, min_epoch=0, why=None):
        assert ref_encode(body) == canonical.encode(body), name   # the second encoder agrees
        case = s.add("finality_proof", name, proof=tag(body), trusted_set=trusted_set, network=net,
                     min_epoch=min_epoch, expect=expect, reason=reason)
        if expect == "accept":
            item = body["item"]
            case.update(epoch=body["checkpoint"]["epoch"], cid=ref_cid(ref_encode(item)),
                        kind="feed-head" if set(item) == {"feed", "root", "length", "fork", "sig"} else "record")
        if why:
            case["why"] = why

    note = next(i for i in items if i.get("kind") == "note")
    base = proof(note)
    add("record-final-at-epoch-2", base, "accept", "ok")
    add("feed-head-final-at-epoch-2", proof(head), "accept", "ok")
    last = items[-1]          # 6 leaves: index 5; the level above has 3 nodes, so it pairs with itself there
    add("last-leaf-pairs-with-itself-above", proof(last), "accept", "ok")
    single = ref_state([{"kind": "note", "only": True}])
    add("single-leaf-state-empty-path", proof(single[0][0], st=single), "accept", "ok")
    add("fresh-enough", base, "accept", "ok", min_epoch=2)
    add("every-witness-signed", proof(note, signers=keys), "accept", "ok")
    odd = ref_state(notes[:3])   # 3 leaves: index 2 pairs with itself at the leaf level
    add("odd-level-duplicate", proof(odd[0][2], st=odd), "accept", "ok")

    add("stale", base, "reject", "stale", min_epoch=3, why="the client requires final at epoch 3 or later")
    add("wrong-network", base, "reject", "wrong-network", net=2)
    add("untrusted-set", base, "reject", "untrusted-set",
        trusted_set=witness_set_id(network, [k.pub for k in keys[:3]] + [outsider.pub], quorum))
    weak = proof(note, quorum=2)
    add("quorum-at-two-thirds", weak, "reject", "weak-quorum", trusted_set=witness_set_id(network, pubs, 2),
        why="2 of 4 is not above 2/3")
    cp2 = base["checkpoint"]
    declares = checkpoint(3, ref_cid(ref_encode(cp2)), ref_cid(ref_encode({"state": "next"})), pubs[:3])
    add("child-declares-a-witness-set", proof(note, child=declares), "reject", "set-change")
    skip = checkpoint(4, ref_cid(ref_encode(cp2)), ref_cid(ref_encode({"state": "next"})))
    add("child-skips-an-epoch", proof(note, child=skip), "reject", "not-a-child")
    other_parent = checkpoint(3, ref_cid(ref_encode(c1)), ref_cid(ref_encode({"state": "next"})))
    add("child-of-another-checkpoint", proof(note, child=other_parent), "reject", "not-a-child")
    add("state-not-the-checkpoints", proof(note, state=dict(state, length=7)), "reject", "state-mismatch")
    add("item-is-a-list", proof(note, item=[note]), "reject", "not-a-record")
    add("item-not-in-the-state", proof(note, item={"kind": "note", "epoch": 2, "i": 99}), "reject", "bad-path")
    path = list(base["path"])
    path[1] = hashlib.sha256(b"x").hexdigest()
    add("sibling-changed", proof(note, path=path), "reject", "bad-path")
    add("path-too-short", proof(note, path=base["path"][:-1]), "reject", "bad-path")
    add("index-past-the-end", proof(last, index=len(items)), "reject", "bad-path",
        why="the phantom twin of the last leaf")
    add("index-of-another-leaf", proof(note, index=items.index(note) ^ 1), "reject", "bad-path")
    twin = list(proof(odd[0][2], st=odd)["path"])
    twin[0] = hashlib.sha256(b"y").hexdigest()
    add("odd-level-sibling-is-not-the-duplicate", proof(odd[0][2], st=odd, path=twin), "reject", "bad-path")

    forged = dict(head, root=hashlib.sha256(b"other entries").hexdigest())   # a head its author never signed
    fst = ref_state(notes[:2] + [forged])
    add("forged-feed-head", proof(forged, st=fst), "reject", "bad-feed-head")

    v = base["votes"]
    add("votes-unsorted", proof(note, votes=v[::-1]), "reject", "bad-vote")
    add("vote-repeated", proof(note, votes=[v[0], v[0], v[1], v[2]]), "reject", "bad-vote")
    stranger = [[outsider.pub, outsider.sign(ref_encode(vote(cp2, base["child"], outsider.address, network)))]]
    add("vote-from-outside-the-set", proof(note, votes=sorted(v[:2] + stranger)), "reject", "bad-vote")
    add("vote-not-a-pair", proof(note, votes=[v[0], v[1], v[2] + ["extra"]]), "reject", "bad-vote")
    add("two-votes-of-four", proof(note, votes=v[:2]), "reject", "too-few-votes")
    add("signature-of-another-witness", proof(note, votes=[v[0], v[1], [v[2][0], v[1][1]]]), "reject", "bad-signature")
    wrong_child = signed(cp2, other_parent, [by_pub[p] for p in pubs[:quorum]])
    add("votes-for-another-target", proof(note, votes=wrong_child), "reject", "bad-signature")

    bad = dict(base)
    del bad["path"]
    add("missing-field", bad, "reject", "malformed")
    add("witnesses-unsorted", proof(note, witnesses=pubs[::-1]), "reject", "malformed")
    add("witness-key-upper-case", proof(note, witnesses=sorted([pubs[0].upper()] + pubs[1:])), "reject", "malformed")
    add("quorum-above-the-set", proof(note, quorum=5), "reject", "malformed")
    add("path-upper-case-hex", proof(note, path=[h.upper() for h in base["path"]]), "reject", "malformed")
    add("checkpoint-without-parent", proof(note, checkpoint=dict(cp2, parent=None)), "reject", "malformed")
    add("state-root-not-hex", proof(note, state=dict(state, root="zz" * 32)), "reject", "malformed")
    add("not-a-proof", {"kind": "checkpoint", "epoch": 1}, "reject", "malformed")
    return s


def build_v3() -> dict[str, dict]:
    """New in v3: light-client finality proofs (#453). ``v1`` and ``v2`` are untouched."""
    return {"finality_proofs.json": build_finality_proofs().document(3)}


def build_ingest_signatures() -> Suite:
    """The ingest rule of protocol v2 (KIP-0002): high-s is refused for a *new* signature from the
    activation epoch on, and accepted everywhere else.

    These are new ``ingest_signature`` cases with new ids, not ``verify`` cases with ``expect:
    reject``: a later version replaces an earlier case with the same id, so a ``reject`` on a
    ``signatures/verify/high-s-*`` id would turn the historical rule of ``v1`` into a refusal.
    ``verify`` keeps accepting both spellings for replay, snapshots, finality proofs and stored
    records. Every case states the finalised epoch of the verifier, the activation epoch (``null``:
    none) and the context, and the verdict is the same in every client.
    """
    s = Suite("ingest", "Protocol v2 ingest rule: high-s is refused for a new signature from the activation epoch "
                        "(finalised epoch >= activation), accepted before it, and always accepted as history (KIP-0002).")
    alice, bob = Key("alice"), Key("bob")
    msg = canonical.encode({"ns": "conformance", "n": 9})
    low, high = alice.sign(msg), alice.sign_high(msg)
    assert low != high and check_signature(alice.pub, msg, low) and check_signature(alice.pub, msg, high)
    big = 2**53 - 1

    def case(name, sig, expect, *, finalised, activation, context, pub=alice.pub, message=msg, why=None):
        fields = {"pub": pub, "msg": message.hex(), "sig": sig, "finalised_epoch": finalised,
                  "activation_epoch": activation, "context": context, "expect": expect}
        if why:
            fields["why"] = why
        s.add("ingest_signature", name, **fields)

    # Before the activation epoch both spellings are accepted at ingest.
    case("low-s-before-activation", low, "accept", finalised=10, activation=100, context="ingest")
    case("high-s-before-activation", high, "accept", finalised=10, activation=100, context="ingest")
    case("high-s-one-epoch-before-activation", high, "accept", finalised=99, activation=100, context="ingest")
    # From the activation epoch (finalised epoch >= activation, so the epoch itself counts) high-s is refused.
    case("high-s-at-activation", high, "reject", finalised=100, activation=100, context="ingest", why="high-s")
    case("high-s-after-activation", high, "reject", finalised=101, activation=100, context="ingest", why="high-s")
    case("high-s-activation-zero", high, "reject", finalised=0, activation=0, context="ingest", why="high-s")
    case("high-s-activation-max-safe-integer", high, "reject", finalised=big, activation=big, context="ingest", why="high-s")
    case("high-s-one-before-max-safe-integer", high, "accept", finalised=big - 1, activation=big, context="ingest")
    case("low-s-at-activation", low, "accept", finalised=100, activation=100, context="ingest")
    case("low-s-after-activation", low, "accept", finalised=101, activation=100, context="ingest")
    # No activation epoch: nothing is refused, however late.
    case("high-s-no-activation", high, "accept", finalised=1_000_000, activation=None, context="ingest")
    case("low-s-no-activation", low, "accept", finalised=1_000_000, activation=None, context="ingest")
    # History is judged by verify alone: both spellings, at any epoch.
    case("high-s-historical-before-activation", high, "accept", finalised=10, activation=100, context="historical")
    case("high-s-historical-at-activation", high, "accept", finalised=100, activation=100, context="historical")
    case("high-s-historical-after-activation", high, "accept", finalised=101, activation=100, context="historical")
    case("low-s-historical-after-activation", low, "accept", finalised=101, activation=100, context="historical")
    # A signature that does not verify is refused in every context.
    other = canonical.encode({"ns": "conformance", "n": 10})
    for context in ("ingest", "historical"):
        case(f"tampered-message-{context}", low, "reject", finalised=10, activation=100, context=context,
             message=other, why="message")
        case(f"wrong-key-{context}", low, "reject", finalised=10, activation=100, context=context,
             pub=bob.pub, why="key")
    case("tampered-high-s-after-activation", flip_bit(high), "reject", finalised=101, activation=100,
         context="ingest", why="signature")
    case("upper-case-low-s-after-activation", low.upper(), "reject", finalised=101, activation=100,
         context="ingest", why="noncanonical-notation")
    case("upper-case-high-s-historical", high.upper(), "reject", finalised=101, activation=100,
         context="historical", why="noncanonical-notation")
    # The frozen live FinField ops-feed head is high-s, and stays valid as history after activation.
    feed = "02d1e7dcd40d6943af235b6726614c3a05620acb9dc472f78629145651305df68b"
    head = canonical.encode({"ns": "knit-feed:v1", "feed": feed,
                             "root": "8d05b6904d6354b46ed5c15230df29296dea68c580394ac2b08ab2f1896775d3",
                             "length": 1731, "fork": 0})
    head_sig = ("3046022100f58f771ad2598012ed4d81cca3387d31affea4a872b177386c92c9584b7c4f83022100"
                "d834aed494684be9a030fe1ce835f0a9ec70e36e7c96fdc24dd1d659fb9fbc87")
    assert check_signature(feed, head, head_sig) and canonical_low(head_sig) != head_sig
    case("live-feed-head-historical-after-activation", head_sig, "accept", finalised=101, activation=100,
         context="historical", pub=feed, message=head)
    case("live-feed-head-ingest-after-activation", head_sig, "reject", finalised=101, activation=100,
         context="ingest", pub=feed, message=head, why="high-s")
    case("live-feed-head-low-s-twin-ingest-after-activation", canonical_low(head_sig), "accept", finalised=101,
         activation=100, context="ingest", pub=feed, message=head)
    return s


def build_v4() -> dict[str, dict]:
    """New in v4: the ingest rule of protocol v2 (KIP-0002). ``v1`` to ``v3`` are untouched."""
    return {"ingest.json": build_ingest_signatures().document(4)}


BUILDERS = {"v1": build_v1, "v2": build_v2, "v3": build_v3, "v4": build_v4}
CAPABILITIES_BY_VERSION = {"v1": CAPABILITIES, "v2": {}, "v3": {}, "v4": {}}


def render(document: dict) -> bytes:
    # ensure_ascii: every non-ASCII character is a \u escape, so no reader can mangle the file.
    return (json.dumps(document, indent=1, ensure_ascii=True) + "\n").encode("ascii")


def render_version(version: str) -> dict[str, bytes]:
    documents = BUILDERS[version]()
    files = {name: render(doc) for name, doc in documents.items()}
    manifest = {
        "version": int(version[1:]),
        "generator": "tools/gen_conformance_vectors.py",
        "capabilities": CAPABILITIES_BY_VERSION[version],
        "total": sum(len(doc["cases"]) for doc in documents.values()),
        "files": {
            name: {"cases": len(documents[name]["cases"]), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files.items()
        },
    }
    files["manifest.json"] = render(manifest)
    return files


def write(version: str) -> None:
    out = VECTORS / version
    if out.exists():
        sys.exit(f"{out.relative_to(ROOT)} exists: a version is written once. Add a new version instead.")
    files = render_version(version)   # render first: a failure must not leave a half-written version behind
    out.mkdir(parents=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
    print(f"wrote {out.relative_to(ROOT)}")


def check(version: str) -> int:
    out = VECTORS / version
    status = 0
    expected = render_version(version)
    on_disk = {p.name for p in out.glob("*.json")}
    for name, data in expected.items():
        path = out / name
        if not path.exists() or path.read_bytes() != data:
            print(f"DIFFERS: {path.relative_to(ROOT)}")
            status = 1
    for name in sorted(on_disk - set(expected)):
        print(f"EXTRA: {(out / name).relative_to(ROOT)}")
        status = 1
    return status


def released(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def immutable_since(ref: str) -> int:
    """Every file of a version released at ``ref`` is still there, byte for byte; RELEASED only grows."""
    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)

    old = git("show", f"{ref}:spec/vectors/RELEASED")
    if old.returncode != 0:
        print(f"no released versions at {ref}")
        return 0
    status = 0
    now_path = VECTORS / "RELEASED"
    now = released(now_path.read_text()) if now_path.exists() else []
    for version in released(old.stdout):
        if version not in now:
            print(f"UNRELEASED: {version} is listed as released at {ref} but not now")
            status = 1
        for name in git("ls-tree", "-r", "--name-only", ref, f"spec/vectors/{version}/").stdout.split():
            before = git("show", f"{ref}:{name}").stdout.encode("utf-8")
            path = ROOT / name
            if not path.exists():
                print(f"DELETED: {name}")
                status = 1
            elif path.read_bytes() != before:
                print(f"CHANGED: {name}")
                status = 1
        for path in sorted((VECTORS / version).glob("*")) if (VECTORS / version).exists() else []:
            if git("cat-file", "-e", f"{ref}:{path.relative_to(ROOT)}").returncode != 0:
                print(f"ADDED: {path.relative_to(ROOT)} (a released version takes no new files)")
                status = 1
    if status == 0:
        print(f"released versions unchanged since {ref}: {', '.join(released(old.stdout))}")
    return status


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--version", choices=sorted(BUILDERS), help="the version to write (or the only one to check)")
    parser.add_argument("--check", action="store_true", help="regenerate in memory and compare with the files")
    parser.add_argument("--immutable-since", metavar="REF", help="fail if a version released at REF changed")
    args = parser.parse_args()
    if args.immutable_since:
        sys.exit(immutable_since(args.immutable_since))
    if args.check:
        sys.exit(max(check(v) for v in ([args.version] if args.version else sorted(BUILDERS))))
    if not args.version:
        parser.error("--version is required to write a version")
    write(args.version)


if __name__ == "__main__":
    main()
