"""Generate the golden vectors shared by the browser light node and pulse.

Writes ``tests/fixtures/lightnode_vectors.json`` and a tiny signed feed under
``tests/fixtures/lightnode_feed/``. Both sides test against these files:

* ``tests/js/lightnode.test.mjs`` checks that ``web/lightnode.js`` produces the
  same canonical bytes, CIDs, Merkle roots and signature verdicts.
* ``tests/test_lightnode_vectors.py`` checks that the fixture still matches
  ``knitweb.core.canonical`` / ``knitweb.core.crypto``.

ECDSA signing is randomised, so the signature vectors are *frozen*: re-running
this script produces different (equally valid) signatures. Only re-run it when
the vector set itself must change. The non-canonical notation cases are derived
from the frozen ``valid`` vector (:func:`noncanonical_secp_vectors`), so they can
be added to an existing fixture without re-signing anything.

Values that JSON cannot carry are tagged: ``{"$bytes": "<hex>"}`` for byte
strings and ``{"$int": "<decimal>"}`` for integers outside the 53-bit range.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from knitweb.core import canonical, crypto
from knitweb.fabric.feed import Feed

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "lightnode_vectors.json"
FEED_DIR = ROOT / "tests" / "fixtures" / "lightnode_feed"

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def did_key(codec: bytes, pub: bytes) -> str:
    return "did:key:z" + b58(codec + pub)


def tag(v):
    """Python value -> JSON-safe tagged value."""
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, int):
        return v if -(2**53) < v < 2**53 else {"$int": str(v)}
    if isinstance(v, list):
        return [tag(x) for x in v]
    if isinstance(v, dict):
        return {k: tag(x) for k, x in v.items()}
    return v


CANONICAL_VALUES = {
    "zero": 0, "one": 1, "u23": 23, "u24": 24, "u255": 255, "u256": 256,
    "u65535": 65535, "u65536": 65536, "u32max": 2**32 - 1, "u32plus": 2**32,
    "safe_max": 2**53 - 1, "u63": 2**63, "u64max": 2**64 - 1,
    "neg1": -1, "neg24": -24, "neg25": -25, "neg_i64min": -(2**63), "neg_i64min_minus1": -(2**64),
    "str_empty": "", "str_a": "a", "str_unicode": "\u00fc\u20ac\U0001F600", "str_300": "k" * 300,
    "bytes_empty": b"", "bytes_two": b"\x01\x02", "bytes_300": bytes(range(256)) + bytes(44),
    "true": True, "false": False, "null": None,
    "list_empty": [], "list_nested": [1, [2, 3], "x"],
    "map_empty": {}, "map_order": {"b": 1, "a": 2, "aa": 3, "B": 4, "\u00e9": 5},
    "record": {
        "type": "node-profile", "ns": "knitweb-lightnode:v1", "kind": "browser-light",
        "budget": {"duty_pct": 5, "max_threads": 1}, "jobs": ["verify", "heartbeat"],
        "schedule": {"idle_only": True, "charging_only": True}, "prev": None,
        "created_at": 1797552000000, "blob": b"\xde\xad\xbe\xef",
    },
}


def secp_vectors() -> list[dict]:
    priv, pub = crypto.generate_keypair()
    _, other_pub = crypto.generate_keypair()
    msg = canonical.encode({"ns": "lightnode-test", "n": 7})
    sig = crypto.sign(priv, msg)
    tampered = canonical.encode({"ns": "lightnode-test", "n": 8})
    base = [
        {"name": "valid", "pub": pub, "msg": msg.hex(), "sig": sig, "valid": True},
        {"name": "tampered_msg", "pub": pub, "msg": tampered.hex(), "sig": sig, "valid": False},
        {"name": "wrong_key", "pub": other_pub, "msg": msg.hex(), "sig": sig, "valid": False},
        {"name": "truncated_sig", "pub": pub, "msg": msg.hex(), "sig": sig[:-2], "valid": False},
    ]
    return base + noncanonical_secp_vectors(base[0])


def noncanonical_secp_vectors(valid: dict) -> list[dict]:
    """Other spellings of the ``valid`` vector's key and signature (#384, #397).

    Same key, message and signature bytes, written in a notation ``crypto`` does
    not emit. ``crypto.verify`` and the light node's ``secp256k1Verify`` must both
    refuse every one. ``noncanonical`` says which field is respelled. Derived from
    the frozen ``valid`` vector, so they can be added without re-signing.
    """
    pub, sig = valid["pub"], valid["sig"]
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(pub))
    uncompressed = point.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    respelled = [
        ("pub_upper", "pub", pub.upper()),
        ("pub_mixed_case", "pub", pub[:34] + pub[34:].upper()),
        ("pub_uncompressed", "pub", uncompressed.hex()),
        ("pub_spaced", "pub", " ".join(pub[i:i + 2] for i in range(0, len(pub), 2))),
        ("pub_trailing_newline", "pub", pub + "\n"),
        ("sig_upper", "sig", sig.upper()),
        ("sig_trailing_newline", "sig", sig + "\n"),
    ]
    out = []
    for name, field, value in respelled:
        assert value != valid[field], name
        vec = dict(valid, name=name, valid=False, noncanonical=field)
        vec[field] = value
        out.append(vec)
    return out


# A real, public head of the FinField ops feed (frozen) — a live-data vector.
OPS_HEAD = {
    "feed": "02d1e7dcd40d6943af235b6726614c3a05620acb9dc472f78629145651305df68b",
    "root": "8d05b6904d6354b46ed5c15230df29296dea68c580394ac2b08ab2f1896775d3",
    "length": 1731,
    "fork": 0,
    "sig": "3046022100f58f771ad2598012ed4d81cca3387d31affea4a872b177386c92c9584b7c4f83022100d834aed494684be9a030fe1ce835f0a9ec70e36e7c96fdc24dd1d659fb9fbc87",
}


def node_record_vectors() -> list[dict]:
    body = {
        "type": "node-profile", "ns": "knitweb-lightnode:v1", "version": 1,
        "kind": "browser-light", "channel": "web", "jobs": ["verify", "heartbeat"],
        "budget": {"duty_pct": 5, "max_threads": 1},
        "schedule": {"idle_only": True, "charging_only": True},
        "platform": {"brand": "unknown", "platform": "macOS"},
        "software": "knitweb-lightnode/0.1.0", "status": "active",
        "delegation": None, "prev": None, "created_at": 1797552000000,
    }
    out = []
    # Ed25519 from a fixed seed (deterministic signature).
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    node_id = did_key(b"\xed\x01", pub)
    b = dict(body, node_id=node_id, pubkey={"alg": "ed25519", "key": pub.hex()})
    out.append({"name": "ed25519", "record": dict(b, sig=sk.sign(canonical.encode(b)).hex())})
    # ECDSA P-256 (WebCrypto signature format = raw r||s, 64 bytes).
    pk = ec.derive_private_key(0x1234567, ec.SECP256R1())
    pub = pk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    comp = pk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    node_id = did_key(b"\x80\x24", comp)
    b = dict(body, node_id=node_id, pubkey={"alg": "ecdsa-p256", "key": pub.hex()})
    r, s = decode_dss_signature(pk.sign(canonical.encode(b), ec.ECDSA(hashes.SHA256())))
    out.append({"name": "ecdsa-p256", "record": dict(b, sig=(r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex())})
    for v in out:
        v["cid"] = canonical.cid(v["record"])
    return out


def delegation_vector() -> dict:
    """An owner (secp256k1 wallet key as did:key) delegates to the ed25519 node above."""
    priv, pub = crypto.generate_keypair()
    sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
    node_pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    body = {
        "type": "node-delegation", "ns": "knitweb-lightnode:v1",
        "owner": did_key(b"\xe7\x01", bytes.fromhex(pub)),
        "node_id": did_key(b"\xed\x01", node_pub),
        "jobs": ["verify", "heartbeat"], "not_before": 1797552000000, "expires": 1829088000000,
    }
    rec = dict(body, sig=crypto.sign(priv, canonical.encode(body)))
    return {"record": rec, "cid": canonical.cid(rec), "owner_pub": pub, "valid": True}


def write_feed() -> dict:
    feed = Feed.create()
    entries = [{"i": i, "kind": "ops-sample", "value": i * 1000, "tag": f"t{i % 3}"} for i in range(21)]
    head = feed.extend(entries)
    FEED_DIR.mkdir(parents=True, exist_ok=True)
    (FEED_DIR / "head.json").write_text(json.dumps(
        {"feed": head.feed, "root": head.root, "length": head.length, "fork": head.fork, "sig": head.sig}, indent=1) + "\n")
    (FEED_DIR / "MANIFEST.json").write_text(json.dumps(
        {"publisher": crypto.address(head.feed), "shards": ["records-00001.jsonl"], "records": len(entries)}, indent=1) + "\n")
    (FEED_DIR / "records-00001.jsonl").write_text(
        "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries))
    return {"root": head.root, "length": head.length}


def main() -> None:
    vectors = {
        "canonical": [
            {"name": k, "value": tag(v), "cbor": canonical.encode(v).hex(), "cid": canonical.cid(v)}
            for k, v in CANONICAL_VALUES.items()
        ],
        "merkle": [
            {"n": n, "root": crypto.merkle_root([crypto.sha256(canonical.encode(i)) for i in range(n)]).hex()}
            for n in (0, 1, 2, 3, 5, 8)
        ],
        "secp256k1": secp_vectors(),
        "feed_head": {"head": OPS_HEAD, "valid": True},
        "node_records": node_record_vectors(),
        "delegation": delegation_vector(),
        "feed_fixture": write_feed(),
    }
    OUT.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
