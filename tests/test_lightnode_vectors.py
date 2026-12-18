"""The browser light node (web/lightnode.js) and pulse must agree byte for byte.

``tests/fixtures/lightnode_vectors.json`` is produced by
``tools/gen_lightnode_vectors.py``. This test pins the Python side of every
vector; ``tests/js/lightnode.test.mjs`` pins the JS side and is run from here
when ``node`` is on PATH (CI's ubuntu runner ships it).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from knitweb.core import canonical, crypto
from knitweb.fabric.feed import FeedHead, verify_entries

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
V = json.loads((FIX / "lightnode_vectors.json").read_text())


def untag(v):
    if isinstance(v, list):
        return [untag(x) for x in v]
    if isinstance(v, dict):
        if "$bytes" in v:
            return bytes.fromhex(v["$bytes"])
        if "$int" in v:
            return int(v["$int"])
        return {k: untag(x) for k, x in v.items()}
    return v


@pytest.mark.parametrize("vec", V["canonical"], ids=lambda v: v["name"])
def test_canonical_vector_matches_python(vec):
    value = untag(vec["value"])
    assert canonical.encode(value).hex() == vec["cbor"]
    assert canonical.cid(value) == vec["cid"]
    assert canonical.decode(bytes.fromhex(vec["cbor"])) == value


def test_merkle_vectors():
    for vec in V["merkle"]:
        leaves = [crypto.sha256(canonical.encode(i)) for i in range(vec["n"])]
        assert crypto.merkle_root(leaves).hex() == vec["root"]


@pytest.mark.parametrize("vec", V["secp256k1"], ids=lambda v: v["name"])
def test_secp256k1_vectors(vec):
    assert crypto.verify(vec["pub"], bytes.fromhex(vec["msg"]), vec["sig"]) is vec["valid"]


NONCANONICAL = [v for v in V["secp256k1"] if "noncanonical" in v]


def test_noncanonical_notation_vectors_are_present():
    # The JS suite checks these same entries; losing them would hide a divergence.
    assert {v["noncanonical"] for v in NONCANONICAL} == {"pub", "sig"}
    assert all(v["valid"] is False for v in NONCANONICAL)


@pytest.mark.parametrize("vec", [v for v in NONCANONICAL if v["noncanonical"] == "pub"],
                         ids=lambda v: v["name"])
def test_noncanonical_pub_has_no_address(vec):
    with pytest.raises(ValueError):
        crypto.address(vec["pub"])


def test_real_ops_feed_head_verifies():
    assert FeedHead(**V["feed_head"]["head"]).verify()


def test_feed_fixture_is_a_valid_signed_feed():
    d = FIX / "lightnode_feed"
    head = FeedHead(**json.loads((d / "head.json").read_text()))
    entries = [json.loads(line) for line in (d / "records-00001.jsonl").read_text().splitlines() if line]
    assert verify_entries(head, entries)
    assert head.root == V["feed_fixture"]["root"]


def _pub(alg: str, key_hex: str):
    raw = bytes.fromhex(key_hex)
    if alg == "ed25519":
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


@pytest.mark.parametrize("vec", V["node_records"], ids=lambda v: v["name"])
def test_light_node_records_verify_in_python(vec):
    """A Python collector can verify browser-node records with stock `cryptography`."""
    rec = dict(vec["record"])
    sig = bytes.fromhex(rec.pop("sig"))
    msg = canonical.encode(rec)
    pub = _pub(rec["pubkey"]["alg"], rec["pubkey"]["key"])
    if rec["pubkey"]["alg"] == "ed25519":
        pub.verify(sig, msg)
    else:  # WebCrypto ECDSA = raw r||s
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
    assert canonical.cid(vec["record"]) == vec["cid"]


def test_delegation_is_signed_by_a_secp256k1_owner():
    rec = dict(V["delegation"]["record"])
    sig = rec.pop("sig")
    assert crypto.verify(V["delegation"]["owner_pub"], canonical.encode(rec), sig)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_light_node_suite():
    proc = subprocess.run(
        ["node", "--test", str(ROOT / "tests" / "js" / "lightnode.test.mjs")],
        cwd=ROOT, capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stdout[-4000:] + proc.stderr[-2000:]
