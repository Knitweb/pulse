"""One notation per key: verify/address accept only the canonical hex form.

Public keys are 33-byte compressed points and signatures DER bytes, both written
as lowercase hex without whitespace (exactly what ``crypto`` emits). Other
spellings of the same key are refused, so a key maps to one peer id, one address
and one reputation entry everywhere those are keyed on the hex string.
"""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from knitweb.core import crypto
from knitweb.fabric import feed as feedmod
from knitweb.fabric.equivocation import prove_equivocation
from knitweb.fabric.node import FabricNode, FabricNodeError, _record_signable
from knitweb.ledger import knit as knitmod
from knitweb.ledger import knitweb as kw
from knitweb.p2p import identity
from knitweb.p2p.identity import SeenProofCache, make_id_proof, verify_id_proof
from knitweb.p2p.peer_identity_gate import GateDecision, IdentitySource, PeerIdentityGate
from knitweb.p2p.reputation import Offense, PeerReputation

MSG = b"knitweb-key-notation"


def _uncompressed(pub_hex: str) -> str:
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(pub_hex))
    return pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    ).hex()


def _notations(pub_hex: str) -> dict:
    return {
        "upper": pub_hex.upper(),
        "spaced": " ".join(pub_hex[i:i + 2] for i in range(0, len(pub_hex), 2)),
        "trailing_newline": pub_hex + "\n",
        "uncompressed": _uncompressed(pub_hex),
    }


NOTATIONS = ["upper", "spaced", "trailing_newline", "uncompressed"]


# --------------------------------------------------------------- core crypto
@pytest.mark.property
@pytest.mark.parametrize("notation", NOTATIONS)
def test_verify_accepts_only_canonical_pubkey_notation(notation):
    priv, pub = crypto.generate_keypair()
    sig = crypto.sign(priv, MSG)
    assert crypto.verify(pub, MSG, sig)
    alt = _notations(pub)[notation]
    assert alt != pub
    assert not crypto.verify(alt, MSG, sig)


@pytest.mark.property
def test_verify_accepts_only_lowercase_signature_hex():
    priv, pub = crypto.generate_keypair()
    sig = crypto.sign(priv, MSG)
    assert crypto.verify(pub, MSG, sig)
    assert not crypto.verify(pub, MSG, sig.upper())
    assert not crypto.verify(pub, MSG, " ".join(sig[i:i + 2] for i in range(0, len(sig), 2)))
    assert not crypto.verify(pub, MSG, sig + "\n")


@pytest.mark.property
def test_verify_returns_false_for_non_string_inputs():
    priv, pub = crypto.generate_keypair()
    sig = crypto.sign(priv, MSG)
    assert not crypto.verify(bytes.fromhex(pub), MSG, sig)
    assert not crypto.verify(pub, MSG, bytes.fromhex(sig))


@pytest.mark.property
@pytest.mark.parametrize("notation", NOTATIONS)
def test_address_rejects_noncanonical_pubkey_notation(notation):
    _priv, pub = crypto.generate_keypair()
    with pytest.raises(ValueError):
        crypto.address(_notations(pub)[notation])


@pytest.mark.property
def test_address_unchanged_for_canonical_keys():
    """Existing addresses are stable: same bytes in, same address out."""
    g = crypto.public_from_private("00" * 31 + "01")
    assert g == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert crypto.address(g) == "pls1acy42csow3i45jplfch3ir2kyqb6vmceaa"
    k = crypto.public_from_private("11" * 32)
    assert k == "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
    assert crypto.address(k) == "pls1acgjmtdc45sccnrjuokpyucp6edu5yidvm"


# --------------------------------------------------------------- p2p identity
@pytest.mark.property
@pytest.mark.parametrize("notation", NOTATIONS)
def test_id_proof_verifies_only_under_canonical_key(notation):
    priv, pub = crypto.generate_keypair()
    proof = make_id_proof(priv, timestamp=1000, binding=b"b")
    assert verify_id_proof(proof, now=1000, binding=b"b") == identity.node_peer_id(pub)
    alt = identity.PiggybackProof(
        pubkey=_notations(pub)[notation], nonce=proof.nonce, timestamp=proof.timestamp,
        sig=proof.sig, binding=proof.binding,
    )
    assert verify_id_proof(alt, now=1000, binding=b"b") is None


@pytest.mark.property
def test_seen_proof_cache_sees_one_key_notation():
    priv, pub = crypto.generate_keypair()
    cache = SeenProofCache()
    proof = make_id_proof(priv, timestamp=1000, binding=b"conn")
    assert verify_id_proof(proof, now=1000, binding=b"conn")
    assert cache.check_and_record(proof, now=1000, window=60)
    recased = identity.PiggybackProof(
        pubkey=pub.upper(), nonce=proof.nonce, timestamp=proof.timestamp,
        sig=proof.sig, binding=proof.binding,
    )
    assert verify_id_proof(recased, now=1001, binding=b"conn") is None


@pytest.mark.property
def test_banned_node_key_has_no_second_identity_under_recased_key():
    """A re-cased key does not resolve to a fresh ``node:`` identity.

    The canonical key stays banned; the re-cased proof does not verify, so the
    gate treats the connection as an unproven carrier (its normal fallback).
    """
    rep = PeerReputation()
    gate = PeerIdentityGate(rep)
    priv, pub = crypto.generate_keypair()
    node_key = identity.node_peer_id(pub)
    for _ in range(100):
        if rep.penalize(node_key, Offense.INVALID_SIGNATURE):
            break
    assert rep.is_banned(node_key)
    proof = make_id_proof(priv, timestamp=1000, binding=b"")
    assert gate.resolve("tcp:198.51.100.1", proof=proof, now=1000).decision == GateDecision.REJECT
    recased = identity.PiggybackProof(
        pubkey=pub.upper(), nonce=proof.nonce, timestamp=proof.timestamp,
        sig=proof.sig, binding=proof.binding,
    )
    verdict = gate.resolve("tcp:198.51.100.2", proof=recased, now=1000)
    assert verdict.source == IdentitySource.CARRIER
    assert verdict.pubkey is None
    assert verdict.rep_key == "tcp:198.51.100.2"


# --------------------------------------------------------------- ledger
@pytest.mark.property
def test_knit_to_same_key_in_other_notation_is_invalid():
    priv, pub = crypto.generate_keypair()
    k = knitmod.build(pub, pub.upper(), "PLS", 1, 0, 1000)
    k = knitmod.sign_to(knitmod.sign_from(k, priv), priv)
    ok, _reason = kw.validate_knit(k)
    assert not ok


# --------------------------------------------------------------- fabric
def _envelope(priv, pub, record, author=None):
    return {
        "kind": "fabric-record",
        "author": author or pub,
        "record": record,
        "sig": crypto.sign(priv, _record_signable(record)),
    }


def _equivocation_report(priv, pub):
    heads = [
        feedmod.FeedHead(
            feed=pub, root=root, length=1, fork=0,
            sig=crypto.sign(priv, feedmod._head_signable(pub, root, 1, 0)),
        )
        for root in ("aa" * 32, "bb" * 32)
    ]
    report = prove_equivocation(heads[0], heads[1], reporter="pls1reporter")
    assert report is not None
    return report.to_record()


@pytest.mark.property
def test_quarantine_holds_across_key_notation():
    node = FabricNode()
    priv, pub = crypto.generate_keypair()
    rpriv, rpub = crypto.generate_keypair()
    node._ingest_signed(_envelope(rpriv, rpub, _equivocation_report(priv, pub)))
    assert node.reputation.is_banned(pub)
    rec = {"kind": "note", "text": "one", "author": crypto.address(pub)}
    assert node._ingest_signed(_envelope(priv, pub, rec)) is False
    rec2 = {"kind": "note", "text": "two", "author": crypto.address(pub)}
    with pytest.raises(FabricNodeError):
        node._ingest_signed(_envelope(priv, pub, rec2, author=pub.upper()))
