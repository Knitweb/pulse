"""Owner resolution from a node-signed profile and an owner-signed delegation."""

import json
from pathlib import Path

import pytest

from knitweb.core import crypto
from knitweb.p2p.owner import (
    delegation_record,
    did_key,
    profile_record,
    pub_from_did_key,
    resolve_owner,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures" / "lightnode_vectors.json").read_text()
)


def _records(not_before=0, expires=1000):
    owner_priv, owner_pub = crypto.generate_keypair()
    node_priv, node_pub = crypto.generate_keypair()
    delegation = delegation_record(owner_priv, node_pub, not_before=not_before, expires=expires)
    return profile_record(node_priv, delegation, created_at=1), delegation, node_pub, owner_pub


@pytest.mark.property
def test_did_key_round_trips_and_matches_the_lightnode_owner_vector():
    _, pub = crypto.generate_keypair()
    assert did_key(pub).startswith("did:key:zQ3s") and pub_from_did_key(did_key(pub)) == pub
    vec = VECTORS["delegation"]
    assert pub_from_did_key(vec["record"]["owner"]) == vec["owner_pub"]
    # The browser node in that vector has an Ed25519 key: not a secp256k1 node key.
    with pytest.raises(ValueError):
        pub_from_did_key(vec["record"]["node_id"])


@pytest.mark.property
def test_resolves_the_owner_of_a_node_with_profile_and_delegation():
    profile, delegation, node_pub, owner_pub = _records()
    assert resolve_owner(profile, delegation, 500) == (crypto.address(node_pub), did_key(owner_pub))


@pytest.mark.property
@pytest.mark.parametrize("now", [-1, 1000])
def test_delegation_outside_its_validity_does_not_resolve(now):
    profile, delegation, _, _ = _records()
    assert resolve_owner(profile, delegation, now) is None


@pytest.mark.property
def test_node_must_name_the_delegation_in_its_own_profile():
    profile, _, node_pub, _ = _records()
    # Another owner signs a delegation claiming this node; the node never named it.
    claim = delegation_record(crypto.generate_keypair()[0], node_pub, not_before=0, expires=1000)
    assert resolve_owner(profile, claim, 500) is None


@pytest.mark.property
@pytest.mark.parametrize("record,field,value", [
    ("profile", "status", "withdrawn"),
    ("profile", "created_at", 2),            # breaks the node signature
    ("delegation", "expires", 2000),         # breaks the owner signature and the CID
    ("profile", "pubkey", {"alg": "ed25519", "key": "00"}),
])
def test_altered_or_inactive_records_do_not_resolve(record, field, value):
    profile, delegation, _, _ = _records()
    if record == "profile":
        profile = {**profile, field: value}
    else:
        delegation = {**delegation, field: value}
    assert resolve_owner(profile, delegation, 500) is None


@pytest.mark.property
def test_malformed_records_never_raise():
    profile, delegation, _, _ = _records()
    for bad in (None, [], {"type": "node-profile"}, {**profile, "node_id": 7}):
        assert resolve_owner(bad, delegation, 500) is None
    assert resolve_owner(profile, {**delegation, "owner": "did:key:zzz"}, 500) is None
    # The node names a delegation that carries no owner signature.
    node_priv, node_pub = crypto.generate_keypair()
    claim = delegation_record(crypto.generate_keypair()[0], node_pub, not_before=0, expires=1000)
    unsigned = {k: v for k, v in claim.items() if k != "sig"}
    assert resolve_owner(profile_record(node_priv, unsigned, created_at=1), unsigned, 500) is None
