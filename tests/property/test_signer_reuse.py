"""The signers derive their key once (``crypto.Signer``), and sign exactly as before.

``AccountNode``, ``DebitWitness`` and ``FabricNode`` used to derive the private key on every
signature (a secp256k1 scalar multiplication, more than half the cost of the signature). Each
now holds a ``Signer``. These tests pin that the derivation happens once, that what is signed
still verifies for the same key and message and is low-s, and that the public surface is the
same: the same ``pub``, the same attestation and message shapes.
"""

from __future__ import annotations

import pytest

from knitweb.core import crypto
from knitweb.fabric.node import FabricNode, _record_signable
from knitweb.ledger.finality import DebitWitness
from knitweb.ledger.node import AccountNode


@pytest.fixture
def derives(monkeypatch):
    """A list that gains one item per private-key derivation."""
    calls: list[int] = []
    real = crypto.ec.derive_private_key
    monkeypatch.setattr(crypto.ec, "derive_private_key", lambda *a: calls.append(1) or real(*a))
    return calls


@pytest.mark.property
def test_account_node_derives_each_key_once_for_all_its_knits(derives):
    s_priv, s_pub = crypto.generate_keypair()
    r_priv, r_pub = crypto.generate_keypair()
    sender = AccountNode(priv=s_priv, pub=s_pub)
    receiver = AccountNode(priv=r_priv, pub=r_pub)
    assert derives == []  # ``pub`` is given, so the constructor parses nothing
    knits = [receiver.accept(sender.propose(r_pub, "PLS", 1, 1_700_000_000 + i)) for i in range(6)]
    assert len(derives) == 2  # one per account, for twelve signatures
    for k in knits:
        assert crypto.verify(s_pub, k.signing_bytes, k.from_sig) and crypto.is_low_s(k.from_sig)
        assert crypto.verify(r_pub, k.signing_bytes, k.to_sig) and crypto.is_low_s(k.to_sig)


@pytest.mark.property
def test_account_node_signs_with_the_current_priv_if_it_is_reassigned():
    old_priv, old_pub = crypto.generate_keypair()
    new_priv, new_pub = crypto.generate_keypair()
    _, to_pub = crypto.generate_keypair()
    node = AccountNode(priv=old_priv, pub=old_pub)
    first = node.propose(to_pub, "PLS", 1, 1_700_000_000)
    node.priv, node.pub = new_priv, new_pub
    second = node.propose(to_pub, "PLS", 1, 1_700_000_001)
    assert crypto.verify(old_pub, first.signing_bytes, first.from_sig)
    assert crypto.verify(new_pub, second.signing_bytes, second.from_sig)
    assert not crypto.verify(old_pub, second.signing_bytes, second.from_sig)


@pytest.mark.property
def test_debit_witness_derives_its_key_once_for_all_its_attestations(derives):
    priv, pub = crypto.generate_keypair()
    _, s_pub = crypto.generate_keypair()
    _, r_pub = crypto.generate_keypair()
    witness = DebitWitness(priv, genesis={s_pub: {"PLS": 10**6}})
    assert witness.pub == pub and witness.address == crypto.address(pub)
    assert len(derives) == 1  # the public key and the signatures share one derivation
    atts = [
        witness.debit(s_pub, witness.network, i, f"subject-{i}", "PLS", 1, to_pub=r_pub)
        for i in range(6)
    ]
    assert len(derives) == 1
    assert all(a.verify() and a.author_pub == pub and crypto.is_low_s(a.sig) for a in atts)


@pytest.mark.property
def test_fabric_node_derives_its_key_once_for_all_its_signatures(derives):
    priv, pub = crypto.generate_keypair()
    node = FabricNode(priv=priv)
    assert node.pub == pub and node._priv == priv
    assert len(derives) == 1
    records = [{"kind": "knowledge", "n": i} for i in range(4)]
    msgs = [node._signed_record_msg(r) for r in records] + [node._signed_edge_msg(records[0])]
    head = node._sync_head()
    assert len(derives) == 1
    for msg in msgs:
        assert msg["author"] == pub
        assert crypto.verify(pub, _record_signable(msg["record"]), msg["sig"])
        assert crypto.is_low_s(msg["sig"])
    assert head.feed == pub and head.verify()
