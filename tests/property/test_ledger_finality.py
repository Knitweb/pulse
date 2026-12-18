"""Provisional credit until attested: received value is spendable only once a witness quorum
confirms the sender's debit."""
from __future__ import annotations

import pytest

from knitweb import store
from knitweb.core import crypto
from knitweb.ledger import knit as K
from knitweb.ledger import knitweb as kw
from knitweb.ledger.braid import BraidError
from knitweb.ledger.finality import (
    DebitAttestation,
    DebitWitness,
    FinalityError,
    FinalityPolicy,
    count_confirmations,
)
from knitweb.ledger.node import AccountNode


def _signed(sender, receiver, amount, nonce=0, from_pub=None):
    k = K.build(from_pub or sender.pub, receiver.pub, "PLS", amount, nonce, 1000)
    return K.sign_to(K.sign_from(k, sender.priv), receiver.priv)


def _witnesses(n, genesis):
    return [DebitWitness(crypto.generate_keypair()[0], genesis=genesis) for _ in range(n)]


def _policy(witnesses, quorum=None):
    return FinalityPolicy([w.pub for w in witnesses], quorum=quorum)


@pytest.mark.property
def test_remote_credit_is_pending_and_not_spendable():
    a = AccountNode(genesis_balances={"PLS": 10})
    b, c = AccountNode(), AccountNode()
    b.apply_received(_signed(a, b, 10))
    assert b.balance("PLS") == 0 and b.pending_balance("PLS") == 10
    with pytest.raises(ValueError, match="overdraft"):
        b.transfer_to(c, "PLS", 1, timestamp=2)


@pytest.mark.property
def test_local_transfer_is_confirmed_at_once():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    a.transfer_to(b, "PLS", 4, timestamp=1)
    assert b.balance("PLS") == 4 and b.pending == {}


@pytest.mark.property
def test_sender_without_matching_debit_leaves_credit_pending():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    b.apply_received(_signed(a, b, 10), sender=a)  # a never applied the debit
    assert b.balance("PLS") == 0 and b.pending_balance("PLS") == 10


@pytest.mark.property
def test_confirmed_credit_never_exceeds_sender_balance():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    witnesses = _witnesses(3, {a.pub: {"PLS": 10}})
    b.finality = _policy(witnesses)
    knits = [_signed(a, b, 10, nonce=n) for n in range(3)]
    for k in knits:
        b.apply_received(k)
    assert b.pending_balance("PLS") == 30
    b.confirm_received(knits[0].id, [w.attest_debit(knits[0]) for w in witnesses])
    for k, reason in ((knits[1], "overdraft"), (knits[2], "next nonce")):
        for w in witnesses:
            with pytest.raises(FinalityError, match=reason):
                w.attest_debit(k)
        with pytest.raises(FinalityError):
            b.confirm_received(k.id, [])
    assert b.balance("PLS") == 10


@pytest.mark.property
def test_one_sender_nonce_confirms_for_one_receiver_only():
    a = AccountNode(genesis_balances={"PLS": 10})
    b, c = AccountNode(), AccountNode()
    witnesses = _witnesses(4, {a.pub: {"PLS": 10}})
    kb, kc = _signed(a, b, 10), _signed(a, c, 10)
    b.finality = c.finality = _policy(witnesses)          # default quorum: 3 of 4
    b.apply_received(kb)
    c.apply_received(kc)
    # The sender shows kb to three witnesses and kc to the fourth.
    b.confirm_received(kb.id, [w.attest_debit(kb) for w in witnesses[:3]])
    for w in witnesses[:3]:
        with pytest.raises(FinalityError, match="already attested"):
            w.attest_debit(kc)
    with pytest.raises(FinalityError, match="1 of 3"):
        c.confirm_received(kc.id, [witnesses[3].attest_debit(kc)])
    a.apply_sent(kb)
    assert a.balance("PLS") + b.balance("PLS") + c.balance("PLS") == 10


@pytest.mark.property
def test_non_canonical_sender_key_is_not_credited():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    b.apply_received(_signed(a, b, 10))
    with pytest.raises(kw.KnitwebError):
        b.apply_received(_signed(a, b, 10, from_pub=a.pub.upper()))
    assert b.balance("PLS") + b.pending_balance("PLS") <= 10


@pytest.mark.property
def test_default_quorum_is_bft_supermajority():
    for n, want in ((1, 1), (3, 3), (4, 3), (7, 5)):
        assert _policy(_witnesses(n, {})).required == want
    assert _policy(_witnesses(4, {}), quorum=1).required == 1
    with pytest.raises(ValueError):
        _policy(_witnesses(2, {}), quorum=3)
    with pytest.raises(ValueError):
        _policy(_witnesses(2, {}), quorum=0)
    with pytest.raises(ValueError):
        FinalityPolicy([])


@pytest.mark.property
def test_only_distinct_trusted_matching_attestations_count():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    trusted = _witnesses(2, {a.pub: {"PLS": 10}})
    outsider = _witnesses(1, {a.pub: {"PLS": 10}})[0]
    k = _signed(a, b, 5)
    other = _signed(a, b, 5, nonce=1)
    policy = _policy(trusted)
    att = trusted[0].attest_debit(k)
    assert count_confirmations(k, [att, att, trusted[0].attest_debit(k)], policy) == 1
    assert count_confirmations(k, [outsider.attest_debit(k)], policy) == 0
    assert count_confirmations(other, [att], policy) == 0
    tampered = DebitAttestation(dict(att.record, from_nonce=1), att.author_pub, att.sig)
    assert count_confirmations(other, [tampered], policy) == 0


@pytest.mark.property
def test_malformed_attestations_are_skipped():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    ws = _witnesses(1, {a.pub: {"PLS": 10}})
    k = _signed(a, b, 5)
    good = ws[0].attest_debit(k)
    junk = [None, object(), DebitAttestation(good.record, [good.author_pub], good.sig),
            DebitAttestation(good.record, good.author_pub.upper(), good.sig),
            DebitAttestation("not-a-record", good.author_pub, good.sig)]
    assert count_confirmations(k, junk + [good], _policy(ws)) == 1


@pytest.mark.property
def test_without_witness_policy_credit_stays_pending():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    k = _signed(a, b, 10)
    b.apply_received(k)
    with pytest.raises(FinalityError, match="no witness set"):
        b.confirm_received(k.id, [])
    assert b.pending_balance("PLS") == 10


@pytest.mark.property
def test_same_knit_cannot_be_received_twice():
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    k = _signed(a, b, 10)
    b.apply_received(k)
    with pytest.raises(BraidError):
        b.apply_received(k)


@pytest.mark.property
def test_witness_tracks_received_funds_for_onward_spend():
    a = AccountNode(genesis_balances={"PLS": 10})
    b, c = AccountNode(), AccountNode()
    w = DebitWitness(crypto.generate_keypair()[0], genesis={a.pub: {"PLS": 10}})
    b.finality = c.finality = _policy([w])
    k1 = _signed(a, b, 10)
    b.apply_received(k1)
    b.confirm_received(k1.id, [w.attest_debit(k1)])
    k2 = c.accept(b.propose(c.pub, "PLS", 6, timestamp=2))
    b.apply_sent(k2)
    c.apply_received(k2)
    c.confirm_received(k2.id, [w.attest_debit(k2)])
    assert (b.balance("PLS"), c.balance("PLS")) == (4, 6)


@pytest.mark.property
def test_pending_credit_survives_restart(tmp_path):
    a = AccountNode(genesis_balances={"PLS": 10})
    b = AccountNode()
    k = _signed(a, b, 7)
    b.apply_received(k)
    path = str(tmp_path / "b.cbor")
    store.save_node(b, path)
    restored = store.load_node(path)
    assert restored.pending_balance("PLS") == 7 and restored.balance("PLS") == 0
    w = DebitWitness(crypto.generate_keypair()[0], genesis={a.pub: {"PLS": 10}})
    restored.finality = _policy([w])
    restored.confirm_received(k.id, [w.attest_debit(k)])
    assert restored.balance("PLS") == 7
