"""Lock and burn, and the attester bond (#410 R2, #412 R4).

A lock moves PLS out of every balance into the witnesses' lock books. It leaves them by rule
only: released after its epoch with no evidence against the key, or burned on a slash or an
exposure. Every witness view keeps ``genesis + funded = circulating + locked + burned``.
"""

from __future__ import annotations

import random

import pytest

from knitweb.core import crypto
from knitweb.fabric.attest import attest
from knitweb.fabric.checkpoint import Checkpoint, CheckpointError, FinalityGadget
from knitweb.fabric.equivocation import prove_false_work
from knitweb.ledger.braid import BraidError
from knitweb.ledger.finality import DebitWitness, FinalityError, FinalityPolicy, count_confirmations
from knitweb.ledger.lock import (
    ATTESTER_BOND,
    Lock,
    LockBook,
    confirm_release,
    exposure_record,
    lock_funds,
    release_id,
)
from knitweb.ledger.node import AccountNode
from knitweb.pouw.job import SynapticCompileJob, execute, job_record_contradicts

NET = 7
TS = 1_700_000_000_000


def _web(n=4, genesis=None):
    """``n`` witnesses (quorum ⌊2n/3⌋+1) with their lock books, and a policy for accounts."""
    witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis=genesis, network=NET)
                 for _ in range(n)]
    books = [LockBook(w) for w in witnesses]
    policy = FinalityPolicy(frozenset(w.pub for w in witnesses))
    return witnesses, books, policy


def _account(policy, amount=100):
    priv, pub = crypto.generate_keypair()
    return AccountNode(priv, pub, genesis_balances={"PLS": amount}, network=NET, finality=policy)


def _genesis(*accounts):
    return {a.pub: {"PLS": a.balance()} for a in accounts}


def _setup(n=4, amounts=(100,)):
    probe = FinalityPolicy(frozenset({crypto.generate_keypair()[1]}))
    accounts = [_account(probe, a) for a in amounts]
    witnesses, books, policy = _web(n, _genesis(*accounts))
    for a in accounts:
        a.finality = policy
    return accounts, witnesses, books, policy


@pytest.mark.property
def test_a_lock_is_spendable_by_nobody_and_released_after_its_epoch():
    (alice,), witnesses, books, policy = _setup()
    lock = lock_funds(alice, 40, purpose=ATTESTER_BOND, until=3, timestamp=TS)
    assert alice.balance() == 60 and alice.nonce == 1
    debits = [b.lock(lock) for b in books]
    assert all(b.supply().locked == 40 and b.supply().circulating == 60 for b in books)
    assert all(w.balance(alice.pub) == 60 for w in witnesses)

    # Nobody can move it: the owner's next Knit can spend 60 at most, and the lock's own
    # nonce cannot carry a Knit any more.
    bob = _account(policy, 0)
    knit = alice.propose(bob.pub, "PLS", 61, TS)
    with pytest.raises(FinalityError, match="balance"):
        witnesses[0].attest_debit(bob.accept(knit))

    # Before its epoch is finalised it stays locked.
    with pytest.raises(FinalityError, match="until epoch 3"):
        books[0].release(lock.cid, finalised_epoch=2)
    releases = [b.release(lock.cid, finalised_epoch=3) for b in books[:2]]
    with pytest.raises(FinalityError, match="2 of 3"):
        confirm_release(alice, lock, releases)
    releases.append(books[2].release(lock.cid, finalised_epoch=4))
    confirm_release(alice, lock, releases)
    assert alice.balance() == 100
    with pytest.raises(BraidError):
        confirm_release(alice, lock, releases)   # one credit per lock
    assert books[0].release(lock.cid, finalised_epoch=9) == releases[0]   # idempotent
    for b in books[:3]:
        s = b.supply()
        assert (s.circulating, s.locked, s.burned) == (100, 0, 0) and s.conserved
    assert debits[0].record["knit"] == lock.cid and debits[0].record["from_nonce"] == 0


@pytest.mark.property
def test_a_lock_and_a_knit_for_one_nonce_are_a_double_debit():
    (alice,), witnesses, books, policy = _setup()
    lock = lock_funds(alice, 10, purpose="test", until=1, timestamp=TS)
    att = books[0].lock(lock)
    assert books[0].lock(lock) == att   # the same lock again
    bob = _account(policy, 0)
    from knitweb.ledger.knit import build, sign_from
    replay = bob.accept(sign_from(build(alice.pub, bob.pub, "PLS", 10, 0, TS, network=NET),
                                  alice.priv))
    with pytest.raises(FinalityError, match="another knit"):
        witnesses[0].attest_debit(replay)
    assert count_confirmations(replay, [att], policy) == 0   # the lock's debit is not this Knit


@pytest.mark.property
def test_bad_locks_are_refused():
    (alice,), witnesses, books, _ = _setup()
    lock = lock_funds(alice, 30, purpose="test", until=1, timestamp=TS)
    forged = Lock(**{**lock.__dict__, "amount": 31})
    other_web = Lock(**{**lock.__dict__, "network": NET + 1})
    for bad in (forged, other_web, Lock(**{**lock.__dict__, "sig": None})):
        with pytest.raises(FinalityError, match="not a valid lock"):
            books[0].lock(bad)
    with pytest.raises(ValueError, match="below"):
        lock_funds(alice, 71, purpose="test", until=1, timestamp=TS)
    later = lock_funds(alice, 10, purpose="test", until=1, timestamp=TS)
    with pytest.raises(FinalityError, match="next nonce"):
        books[0].lock(later)   # nonce 1 before nonce 0
    assert Lock.from_wire(lock.to_wire()) == lock
    for wire in ({}, {**lock.to_wire(), "extra": 1}, {**lock.to_wire(), "kind": "x"}):
        with pytest.raises(ValueError):
            Lock.from_wire(wire)
    with pytest.raises(FinalityError, match="no such lock"):
        books[1].release(lock.cid, finalised_epoch=5)


def _false_work(priv):
    owner_priv, owner_pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 9, "originator": "org-9",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/9"}]},
                             originator_pub=owner_pub)
    execute(job, owner_priv)
    record = {"kind": "pls-work-attestation", "issuance": "iss-cid", "job": job.cid,
              "job_digest": "00" * 32, "verdict": "useful",
              "attester": crypto.address(crypto.public_from_private(priv))}
    lie = attest(record, priv, author_field="attester")
    return prove_false_work(lie, job.to_record(), "r", work_check=job_record_contradicts)


@pytest.mark.property
def test_false_work_burns_the_attester_bond():
    (att, other), witnesses, books, _ = _setup(amounts=(100, 100))
    bond = lock_funds(att, 50, purpose=ATTESTER_BOND, until=10, timestamp=TS)
    for b in books:
        b.lock(bond)
    book = books[0]
    gadget = FinalityGadget(Checkpoint(0, None, "state-0"), [witnesses[0].pub],
                            on_slash=book.on_slash, work_check=job_record_contradicts,
                            min_attester_bond=50)

    # No bond, or too small a bond, no registration.
    with pytest.raises(CheckpointError, match="bond of at least 50"):
        book.register_attester(gadget, other.pub)
    small = lock_funds(other, 49, purpose=ATTESTER_BOND, until=10, timestamp=TS)
    book.lock(small)
    with pytest.raises(CheckpointError):
        book.register_attester(gadget, other.pub)
    other_purpose = lock_funds(other, 51, purpose="savings", until=10, timestamp=TS)
    book.lock(other_purpose)
    with pytest.raises(CheckpointError):
        book.register_attester(gadget, other.pub)   # only an attester bond counts

    assert book.register_attester(gadget, att.pub) == 50
    assert gadget.add_evidence(_false_work(att.priv))
    s = book.supply()
    assert book.state[bond.cid] == "burned" and s.burned == 50 and s.conserved
    assert book.state[small.cid] == "locked"   # another key's locks are untouched
    with pytest.raises(FinalityError, match="burned"):
        book.release(bond.cid, finalised_epoch=99)
    assert witnesses[0].balance(att.pub) == 50   # the rest of the attester's PLS stays


@pytest.mark.property
def test_a_release_with_evidence_against_the_key_burns_instead():
    (att,), witnesses, books, _ = _setup()
    bond = lock_funds(att, 20, purpose=ATTESTER_BOND, until=2, timestamp=TS)
    for b in books:
        b.lock(bond)
    # A witness that missed the gadget's on_slash still burns at release: it checks
    # ``gadget.evidence`` (here passed as ``slashed``).
    with pytest.raises(FinalityError, match="slashed or exposed"):
        books[1].release(bond.cid, finalised_epoch=5, slashed={att.pub})
    assert books[1].state[bond.cid] == "burned" and books[1].supply().conserved
    with pytest.raises(FinalityError, match="burned"):
        books[1].release(bond.cid, finalised_epoch=5)


@pytest.mark.property
def test_an_expiring_bond_does_not_register_an_attester():
    (att,), _, books, _ = _setup()
    bond = lock_funds(att, 20, purpose=ATTESTER_BOND, until=3, timestamp=TS)
    books[0].lock(bond)
    assert books[0].bond(att.pub, epoch=2) == 20
    assert books[0].bond(att.pub, epoch=3) == 0   # releasable now: no longer at stake


@pytest.mark.property
def test_exposure_burns_the_locks_and_freezes_the_key():
    (alice, bob), witnesses, books, policy = _setup(amounts=(100, 100))
    lock = lock_funds(alice, 30, purpose=ATTESTER_BOND, until=5, timestamp=TS)
    book, witness = books[0], witnesses[0]
    book.lock(lock)
    with pytest.raises(FinalityError, match="not a valid exposure"):
        book.expose({**exposure_record(bob.priv), "pub": alice.pub})   # d·G != pub
    with pytest.raises(FinalityError):
        book.expose({"kind": "key-exposure", "pub": alice.pub, "priv": "zz"})
    assert book.expose(exposure_record(alice.priv, reporter=bob.pub)) == 100
    assert book.expose(exposure_record(alice.priv)) == 0   # once
    s = book.supply()
    assert (s.circulating, s.locked, s.burned) == (100, 0, 100) and s.conserved
    knit = bob.accept(alice.propose(bob.pub, "PLS", 1, TS))
    with pytest.raises(FinalityError, match="exposed"):
        witness.attest_debit(knit)
    with pytest.raises(FinalityError, match="burned"):
        book.release(lock.cid, finalised_epoch=9)


@pytest.mark.property
@pytest.mark.parametrize("seed", range(8))
def test_supply_is_conserved_under_random_locks_releases_slashes_and_exposures(seed):
    """genesis + funded = circulating + locked + burned at every witness, after every step,
    and every witness that saw the same steps holds the same supply."""
    rng = random.Random(seed)
    accounts, witnesses, books, policy = _setup(n=3, amounts=[rng.randint(0, 300)
                                                              for _ in range(5)])
    epoch, locks, funded = 0, [], 0
    for _ in range(120):
        op = rng.randrange(6)
        a = rng.choice(accounts)
        try:
            if op == 0 and a.balance() > 0:              # lock
                lock = lock_funds(a, rng.randint(1, a.balance()), purpose=ATTESTER_BOND,
                                  until=epoch + rng.randint(0, 4), timestamp=TS)
                for b in books:
                    b.lock(lock)
                locks.append(lock)
            elif op == 1 and a.balance() > 0:            # transfer
                to = rng.choice([x for x in accounts if x is not a])
                knit = to.accept(a.propose(to.pub, "PLS", rng.randint(1, a.balance()), TS))
                atts = [w.attest_debit(knit) for w in witnesses]
                a.apply_sent(knit)
                to.apply_received(knit)
                to.confirm_received(knit.id, atts)
            elif op == 2 and locks:                      # release by rule
                lock = rng.choice(locks)
                rel = [b.release(lock.cid, finalised_epoch=epoch) for b in books]
                owner = next(x for x in accounts if x.pub == lock.owner)
                if owner.braid.contains_knit(release_id(lock.cid)):
                    continue
                confirm_release(owner, lock, rel)
            elif op == 3:                                # a slash
                for b in books:
                    b.burn_key(a.pub)
            elif op == 4 and rng.random() < 0.2:         # an exposure
                for b in books:
                    b.expose(exposure_record(a.priv))
            elif op == 5:                                # credit from elsewhere
                amount = rng.randint(1, 50)
                for w in witnesses:
                    w.fund(a.pub, "PLS", amount)
                funded += amount
        except (FinalityError, ValueError, BraidError):
            pass
        epoch += rng.random() < 0.3
        supplies = {b.supply() for b in books}
        assert len(supplies) == 1
        s = supplies.pop()
        assert s.conserved and s.funded == funded
        assert s.locked == sum(lk.amount for lk in locks if books[0].state[lk.cid] == "locked")
    # an account that is not frozen holds in its braid exactly what the witnesses see,
    # less the credits from elsewhere the braid never got
    for a in accounts:
        if a.pub not in witnesses[0].frozen and not a.pending:
            assert a.balance() <= witnesses[0].balance(a.pub)


@pytest.mark.property
def test_register_attester_needs_a_positive_int_bond():
    gadget = FinalityGadget(Checkpoint(0, None, "state-0"), [crypto.generate_keypair()[1]])
    pub = crypto.generate_keypair()[1]
    for bad in (0, -1, True, "5", None):
        with pytest.raises(CheckpointError):
            gadget.register_attester(pub, bond=bad)
    gadget.register_attester(pub, bond=1)
    assert pub in gadget.attesters
    with pytest.raises(CheckpointError):
        FinalityGadget(Checkpoint(0, None, "state-0"), [pub], min_attester_bond=0)
