"""Only bonded attesters count toward k under witnessed issuance, and supply shows minted (#439).

An attester's bond is a lock (#436) that a quorum of the web's witnesses debited. Its proof
travels with the attestation and the release claim, so a witness that missed the lock can still
check it. Without a bond there is nothing to burn, so the attestation does not count.
"""

from __future__ import annotations

import random

import pytest

from knitweb.core import crypto
from knitweb.fabric.checkpoint import Checkpoint, FinalityGadget
from knitweb.ledger.braid import BraidError
from knitweb.ledger.finality import DebitWitness, FinalityError, FinalityPolicy
from knitweb.ledger.lock import (
    ATTESTER_BOND,
    BondView,
    LockBook,
    bond_proof,
    confirm_release,
    exposure_record,
    lock_funds,
    release_id,
    verify_bond_proof,
)
from knitweb.ledger.node import AccountNode
from knitweb.p2p.node import AsyncioP2PNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.issuance import ClaimCheck, ClaimError, claim_record, sign_claim, witness_claim
from knitweb.token.mint import NATIVE, EmissionPolicy, Treasury, attest_useful_work

FAR = 2**53
NOW = 10**12
TS = 1_700_000_000_000


def _job(i):
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": i, "originator": f"org-{i}",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": f"https://x.example/{i}"}]},
                             originator_pub=pub)
    return job, execute(job, priv)


def _owned(priv):
    owner = crypto.generate_keypair()[0]
    pub = crypto.public_from_private(priv)
    delegation = delegation_record(owner, pub, not_before=0, expires=FAR)
    return crypto.address(pub), crypto.address(crypto.public_from_private(owner)), \
        [profile_record(priv, delegation, created_at=1), delegation]


class Web:
    """n witnesses with lock books (genesis only, no other funding), a consumer, a worker and
    attesters with PLS for a bond."""

    def __init__(self, n=4, k=1, attesters=2, funds=100):
        self.consumer = AccountNode(genesis_balances={NATIVE: 10_000})
        self.worker = AccountNode()
        self.attesters = [AccountNode(genesis_balances={NATIVE: funds}) for _ in range(attesters)]
        genesis = {a.pub: {NATIVE: a.balance()} for a in [self.consumer, *self.attesters]}
        self.witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis=genesis)
                          for _ in range(n)]
        self.books = [LockBook(w) for w in self.witnesses]
        self.policy = FinalityPolicy(frozenset(w.pub for w in self.witnesses))
        for a in [self.consumer, self.worker, *self.attesters]:
            a.finality = self.policy
        self.epoch = 0
        self.views = [BondView(self.worker.network) for _ in range(n)]
        self.checks = [ClaimCheck(network=self.worker.network, attestations_required=k,
                                  policy=EmissionPolicy(unit_price=1), bonds=v,
                                  witnesses=self.policy, epoch=lambda: self.epoch)
                       for v in self.views]
        self.worker_bonds = BondView(self.worker.network)
        self.treasury = Treasury(EmissionPolicy(unit_price=1), attestations_required=k,
                                 witnessed=True)
        self.treasury.bonded = lambda pub: self.worker_bonds.bonded(pub, self.epoch)
        self.owner_of, self.records = {}, []
        for acct in [self.consumer, self.worker, *self.attesters]:
            address, owner, records = _owned(acct.priv)
            self.owner_of[address] = owner
            self.records.append(records)
        self.jobs = 0

    def bond(self, attester, amount=10, until=5, witnesses=None):
        lock = lock_funds(attester, amount, purpose=ATTESTER_BOND, until=until, timestamp=TS)
        debits = [b.lock(lock) for b in (witnesses or self.books)]
        return lock, bond_proof(lock, debits)

    def job(self, escrow=100):
        self.jobs += 1
        job, proof = _job(self.jobs)
        iss = self.treasury.reward_verified_work(self.consumer, self.worker, escrow, job, proof,
                                                 timestamp=self.jobs)
        return job, proof, iss

    def attest(self, job, proof, iss, attesters):
        return [attest_useful_work(job, proof, iss, a.priv) for a in attesters]

    def claim(self, cid, bonds=None, atts=None):
        iss, worker, consumer, job_cid, knit, counted = self.treasury.release_inputs(cid)
        atts = counted if atts is None else atts
        return sign_claim(claim_record(
            iss, worker_pub=worker.pub, job_cid=job_cid, consumer=consumer,
            units=atts[0].record["units"], network=worker.network, settlement=knit,
            attestations=atts, owners=self.records, bonds=bonds), worker.priv)

    def issue(self, iss, claim):
        credits = [witness_claim(w, claim, c, NOW) for w, c in zip(self.witnesses, self.checks)]
        assert self.treasury.confirm_issuance(iss.cid, credits) is iss


@pytest.mark.property
def test_the_worker_counts_only_bonded_attesters():
    web = Web()
    a0, a1 = web.attesters
    job, proof, iss = web.job()
    atts = web.attest(job, proof, iss, [a0])
    assert web.treasury.release(iss.cid, atts, web.owner_of) is None   # no bond: no count
    _, proof0 = web.bond(a0)
    assert web.worker_bonds.add(proof0, web.policy) is not None
    assert web.treasury.release(iss.cid, atts, web.owner_of) is iss
    web.issue(iss, web.claim(iss.cid, bonds=[proof0]))
    assert web.worker.balance(NATIVE) == 100 + iss.amount


@pytest.mark.property
def test_witnesses_refuse_a_claim_whose_attester_has_no_live_bond():
    web = Web()
    a0, a1 = web.attesters
    lock0, proof0 = web.bond(a0, until=5)
    web.worker_bonds.add(proof0, web.policy)
    web.treasury.bonded = None   # a worker that ignores the rule
    job, proof, iss = web.job()
    atts = web.attest(job, proof, iss, [a1])
    assert web.treasury.release(iss.cid, atts, web.owner_of) is iss
    w, check = web.witnesses[0], web.checks[0]
    for bonds in (None, [], [proof0]):   # a1 has no bond; a0's proof does not help
        with pytest.raises(ClaimError, match="0 of 1 independent bonded owners"):
            witness_claim(w, web.claim(iss.cid, bonds=bonds), check, NOW)

    # a0's attestation with its proof counts, at a witness that never saw the lock too.
    claim = web.claim(iss.cid, bonds=[proof0], atts=web.attest(job, proof, iss, [a0]))
    fresh = BondView(web.worker.network)
    fresh_check = ClaimCheck(network=web.worker.network, policy=EmissionPolicy(unit_price=1),
                             bonds=fresh, witnesses=web.policy, epoch=lambda: web.epoch)
    probe = DebitWitness(w.priv, genesis={web.consumer.pub: {NATIVE: 10_000}})
    for web.epoch in (5, 9):   # the bond runs until epoch 5: no longer at stake
        with pytest.raises(ClaimError, match="bonded"):
            witness_claim(probe, claim, fresh_check, NOW)
    web.epoch = 4
    fresh.bar(a0.pub)          # a slashed or exposed key is barred
    with pytest.raises(ClaimError, match="bonded"):
        witness_claim(probe, claim, fresh_check, NOW)
    fresh.barred.clear()
    assert witness_claim(probe, claim, fresh_check, NOW).record["issuance"] == iss.cid
    assert lock0.cid in fresh.proofs   # learned from the claim


@pytest.mark.property
def test_a_bond_proof_needs_a_witness_quorum_and_the_bond_purpose():
    web = Web()
    a0, a1 = web.attesters
    lock, proof = web.bond(a0, witnesses=web.books[:2])   # 2 of the quorum 3
    assert verify_bond_proof(proof, web.policy, web.worker.network) is None
    web.books[2].lock(lock)
    full = bond_proof(lock, [b.lock(lock) for b in web.books[:3]])
    assert verify_bond_proof(full, web.policy, web.worker.network) == lock
    assert verify_bond_proof(full, web.policy, web.worker.network + 1) is None
    other = FinalityPolicy(frozenset({crypto.generate_keypair()[1]}))
    assert verify_bond_proof(full, other, web.worker.network) is None
    saving = lock_funds(a1, 5, purpose="savings", until=5, timestamp=TS)
    not_a_bond = bond_proof(saving, [b.lock(saving) for b in web.books])
    assert verify_bond_proof(not_a_bond, web.policy, web.worker.network) is None
    for junk in (None, {}, {"kind": "attester-bond-proof"}, {**full, "debits": "x"},
                 {**full, "lock": {**full["lock"], "amount": 11}}):
        assert verify_bond_proof(junk, web.policy, web.worker.network) is None
    view = BondView(web.worker.network, min_bond=11)
    view.add(full, web.policy)
    assert view.bond(a0.pub, 0) == 10 and not view.bonded(a0.pub, 0)   # below the minimum
    with pytest.raises(ValueError):
        BondView(1, min_bond=0)


@pytest.mark.property
def test_the_daemon_registers_a_bonded_attester_so_false_work_burns_the_bond():
    web = Web()
    a0 = web.attesters[0]
    lock, proof = web.bond(a0)
    node = AsyncioP2PNode(account=AccountNode(finality=web.policy), gadget=FinalityGadget(
        Checkpoint(0, None, "state-0"), [w.pub for w in web.witnesses], min_attester_bond=10))
    node.bonds = BondView(node.account.network, min_bond=10)
    node.gadget.on_slash = node.on_slash
    node._register_attester(a0.pub)
    assert a0.pub not in node.gadget.attesters   # no proof known yet
    assert node.learn_bonds([proof, "junk"]) == 1 and node.bonded(a0.pub)
    node._register_attester(a0.pub)
    assert a0.pub in node.gadget.attesters
    node.lock_book = web.books[0]   # a witness daemon also burns in its lock book

    # A bond about to end no longer counts at the worker: a witness one or two epochs further
    # along would refuse the claim, and its "bad-claim" is final.
    a1 = web.attesters[1]
    _, short = web.bond(a1, until=2)
    node.learn_bonds([short])
    assert node.bonds.bonded(a1.pub, 0) and node.bonds.bonded(a1.pub, 1)
    assert not node.bonded(a1.pub)   # finalised epoch 0 + margin 2: until 2 is too close

    class Evidence:
        author_pub = a0.pub

    node.on_slash(Evidence())   # any offence burns the offender's locks
    assert not node.bonded(a0.pub) and web.books[0].state[lock.cid] == "burned"
    assert web.books[0].supply().conserved

    # The node's bond state round-trips, its proofs checked again.
    state = node.bond_state()
    other = AsyncioP2PNode(account=AccountNode(finality=web.policy))
    other.bonds = BondView(node.account.network, min_bond=10)
    other.restore_bond_state(state)
    assert other.bonds.proofs == node.bonds.proofs and a0.pub in other.bonds.barred


@pytest.mark.property
def test_witness_view_and_lock_book_survive_a_restart_with_the_same_supply():
    web = Web()
    a0, a1 = web.attesters
    web.bond(a0)
    lock1, _ = web.bond(a1, until=1)
    for b in web.books:
        b.release(lock1.cid, finalised_epoch=1)
    for b in web.books:
        b.expose(exposure_record(a0.priv))
    w, book = web.witnesses[0], web.books[0]
    w2 = DebitWitness.from_record(w.priv, w.to_record())
    book2 = LockBook.from_record(w2, book.to_record())
    assert book2.supply() == book.supply() and book2.supply().conserved
    assert w2.frozen == {a0.pub} and w2.funded == w.funded and book2.genesis == book.genesis
    assert book2.state == book.state and book2.locked == book.locked
    assert book2.release(lock1.cid, finalised_epoch=1) == book.release(lock1.cid,
                                                                       finalised_epoch=1)
    with pytest.raises(ValueError):
        LockBook.from_record(DebitWitness(crypto.generate_keypair()[0]), book.to_record())


@pytest.mark.property
@pytest.mark.parametrize("seed", range(6))
def test_genesis_plus_minted_is_circulating_plus_locked_plus_burned(seed):
    """Random runs across issuance, transfers, locks, releases, slashes and exposures.

    The views are funded only by genesis and issuance, so at every witness and after every
    step ``genesis + minted == circulating + locked + burned``.
    """
    rng = random.Random(seed)
    web = Web(attesters=3, funds=rng.randint(20, 80))
    accounts = [web.consumer, web.worker, *web.attesters]
    locks, minted = [], 0
    for step in range(80):
        op = rng.randrange(6)
        try:
            if op == 0:                                    # bond an attester
                a = rng.choice(web.attesters)
                lock, proof = web.bond(a, amount=rng.randint(1, max(1, a.balance())),
                                       until=web.epoch + rng.randint(1, 4))
                web.worker_bonds.add(proof, web.policy)
                locks.append(lock)
            elif op == 1:                                  # a job, released and witnessed
                job, proof, iss = web.job(escrow=rng.randint(1, 200))
                atts = web.attest(job, proof, iss, web.attesters)
                if web.treasury.release(iss.cid, atts, web.owner_of) is None:
                    continue   # no live bonded attester: the reward stays escrowed
                _, _, _, _, _, counted = web.treasury.release_inputs(iss.cid)
                proofs = [p for a in counted
                          for p in web.worker_bonds.proofs_of(a.author_pub, web.epoch)]
                web.issue(iss, web.claim(iss.cid, bonds=proofs))
                minted += iss.amount
            elif op == 2:                                  # a transfer
                a = rng.choice(accounts)
                to = rng.choice([x for x in accounts if x is not a])
                if a.balance() == 0:
                    continue
                knit = to.accept(a.propose(to.pub, NATIVE, rng.randint(1, a.balance()), TS))
                atts = [w.attest_debit(knit) for w in web.witnesses]
                a.apply_sent(knit)
                to.apply_received(knit)
                to.confirm_received(knit.id, atts)
            elif op == 3 and locks:                        # release by rule
                lock = rng.choice(locks)
                rel = [b.release(lock.cid, finalised_epoch=web.epoch) for b in web.books]
                owner = next(x for x in accounts if x.pub == lock.owner)
                if not owner.braid.contains_knit(release_id(lock.cid)):
                    confirm_release(owner, lock, rel)
            elif op == 4 and rng.random() < 0.5:           # a slash burns the locks
                a = rng.choice(web.attesters)
                for b in web.books:
                    b.burn_key(a.pub)
                for v in [*web.views, web.worker_bonds]:
                    v.bar(a.pub)
            elif op == 5 and rng.random() < 0.15:          # an exposed key
                a = rng.choice(web.attesters)
                for b in web.books:
                    b.expose(exposure_record(a.priv))
                for v in [*web.views, web.worker_bonds]:
                    v.bar(a.pub)
        except (FinalityError, ValueError, BraidError, ClaimError):
            pass
        web.epoch += rng.random() < 0.25
        supplies = {b.supply() for b in web.books}
        assert len(supplies) == 1
        s = supplies.pop()
        assert s.funded == 0 and s.minted == minted
        assert s.genesis + s.minted == s.circulating + s.locked + s.burned
