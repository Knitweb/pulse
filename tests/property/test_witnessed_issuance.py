"""Witnessed issuance and one witness set per PLS web (#410, R2).

A released reward is credited only once a quorum of the web's witnesses has checked its
release claim and credited it in their views. The witnesses then also see the minted PLS, so
the worker can spend it to a receiver on another node and the receiver can confirm it.
"""
from __future__ import annotations

import itertools
import random
from dataclasses import replace

import pytest

from knitweb.core import canonical, crypto
from knitweb.core.canonical import CanonicalError
from knitweb.ledger.finality import (
    DebitWitness,
    FinalityError,
    FinalityPolicy,
    count_confirmations,
    count_issuance_confirmations,
)
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.issuance import (
    ClaimCheck,
    ClaimError,
    claim_record,
    sign_claim,
    verify_claim,
    witness_claim,
)
from knitweb.token.mint import (
    NATIVE,
    EmissionPolicy,
    Treasury,
    attest_useful_work,
    metered_units,
)

FAR = 2**53
NOW = 10**12


def _job(i: int):
    priv, pub = crypto.generate_keypair()
    asset = {"origintrail_id": i, "originator": f"org-{i}",
             "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}]}
    job = SynapticCompileJob(asset=asset, originator_pub=pub)
    return job, execute(job, priv)


def _owned(priv: str, owner_priv: str) -> list:
    pub = crypto.public_from_private(priv)
    delegation = delegation_record(owner_priv, pub, not_before=0, expires=FAR)
    return [profile_record(priv, delegation, created_at=1), delegation]


class Web:
    """One PLS web: n witnesses (one set), a consumer, a worker and attesters of other owners."""

    def __init__(self, n=4, quorum=None, k=1, attesters=1, genesis=1000, price=1):
        self.witnesses = [DebitWitness(crypto.generate_keypair()[0]) for _ in range(n)]
        self.policy = FinalityPolicy(frozenset(w.pub for w in self.witnesses), quorum)
        self.consumer = AccountNode(genesis_balances={NATIVE: genesis}, finality=self.policy)
        self.worker = AccountNode(finality=self.policy)
        for w in self.witnesses:   # dev genesis: the witnesses know the consumer's balance
            w.fund(self.consumer.pub, NATIVE, genesis)
        self.treasury = Treasury(EmissionPolicy(unit_price=price), attestations_required=k,
                                 witnessed=True)
        self.check = ClaimCheck(network=self.worker.network, attestations_required=k,
                                policy=EmissionPolicy(unit_price=price))
        self.owner_priv = {name: crypto.generate_keypair()[0]
                           for name in ["consumer", "worker"] + [f"a{i}" for i in range(attesters)]}
        self.attester_priv = [crypto.generate_keypair()[0] for _ in range(attesters)]
        self.owner_records = [_owned(self.consumer.priv, self.owner_priv["consumer"]),
                              _owned(self.worker.priv, self.owner_priv["worker"])]
        self.owner_records += [_owned(p, self.owner_priv[f"a{i}"])
                               for i, p in enumerate(self.attester_priv)]
        self.owner_of = {
            self.consumer.address: "consumer", self.worker.address: "worker",
            **{crypto.address(crypto.public_from_private(p)): f"a{i}"
               for i, p in enumerate(self.attester_priv)},
        }

    def job(self, escrow=100, i=1):
        job, proof = _job(i)
        iss = self.treasury.reward_verified_work(self.consumer, self.worker, escrow, job, proof,
                                                 timestamp=i)
        atts = [attest_useful_work(job, proof, iss, p) for p in self.attester_priv]
        assert self.treasury.release(iss.cid, atts, self.owner_of) is iss
        return job, proof, iss

    def claim(self, cid, **overrides):
        iss, worker, consumer, job_cid, knit, atts = self.treasury.release_inputs(cid)
        units = atts[0].record["units"]
        fields = dict(worker_pub=worker.pub, job_cid=job_cid, consumer=consumer, units=units,
                      network=worker.network, settlement=knit, attestations=atts,
                      owners=self.owner_records)
        fields.update(overrides)
        return sign_claim(claim_record(iss, **fields), worker.priv)


@pytest.mark.property
def test_a_released_reward_is_not_spendable_until_a_witness_quorum_credits_it():
    web = Web(n=4)   # quorum 3
    _, proof, iss = web.job(escrow=100)
    assert iss.amount == min(100, metered_units(proof)) // 2 > 0
    # Released by the attester, but not credited: only the settled escrow is spendable.
    assert web.worker.balance(NATIVE) == 100
    assert web.treasury.awaiting_witness == {iss.cid: iss}
    assert web.treasury.total_pending == iss.amount
    with pytest.raises(ValueError):
        web.worker.transfer_to(AccountNode(), NATIVE, 100 + iss.amount, 5)

    claim = web.claim(iss.cid)
    credits = [witness_claim(w, claim, web.check, NOW) for w in web.witnesses]
    assert web.treasury.confirm_issuance(iss.cid, credits[:2]) is None   # 2 of 3
    assert web.worker.balance(NATIVE) == 100
    assert web.treasury.confirm_issuance(iss.cid, credits[:3]) is iss
    assert web.worker.balance(NATIVE) == 100 + iss.amount
    assert web.treasury.total_pending == 0 and web.treasury.awaiting_witness == {}
    assert all(w.minted == iss.amount for w in web.witnesses)
    # Crediting again is idempotent at the witness and a no-op at the worker.
    assert witness_claim(web.witnesses[0], claim, web.check, NOW) == credits[0]
    assert web.treasury.confirm_issuance(iss.cid, credits) is None


@pytest.mark.property
def test_minted_pls_becomes_final_at_a_remote_receiver():
    """The probe of docs/PLS_ECONOMICS.md (G6): escrow 100 + mint 50, then send 120."""
    web = Web(n=4)
    _, proof, iss = web.job(escrow=100)
    assert iss.amount == 50 or metered_units(proof) < 100
    claim = web.claim(iss.cid)
    credits = [witness_claim(w, claim, web.check, NOW) for w in web.witnesses]
    web.treasury.confirm_issuance(iss.cid, credits)

    send = 100 + iss.amount - 30
    receiver = AccountNode(finality=web.policy)
    knit = web.worker.propose(receiver.pub, NATIVE, send, 7)
    knit = receiver.accept(knit)
    web.worker.apply_sent(knit)
    receiver.apply_received(knit)   # remote: pending
    assert receiver.balance(NATIVE) == 0
    debits = [w.attest_debit(knit) for w in web.witnesses]
    receiver.confirm_received(knit.id, debits)
    assert receiver.balance(NATIVE) == send

    # Without the issuance credit the same spend is an overdraft at every witness.
    blind = DebitWitness(crypto.generate_keypair()[0], genesis={web.consumer.pub: {NATIVE: 1000}})
    with pytest.raises(FinalityError, match="balance"):
        blind.attest_debit(knit)


@pytest.mark.property
def test_one_piece_of_work_is_issued_once_across_the_web():
    """A worker that replays one proof at a second node of its own gets one credit."""
    web = Web(n=4)
    job, proof, iss = web.job(escrow=100)
    first = web.claim(iss.cid)
    for w in web.witnesses:
        witness_claim(w, first, web.check, NOW)

    other = AccountNode(finality=web.policy)   # the worker's second node, same owner
    t2 = Treasury(EmissionPolicy(unit_price=1), witnessed=True)
    iss2 = t2.reward_verified_work(web.consumer, other, 100, job, proof, timestamp=99)
    assert iss2.cid != iss.cid and iss2.job_digest == iss.job_digest
    owner_of = {**web.owner_of, other.address: "worker"}
    atts = [attest_useful_work(job, proof, iss2, p) for p in web.attester_priv]
    t2.release(iss2.cid, atts, owner_of)
    _, _, consumer, job_cid, knit, counted = t2.release_inputs(iss2.cid)
    records = web.owner_records + [_owned(other.priv, web.owner_priv["worker"])]
    replay = sign_claim(claim_record(
        iss2, worker_pub=other.pub, job_cid=job_cid, consumer=consumer,
        units=counted[0].record["units"], network=other.network, settlement=knit,
        attestations=counted, owners=records), other.priv)
    verify_claim(replay, web.check, NOW)   # a well-formed claim ...
    for w in web.witnesses:
        with pytest.raises(FinalityError, match="already issued"):
            witness_claim(w, replay, web.check, NOW)   # ... for work already issued
        assert w.minted == iss.amount


@pytest.mark.property
def test_the_witness_checks_the_claim():
    web = Web(n=4, k=1, attesters=2)
    _, proof, iss = web.job(escrow=100)
    iss_rec, worker, consumer, job_cid, knit, atts = web.treasury.release_inputs(iss.cid)
    units = metered_units(proof)
    verify_claim(web.claim(iss.cid), web.check, NOW)

    bad = {
        "another web": dict(network=worker.network + 1),
        "more units than the attesters signed": dict(units=units + 1),
        "no settlement for an escrowed job": dict(settlement=None),
        "no attestations": dict(attestations=[]),
        "attester owner unknown": dict(owners=web.owner_records[:2]),
        "worker owner unknown": dict(owners=[web.owner_records[0]] + web.owner_records[2:]),
    }
    for name, overrides in bad.items():
        with pytest.raises(ClaimError):
            verify_claim(web.claim(iss.cid, **overrides), web.check, NOW)
        for w in web.witnesses:
            assert w.minted == 0, name

    # k=3 needs three independent owners; two attested.
    with pytest.raises(ClaimError, match="2 of 3"):
        verify_claim(web.claim(iss.cid), replace(web.check, attestations_required=3), NOW)
    # A higher unit price at the worker than the web's: the amount exceeds the rule.
    with pytest.raises(ClaimError, match="mint rule"):
        verify_claim(web.claim(iss.cid), replace(web.check, policy=EmissionPolicy(unit_price=0)),
                     NOW)
    # Signed by another key, or tampered after signing.
    claim = web.claim(iss.cid)
    forged = type(claim)(claim.record, crypto.generate_keypair()[1], claim.sig)
    with pytest.raises(ClaimError, match="signed"):
        verify_claim(forged, web.check, NOW)
    inflated = dict(claim.record)
    inflated["issuance"] = {**claim.record["issuance"], "amount": iss.amount + 1}
    with pytest.raises(ClaimError):
        verify_claim(type(claim)(inflated, claim.author_pub, claim.sig), web.check, NOW)
    # Owner records that have expired by now do not resolve.
    with pytest.raises(ClaimError, match="owner"):
        verify_claim(web.claim(iss.cid), web.check, FAR + 1)


@pytest.mark.property
def test_a_mangled_claim_only_ever_raises_claim_error():
    """Whatever a peer puts in a claim's fields, the witness answers with ClaimError."""
    web = Web(n=1)
    _, _, iss = web.job(escrow=100)
    claim = web.claim(iss.cid)
    junk = [None, True, -1, 0, 2**70, "", "x", "02" * 33, [], [[]], {}, {"a": 1}, [1, "x"]]
    rng = random.Random(429)
    for _ in range(400):
        record = dict(claim.record)
        for key in rng.sample(sorted(record), rng.randint(1, 3)):
            value = rng.choice(junk)
            if isinstance(record[key], dict) and rng.random() < 0.5:
                inner = dict(record[key])
                inner[rng.choice(sorted(inner))] = value
                value = inner
            record[key] = value
        try:   # re-signed, so the check gets past the signature to the mangled field
            sig = crypto.sign(web.worker.priv, canonical.encode(record))
        except (CanonicalError, TypeError, ValueError):
            sig = claim.sig
        mangled = type(claim)(record, claim.author_pub, sig)
        try:
            verify_claim(mangled, web.check, NOW)
        except ClaimError:
            pass


@pytest.mark.property
def test_an_attester_of_a_party_owner_does_not_count_at_the_witness():
    web = Web(n=4, attesters=1)
    job, proof, iss = web.job(escrow=100)
    worker_attester = crypto.generate_keypair()[0]
    rec, worker, consumer, job_cid, knit, _ = web.treasury.release_inputs(iss.cid)
    att = attest_useful_work(job, proof, iss, worker_attester)
    records = web.owner_records[:2] + [_owned(worker_attester, web.owner_priv["worker"])]
    claim = sign_claim(claim_record(iss, worker_pub=worker.pub, job_cid=job_cid,
                                    consumer=consumer, units=metered_units(proof),
                                    network=worker.network, settlement=knit,
                                    attestations=[att], owners=records), worker.priv)
    with pytest.raises(ClaimError, match="0 of 1"):
        verify_claim(claim, web.check, NOW)


@pytest.mark.property
def test_an_escrow_the_witnesses_cannot_confirm_mints_nothing():
    web = Web(n=4)
    _, _, iss = web.job(escrow=100)
    claim = web.claim(iss.cid)
    blind = DebitWitness(crypto.generate_keypair()[0])   # never saw the consumer's funds
    with pytest.raises(FinalityError, match="balance"):
        witness_claim(blind, claim, web.check, NOW)
    assert blind.minted == 0 and blind.balance(web.worker.pub) == 0


@pytest.mark.property
def test_witness_view_survives_a_restart_and_still_refuses_a_second_knit_per_nonce():
    web = Web(n=1)
    _, _, iss = web.job(escrow=100)
    w = web.witnesses[0]
    credit = witness_claim(w, web.claim(iss.cid), web.check, NOW)
    a, b = AccountNode(), AccountNode()
    knit_a = a.accept(web.worker.propose(a.pub, NATIVE, 10, 1))
    knit_b = b.accept(web.worker.propose(b.pub, NATIVE, 10, 1))
    att = w.attest_debit(knit_a)

    restored = DebitWitness.from_record(w.priv, w.to_record())
    assert restored.to_record() == w.to_record()
    assert restored.attest_debit(knit_a) == att
    with pytest.raises(FinalityError, match="already attested"):
        restored.attest_debit(knit_b)
    assert witness_claim(restored, web.claim(iss.cid), web.check, NOW) == credit
    with pytest.raises(ValueError, match="another key"):
        DebitWitness.from_record(crypto.generate_keypair()[0], w.to_record())


@pytest.mark.property
def test_awaiting_rewards_survive_a_restart_of_the_worker():
    web = Web(n=4)
    _, _, iss = web.job(escrow=100)
    record = web.treasury.escrow_record()
    t2 = Treasury(EmissionPolicy(unit_price=1), witnessed=True)
    t2.restore_escrow(record, web.worker)
    assert t2.awaiting_witness == {iss.cid: iss} and t2.total_pending == iss.amount
    assert t2.release_inputs(iss.cid)[4] == web.treasury.release_inputs(iss.cid)[4]
    credits = [witness_claim(w, web.claim(iss.cid), web.check, NOW) for w in web.witnesses]
    assert t2.confirm_issuance(iss.cid, credits) == iss
    # Credited before the record was rewritten: dropped on the next restore.
    t3 = Treasury(EmissionPolicy(unit_price=1), witnessed=True)
    t3.restore_escrow(record, web.worker)
    assert t3.awaiting_witness == {} and t3.total_pending == 0


@pytest.mark.property
def test_issuance_credits_count_once_per_trusted_witness():
    web = Web(n=4)
    _, _, iss = web.job(escrow=100)
    claim = web.claim(iss.cid)
    credits = [witness_claim(w, claim, web.check, NOW) for w in web.witnesses]
    outsider = DebitWitness(crypto.generate_keypair()[0],
                            genesis={web.consumer.pub: {NATIVE: 1000}})
    stranger = witness_claim(outsider, claim, web.check, NOW)
    args = (iss.cid, web.worker.pub, iss.amount, web.worker.network)
    assert count_issuance_confirmations(*args, credits + credits + [stranger], web.policy) == 4
    assert count_issuance_confirmations(iss.cid, web.worker.pub, iss.amount + 1,
                                        web.worker.network, credits, web.policy) == 0
    wrong_sig = type(credits[0])(credits[0].record, credits[0].author_pub, credits[1].sig)
    assert count_issuance_confirmations(*args, [wrong_sig], web.policy) == 0


@pytest.mark.property
def test_witness_set_id_names_one_set_per_web():
    keys = [crypto.generate_keypair()[1] for _ in range(4)]
    a = FinalityPolicy(frozenset(keys))
    assert a.set_id(1) == FinalityPolicy(frozenset(reversed(keys))).set_id(1)
    assert a.set_id(1) != a.set_id(2)
    assert a.set_id(1) != FinalityPolicy(frozenset(keys), 4).set_id(1)
    assert a.set_id(1) != FinalityPolicy(frozenset(keys[:3])).set_id(1)


# -- double-spend cost, measured on the real witnesses -------------------------------------


def _double_spend_succeeds(n: int, q: int, corrupt: int, shared: bool) -> bool:
    """True iff some split of the honest witnesses lets two Knits for one nonce both confirm.

    Two receivers. ``shared``: both trust the same n witnesses (one set per PLS web). Otherwise
    each trusts its own n witnesses (a set per receiver, disjoint), and the corrupt ones are
    split over both sets. Honest witnesses are real ``DebitWitness`` objects: each attests the
    first Knit it is shown for the sender's nonce and refuses the other. Corrupt witnesses
    attest both.
    """
    sender = AccountNode(genesis_balances={NATIVE: 100})
    r1, r2 = AccountNode(), AccountNode()
    k1 = r1.accept(sender.propose(r1.pub, NATIVE, 100, 1))
    k2 = r2.accept(sender.propose(r2.pub, NATIVE, 100, 2))
    genesis = {sender.pub: {NATIVE: 100}}

    def make(m):
        return [DebitWitness(crypto.generate_keypair()[0], genesis=genesis) for _ in range(m)]

    if shared:
        sets = make(n)
        p1 = p2 = FinalityPolicy(frozenset(w.pub for w in sets), q)
        bad = sets[:corrupt]
        honest = sets[corrupt:]
        splits = [(honest[:i], honest[i:]) for i in range(len(honest) + 1)]
        bad1 = bad2 = bad
    else:
        s1, s2 = make(n), make(n)
        p1 = FinalityPolicy(frozenset(w.pub for w in s1), q)
        p2 = FinalityPolicy(frozenset(w.pub for w in s2), q)
        splits = []
        for c1 in range(corrupt + 1):
            c2 = corrupt - c1
            if c1 <= n and c2 <= n:
                splits.append((s1[c1:], s2[c2:], s1[:c1], s2[:c2]))
    for split in splits:
        if shared:
            h1, h2 = split
            b1, b2 = bad1, bad2
        else:
            h1, h2, b1, b2 = split
        fresh = {id(w): DebitWitness(w.priv, genesis=genesis) for w in [*h1, *h2, *b1, *b2]}
        a1 = [fresh[id(w)].attest_debit(k1) for w in h1]
        a2 = [fresh[id(w)].attest_debit(k2) for w in h2]
        for w in {id(x): x for x in [*b1, *b2]}.values():   # corrupt: sign both
            a1.append(_sign_debit(w, k1))
            a2.append(_sign_debit(w, k2))
        if count_confirmations(k1, a1, p1) >= q and count_confirmations(k2, a2, p2) >= q:
            return True
    return False


def _sign_debit(w: DebitWitness, knit):
    from knitweb.core import canonical
    from knitweb.ledger.finality import DebitAttestation, debit_record

    record = debit_record(knit, w.address)
    return DebitAttestation(record, w.pub, crypto.sign(w.priv, canonical.encode(record)))


def min_corrupt_for_double_spend(n: int, q: int, shared: bool) -> int:
    return next(c for c in range(n + 1) if _double_spend_succeeds(n, q, c, shared))


@pytest.mark.property
def test_double_spend_cost_with_one_witness_set_per_web():
    """n=7, q=5: 0 corrupt witnesses with a set per receiver, 3 with one set per PLS web."""
    assert min_corrupt_for_double_spend(7, 5, shared=False) == 0
    assert min_corrupt_for_double_spend(7, 5, shared=True) == 3 == 2 * 5 - 7
    assert not _double_spend_succeeds(7, 5, 2, shared=True)


@pytest.mark.property
def test_witnessed_supply_matches_the_credits_on_random_runs():
    """A quorum credits each reward at once; the other witnesses catch up later, in order.

    Every witness's view then holds genesis + minted, and minted is exactly what the worker was
    credited."""
    rng = random.Random(410)
    web = Web(n=4)
    claims = []
    for i in range(1, 13):
        _, _, iss = web.job(escrow=rng.randint(1, 50), i=i)
        claims.append(web.claim(iss.cid))
        first = rng.sample(web.witnesses, web.policy.required)
        credits = [witness_claim(w, claims[-1], web.check, NOW) for w in first]
        assert web.treasury.confirm_issuance(iss.cid, credits) == iss
        for w in web.witnesses:   # the rest catch up with every claim they missed, in order
            if w not in first:
                for c in claims:
                    witness_claim(w, c, web.check, NOW)
    assert web.treasury.total_pending == 0 and web.treasury.awaiting_witness == {}
    for w in web.witnesses:
        assert w.minted == web.treasury.total_minted
        assert w.balance(web.worker.pub) == web.worker.balance(NATIVE)
        assert w.balance(web.consumer.pub) == web.consumer.balance(NATIVE)
        total = w.balance(web.consumer.pub) + w.balance(web.worker.pub)
        assert total == 1000 + w.minted   # genesis + minted: transfers conserve
