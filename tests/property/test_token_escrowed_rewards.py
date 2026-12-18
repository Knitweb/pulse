"""Escrowed rewards released by independent attestation.

Every verified job mints its bounded reward into escrow, including jobs whose consumer and
worker share an owner (no cap). The reward is paid out only after nodes whose owner differs
from both parties have re-executed the job and attested that it produced useful data.
"""
from __future__ import annotations

import random

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.attest import Attestation
from knitweb.ledger.node import AccountNode
from knitweb.pouw.job import SynapticCompileJob, WorkProof, execute
from knitweb.token.mint import NATIVE, EmissionPolicy, Treasury, attest_useful_work


def _job(i: int):
    priv, pub = crypto.generate_keypair()
    asset = {"origintrail_id": i, "originator": f"org-{i}",
             "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}]}
    job = SynapticCompileJob(asset=asset, originator_pub=pub)
    return job, execute(job, priv)


def _node():
    priv, pub = crypto.generate_keypair()
    return priv, crypto.address(pub)


def _parties(consumer, worker):
    return {consumer.address: "consumer-owner", worker.address: "worker-owner"}


def _one_job(t, consumer=None, worker=None, escrow=10, i=1):
    consumer = consumer or AccountNode(genesis_balances={NATIVE: 100})
    worker = worker or AccountNode()
    job, proof = _job(i)
    iss = t.reward_verified_work(consumer, worker, escrow, job, proof, timestamp=i)
    return consumer, worker, job, proof, iss


@pytest.mark.property
def test_same_owner_jobs_escrow_without_payout_until_attested():
    t = Treasury(EmissionPolicy())
    a, b = AccountNode(genesis_balances={NATIVE: 1000}), AccountNode()
    start = a.balance(NATIVE) + b.balance(NATIVE)
    work = []
    for i in range(20):
        consumer, worker = (a, b) if i % 2 == 0 else (b, a)
        job, proof = _job(i)
        iss = t.reward_verified_work(consumer, worker, consumer.balance(NATIVE), job, proof,
                                     timestamp=1000 + i)
        work.append((job, proof, iss))
    assert t.total_minted > 0 and t.total_pending == t.total_minted
    assert a.balance(NATIVE) + b.balance(NATIVE) == start   # nothing paid out yet

    # The same owner attesting its own jobs releases nothing.
    owners = {a.address: "owner-1", b.address: "owner-1"}
    own_priv, own_addr = _node()
    owners[own_addr] = "owner-1"
    for job, proof, iss in work:
        assert t.release(iss.cid, [attest_useful_work(job, proof, iss, own_priv)], owners) is None
    assert a.balance(NATIVE) + b.balance(NATIVE) == start

    # An independent owner re-executes every job: all of it pays out, with no cap.
    ind_priv, ind_addr = _node()
    owners[ind_addr] = "owner-2"
    for job, proof, iss in work:
        assert t.release(iss.cid, [attest_useful_work(job, proof, iss, ind_priv)], owners) is iss
    assert t.total_pending == 0
    assert a.balance(NATIVE) + b.balance(NATIVE) == start + t.total_minted


@pytest.mark.property
@pytest.mark.parametrize("party", ["consumer", "worker"])
def test_attester_sharing_an_owner_with_a_party_does_not_count(party):
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    priv, addr = _node()
    owners = {consumer.address: "c-owner", worker.address: "w-owner",
              addr: "c-owner" if party == "consumer" else "w-owner"}
    assert t.release(iss.cid, [attest_useful_work(job, proof, iss, priv)], owners) is None
    assert worker.balance(NATIVE) == 10 and t.total_pending == iss.amount


@pytest.mark.property
def test_attester_without_known_owner_does_not_count():
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    priv, _addr = _node()
    att = attest_useful_work(job, proof, iss, priv)
    assert t.release(iss.cid, [att], _parties(consumer, worker)) is None
    assert worker.balance(NATIVE) == 10


@pytest.mark.property
@pytest.mark.parametrize("missing", ["consumer", "worker"])
def test_no_payout_while_a_party_owner_is_unknown(missing):
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    priv, addr = _node()
    owners = {**_parties(consumer, worker), addr: "independent"}
    del owners[consumer.address if missing == "consumer" else worker.address]
    assert t.release(iss.cid, [attest_useful_work(job, proof, iss, priv)], owners) is None
    assert worker.balance(NATIVE) == 10 and t.total_pending == iss.amount


@pytest.mark.property
def test_attestation_signed_by_another_key_does_not_count():
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    _priv, addr = _node()
    own = attest_useful_work(job, proof, iss, worker.priv)
    relabelled = Attestation(record={**own.record, "attester": addr},
                             author_pub=own.author_pub, sig=own.sig)
    owners = {**_parties(consumer, worker), addr: "independent"}
    assert t.release(iss.cid, [relabelled], owners) is None


@pytest.mark.property
def test_malformed_attestation_is_skipped():
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    priv, addr = _node()
    good = attest_useful_work(job, proof, iss, priv)
    bad_key = Attestation(record=good.record, author_pub=good.author_pub.upper(), sig=good.sig)
    bad_field = Attestation(record={**good.record, "attester": ["x"]},
                            author_pub=good.author_pub, sig=good.sig)
    owners = {**_parties(consumer, worker), addr: "independent"}
    assert t.release(iss.cid, [bad_key, bad_field, good], owners) is iss


@pytest.mark.property
def test_parties_cannot_attest_their_own_job():
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    owners = {consumer.address: "c-owner", worker.address: "w-owner"}
    atts = [attest_useful_work(job, proof, iss, consumer.priv),
            attest_useful_work(job, proof, iss, worker.priv)]
    assert t.release(iss.cid, atts, owners) is None


@pytest.mark.property
def test_required_attestations_count_distinct_owners():
    t = Treasury(attestations_required=2)
    consumer, worker, job, proof, iss = _one_job(t)
    (p1, a1), (p2, a2), (p3, a3) = _node(), _node(), _node()
    owners = {**_parties(consumer, worker), a1: "x", a2: "x", a3: "y"}
    same_owner = [attest_useful_work(job, proof, iss, p) for p in (p1, p2)]
    assert t.release(iss.cid, same_owner, owners) is None
    assert t.release(iss.cid, same_owner + [attest_useful_work(job, proof, iss, p3)], owners) is iss
    assert worker.balance(NATIVE) == 10 + iss.amount


@pytest.mark.property
def test_work_that_does_not_verify_cannot_be_attested():
    t = Treasury()
    _c, _w, job, proof, iss = _one_job(t)
    altered = WorkProof(bytecode=proof.bytecode + b"\x00", signature=proof.signature,
                        digest=proof.digest)
    priv, _addr = _node()
    with pytest.raises(ValueError, match="does not verify"):
        attest_useful_work(job, altered, iss, priv)


@pytest.mark.property
def test_attestation_is_bound_to_its_issuance():
    t = Treasury()
    c1, w1, job1, proof1, iss1 = _one_job(t, i=1)
    c2, w2, _job2, _proof2, iss2 = _one_job(t, i=2)
    priv, addr = _node()
    att = attest_useful_work(job1, proof1, iss1, priv)
    owners = {c1.address: "c1", w1.address: "w1", c2.address: "c2", w2.address: "w2",
              addr: "independent"}
    assert t.release(iss2.cid, [att], owners) is None
    assert t.release(iss1.cid, [att], owners) is iss1
    assert (w1.balance(NATIVE), w2.balance(NATIVE)) == (10 + iss1.amount, 10)


@pytest.mark.property
@pytest.mark.parametrize("field,value", [("job", "bafy-other-job"), ("verdict", "not-useful")])
def test_attestation_names_the_job_cid_and_a_useful_verdict(field, value):
    t = Treasury()
    consumer, worker, job, proof, iss = _one_job(t)
    priv, addr = _node()
    att = attest_useful_work(job, proof, iss, priv)
    assert att.record["job"] == job.cid and att.record["verdict"] == "useful"
    owners = {**_parties(consumer, worker), addr: "independent"}
    altered = {**att.record, field: value}
    other = Attestation(altered, att.author_pub, crypto.sign(priv, canonical.encode(altered)))
    assert t.release(iss.cid, [other], owners) is None
    assert t.release(iss.cid, [att], owners) is iss


@pytest.mark.property
def test_job_with_float_fields_in_its_raw_asset_still_escrows_and_releases():
    t = Treasury()
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 7, "originator": "org-7", "score": 0.5,
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/7", "w": 1.5}]},
                             originator_pub=pub)
    proof = execute(job, priv)
    consumer, worker = AccountNode(genesis_balances={NATIVE: 100}), AccountNode()
    iss = t.reward_verified_work(consumer, worker, 10, job, proof, timestamp=7)
    attester_priv, addr = _node()
    owners = {**_parties(consumer, worker), addr: "independent"}
    att = attest_useful_work(job, proof, iss, attester_priv)
    assert t.release(iss.cid, [att], owners) is iss


@pytest.mark.property
def test_unattested_escrow_expires_and_frees_cap():
    t = Treasury(EmissionPolicy(max_supply=5))
    _c, worker, _job, _proof, iss = _one_job(t, i=1)
    assert iss.amount == 5 and t.total_minted == 5
    *_rest, capped = _one_job(t, i=2)
    assert capped.amount == 0                              # cap reserved by the escrow
    assert t.expire_pending(now=100, max_age=1000) == 0    # not old enough
    assert t.expire_pending(now=1001, max_age=1000) == 5
    assert t.total_minted == 0 and t.total_pending == 0 and t.pending_rewards == {}
    assert worker.balance(NATIVE) == 10                    # never paid out
    *_rest, fresh = _one_job(t, i=3)
    assert fresh.amount == 5                               # headroom is back


@pytest.mark.property
@pytest.mark.parametrize("k", [0, -1, True])
def test_attestations_required_must_be_positive_int(k):
    with pytest.raises((TypeError, ValueError)):
        Treasury(attestations_required=k)


@pytest.mark.property
def test_supply_accounting_with_escrow():
    rng = random.Random(20261218)
    for _round in range(25):
        t = Treasury(EmissionPolicy(max_supply=5000))
        nodes = [AccountNode(genesis_balances={NATIVE: 300}) for _ in range(3)]
        attester_priv, attester_addr = _node()
        owners = {attester_addr: "independent", **{n.address: f"owner-{j}" for j, n in enumerate(nodes)}}
        work = []
        for k in range(rng.randint(1, 8)):
            ci, wi = rng.sample(range(3), 2)
            job, proof = _job(k)
            try:
                iss = t.reward_verified_work(nodes[ci], nodes[wi], rng.randint(0, 500), job, proof,
                                             timestamp=10 + k)
            except ValueError:
                continue
            work.append((job, proof, iss))
            if iss is not None and iss.amount and rng.random() < 0.5:
                t.release(iss.cid, [attest_useful_work(job, proof, iss, attester_priv)], owners)
        minted = t.total_minted
        for job, proof, _iss in work:                     # replay mints nothing
            assert t.reward_verified_work(nodes[0], nodes[1], 0, job, proof, timestamp=99) is None
        assert t.total_minted == minted <= 5000
        assert sum(n.balance(NATIVE) for n in nodes) == 900 + t.total_minted - t.total_pending
