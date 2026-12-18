"""Sampled re-execution of work units (#448).

A worker commits to its units in a Merkle-sum tree whose total is the metered ``units``. Each
attester re-executes the units drawn from a beacon seed, the job, its key and the root. A false
``units`` claim is ``false-work`` evidence over one unit, valid only inside the attester's own
sample, so an honest attester is never reportable.
"""
from __future__ import annotations

import hashlib
import importlib.util
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from knitweb.core import crypto
from knitweb.fabric.attest import attest
from knitweb.fabric.checkpoint import Checkpoint, FinalityGadget
from knitweb.fabric.equivocation import FALSE_WORK, prove_false_units, verify_vote_slashing
from knitweb.p2p.wire import vote_slashing_from_record
from knitweb.pouw import units as U
from knitweb.pouw.challenge import sample_indices
from knitweb.pouw.job import SynapticCompileJob, execute, job_record_contradicts, unit_output
from knitweb.token.mint import (
    Issuance,
    attest_sampled_work,
    counted_attestations,
    metered_units,
)

SEED = hashlib.sha256(b"beacon epoch 7").digest()


def beacon(epoch):
    return SEED if epoch == 7 else None


def _job(sources=80):
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={
        "origintrail_id": 9, "originator": "org-9",
        "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}
                           for i in range(sources)]}, originator_pub=pub)
    return job, execute(job, priv)


def _issuance(proof):
    return Issuance(worker="w", amount=5, escrow=10, job_digest=proof.digest, timestamp=1)


def _commit(tree, proof):
    return {"root": tree.root, "units": tree.units, "blocks": tree.blocks, "digest": proof.digest}


def _inflated(proof, extra_blocks=1):
    """A worker that appends blocks it never produced: more units, a root to match."""
    return U.UnitTree(U.blocks_of(proof.bytecode) + [b"\x00" * U.UNIT_BYTES] * extra_blocks)


@pytest.mark.property
@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13, 64])
def test_every_unit_opens_the_root_and_nothing_else_does(n):
    blocks = [bytes([i]) * (U.UNIT_BYTES if i < n - 1 else 9) for i in range(n)]
    tree = U.UnitTree(blocks)
    assert tree.units == sum(len(b) for b in blocks) and tree.blocks == n
    for i in range(n):
        u = tree.reveal(i)
        assert U.open_unit(n, i, u["weight"], u["digest"], u["path"]) == (tree.root, tree.units)
        assert U.open_unit(n, i, u["weight"] + 1, u["digest"], u["path"])[0] != tree.root
        other_n = U.open_unit(n + 1, i, u["weight"], u["digest"], u["path"])
        assert other_n is None or other_n[0] != tree.root   # the root binds the count
        if u["path"]:
            bad = [list(p) for p in u["path"]]
            bad[0][1] += 1
            assert U.open_unit(n, i, u["weight"], u["digest"], bad)[0] != tree.root
            assert U.open_unit(n, i, u["weight"], u["digest"], u["path"][:-1]) is None


@pytest.mark.property
def test_the_units_of_a_synaptic_job_add_up_to_its_metered_units():
    job, proof = _job()
    tree = U.UnitTree(U.blocks_of(proof.bytecode))
    assert tree.units == metered_units(proof) == len(proof.bytecode)   # the mint is unchanged
    assert tree.blocks > 8
    rec = job.to_record()
    assert b"".join(unit_output(rec, i) for i in range(tree.blocks)) == proof.bytecode
    assert unit_output(rec, tree.blocks) == b""


@pytest.mark.property
def test_an_attester_re_executes_its_own_sample_and_signs_root_and_sample():
    job, proof = _job()
    tree = U.UnitTree(U.blocks_of(proof.bytecode))
    priv, pub = crypto.generate_keypair()
    asked = []

    def reveal(i):
        asked.append(i)
        return tree.reveal(i)

    att = attest_sampled_work(job, _issuance(proof), _commit(tree, proof), reveal, priv,
                              beacon=beacon, epoch=7, size=4)
    assert sorted(asked) == sorted(U.unit_sample(SEED, job.cid, pub, tree.root, tree.blocks, 4))
    assert len(asked) == 4
    rec = att.record
    assert (rec["units"], rec["units_root"]) == (tree.units, tree.root)
    assert rec["sample"] == {"epoch": 7, "size": 4, "blocks": tree.blocks}
    other = crypto.generate_keypair()[1]   # another attester draws another sample
    assert U.unit_sample(SEED, job.cid, other, tree.root, tree.blocks, 4) != asked
    with pytest.raises(ValueError, match="no seed"):
        attest_sampled_work(job, _issuance(proof), _commit(tree, proof), tree.reveal, priv,
                            beacon=U.no_beacon, epoch=7, size=4)


@pytest.mark.property
def test_inflated_units_are_refused_when_drawn_and_signed_only_when_missed():
    job, proof = _job()
    tree = _inflated(proof)
    bad = tree.blocks - 1
    refused = signed = 0
    for i in range(60):
        priv = hashlib.sha256(f"attester {i}".encode()).hexdigest()
        pub = crypto.public_from_private(priv)
        drawn = bad in U.unit_sample(SEED, job.cid, pub, tree.root, tree.blocks, 3)
        try:
            att = attest_sampled_work(job, _issuance(proof), _commit(tree, proof), tree.reveal,
                                      priv, beacon=beacon, epoch=7, size=3)
        except ValueError:
            assert drawn
            refused += 1
            continue
        assert not drawn
        signed += 1
        # It vouched only for its sample: the false unit is outside it, so it is not reportable.
        unit = U.unit_record(job.to_record(), tree.blocks, tree.reveal(bad), SEED)
        assert prove_false_units(att, unit, "r", work_check=job_record_contradicts,
                                 beacon=beacon) is None
    assert refused and signed


def _lying_attestation(job, proof, tree, priv, *, units=None, size=3, sample=True):
    record = {"kind": "pls-work-attestation", "issuance": "iss", "job": job.cid,
              "job_digest": proof.digest, "units": tree.units if units is None else units,
              "units_root": tree.root, "verdict": "useful",
              "attester": crypto.address(crypto.public_from_private(priv))}
    if sample:
        record["sample"] = {"epoch": 7, "size": size, "blocks": tree.blocks}
    return attest(record, priv, author_field="attester")


def _drawing(job, tree, index, size=3):
    """An attester key whose sample contains ``index``, and one whose sample does not."""
    hit = miss = None
    for i in range(500):
        priv = hashlib.sha256(f"key {i}".encode()).hexdigest()
        drawn = index in U.unit_sample(SEED, job.cid, crypto.public_from_private(priv),
                                       tree.root, tree.blocks, size)
        if drawn and hit is None:
            hit = priv
        if not drawn and miss is None:
            miss = priv
        if hit and miss:
            return hit, miss
    raise AssertionError("no keys found")


@pytest.mark.property
def test_signing_a_drawn_false_unit_is_false_work_and_verifies_on_its_own():
    job, proof = _job()
    tree = _inflated(proof)
    bad = tree.blocks - 1
    hit, miss = _drawing(job, tree, bad)
    unit = U.unit_record(job.to_record(), tree.blocks, tree.reveal(bad), SEED)
    lie = _lying_attestation(job, proof, tree, hit)
    ev = prove_false_units(lie, unit, "r", work_check=job_record_contradicts, beacon=beacon)
    assert ev is not None and ev.offence == FALSE_WORK and ev.offender == lie.author_pub
    assert verify_vote_slashing(ev, work_check=job_record_contradicts, beacon=beacon)
    assert verify_vote_slashing(vote_slashing_from_record(ev.to_record()),
                                work_check=job_record_contradicts, beacon=beacon)
    assert not verify_vote_slashing(ev, work_check=job_record_contradicts)       # no beacon
    assert not verify_vote_slashing(ev, beacon=beacon)                           # no re-execution
    assert not verify_vote_slashing(ev, work_check=job_record_contradicts,
                                    beacon=lambda e: b"\x01" * 32)               # another seed
    # The same lie by a key that did not draw the unit is not reportable over it.
    assert prove_false_units(_lying_attestation(job, proof, tree, miss), unit, "r",
                             work_check=job_record_contradicts, beacon=beacon) is None
    # A unit that re-executes correctly proves nothing, even inside the sample.
    drawn = U.unit_sample(SEED, job.cid, lie.author_pub, tree.root, tree.blocks, 3)
    good = [i for i in drawn if i != bad][0]
    ok = U.unit_record(job.to_record(), tree.blocks, tree.reveal(good), SEED)
    assert prove_false_units(lie, ok, "r", work_check=job_record_contradicts,
                             beacon=beacon) is None


@pytest.mark.property
def test_signed_units_that_the_root_contradicts_are_false_without_re_execution():
    job, proof = _job()
    tree = U.UnitTree(U.blocks_of(proof.bytecode))   # an honest tree
    priv = crypto.generate_keypair()[0]
    lie = _lying_attestation(job, proof, tree, priv, units=tree.units + 500)
    index = U.unit_sample(SEED, job.cid, lie.author_pub, tree.root, tree.blocks, 3)[0]
    unit = U.unit_record(job.to_record(), tree.blocks, tree.reveal(index), SEED)
    ev = prove_false_units(lie, unit, "r", work_check=lambda rec, d: False, beacon=beacon)
    assert ev is not None
    # Without a sample the attester vouched for every unit, so any unit proves it.
    full = _lying_attestation(job, proof, _inflated(proof), priv, sample=False)
    big = _inflated(proof)
    unit = U.unit_record(job.to_record(), big.blocks, big.reveal(big.blocks - 1), None)
    assert prove_false_units(full, unit, "r", work_check=job_record_contradicts) is not None


@pytest.mark.property
def test_an_honest_attester_is_never_reportable():
    job, proof = _job()
    tree = U.UnitTree(U.blocks_of(proof.bytecode))
    priv = crypto.generate_keypair()[0]
    att = attest_sampled_work(job, _issuance(proof), _commit(tree, proof), tree.reveal, priv,
                              beacon=beacon, epoch=7, size=5)
    for i in range(tree.blocks):
        unit = U.unit_record(job.to_record(), tree.blocks, tree.reveal(i), SEED)
        assert prove_false_units(att, unit, "r", work_check=job_record_contradicts,
                                 beacon=beacon) is None


@pytest.mark.property
def test_the_gadget_burns_a_registered_attester_only_with_the_beacon():
    job, proof = _job()
    tree = _inflated(proof)
    hit, _ = _drawing(job, tree, tree.blocks - 1)
    lie = _lying_attestation(job, proof, tree, hit)
    unit = U.unit_record(job.to_record(), tree.blocks, tree.reveal(tree.blocks - 1), SEED)
    ev = prove_false_units(lie, unit, "r", work_check=job_record_contradicts, beacon=beacon)
    witness = crypto.generate_keypair()[1]
    slashed = []
    gadget = FinalityGadget(Checkpoint(0, None, "s"), [witness], on_slash=slashed.append,
                            work_check=job_record_contradicts, unit_beacon=beacon)
    gadget.register_attester(lie.author_pub, bond=1)
    assert gadget.add_evidence(ev) and slashed == [ev]
    blind = FinalityGadget(Checkpoint(0, None, "s"), [witness],
                           work_check=job_record_contradicts)
    blind.register_attester(lie.author_pub, bond=1)
    assert not blind.add_evidence(ev)


@pytest.mark.property
def test_a_sampled_attestation_counts_only_with_a_seed_for_its_epoch():
    job, proof = _job()
    tree = U.UnitTree(U.blocks_of(proof.bytecode))
    priv = crypto.generate_keypair()[0]
    iss = _issuance(proof)
    att = attest_sampled_work(job, iss, _commit(tree, proof), tree.reveal, priv,
                              beacon=beacon, epoch=7, size=4)
    owner_of = {att.record["attester"]: "did:owner"}
    kw = dict(issuance_cid=iss.cid, job_cid=job.cid, job_digest=proof.digest,
              owner_of=owner_of, excluded=set(), units=tree.units)
    assert counted_attestations([att], **kw) == {}
    assert counted_attestations([att], beacon=U.no_beacon, sample_size=4, **kw) == {}
    assert counted_attestations([att], beacon=beacon, **kw) == {}       # the web sets no size
    assert counted_attestations([att], beacon=beacon, sample_size=5, **kw) == {}   # too small
    assert list(counted_attestations([att], beacon=beacon, sample_size=4, **kw)) == ["did:owner"]
    # A job with fewer units than the size: a sample of all of them counts.
    small, small_proof = _job(sources=2)
    tiny = U.UnitTree(U.blocks_of(small_proof.bytecode))
    assert tiny.blocks < 4
    iss_s = _issuance(small_proof)
    att_s = attest_sampled_work(small, iss_s, _commit(tiny, small_proof), tiny.reveal, priv,
                                beacon=beacon, epoch=7, size=tiny.blocks)
    owner_of_s = {att_s.record["attester"]: "did:owner"}
    assert list(counted_attestations(
        [att_s], issuance_cid=iss_s.cid, job_cid=small.cid, job_digest=small_proof.digest,
        owner_of=owner_of_s, excluded=set(), beacon=beacon, sample_size=8)) == ["did:owner"]


def _pls_sim():
    path = Path(__file__).resolve().parents[2] / "tools" / "pls_sim.py"
    spec = importlib.util.spec_from_file_location("pls_sim_units", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.property
def test_the_simulator_draws_as_the_protocol_and_detection_matches_the_prediction():
    sim = _pls_sim()
    for salt in (b"a", b"b" * 32, SEED):
        for n, k in ((1, 1), (5, 3), (64, 8), (64, 64)):
            assert sim.sample_draw(salt, n, k) == sample_indices(salt, n, k)
    assert sim.detection_predicted(64, 1, 64, 1) == 1
    assert sim.detection_predicted(64, 1, 8, 1) == Fraction(1, 8)
    # Measured with the real draw (the attester's salt from its key): within a few percent.
    job, proof = _job()
    tree = _inflated(proof, extra_blocks=2)
    bad = {tree.blocks - 1, tree.blocks - 2}
    trials, hits = 1500, 0
    for i in range(trials):
        pub = crypto.public_from_private(hashlib.sha256(f"t{i}".encode()).hexdigest())
        if bad & set(U.unit_sample(SEED, job.cid, pub, tree.root, tree.blocks, 3)):
            hits += 1
    predicted = float(sim.detection_predicted(tree.blocks, 2, 3, 1))
    assert abs(hits / trials - predicted) < 0.05
