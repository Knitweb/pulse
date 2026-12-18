"""False-work evidence on the vote-slashing path (#412, R4b evidence half).

A signed ``useful`` work attestation whose job, re-executed, compiles to another digest is
slashable on its own. ``verify_vote_slashing`` re-executes through an injected ``work_check``
(fabric does not import pouw), and a ``FinalityGadget`` accepts the evidence only for a
registered attester key, then calls the unchanged ``on_slash(evidence)`` hook.
"""
from __future__ import annotations

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.attest import attest
from knitweb.fabric.checkpoint import Checkpoint, CheckpointError, FinalityGadget
from knitweb.fabric.equivocation import FALSE_WORK, prove_false_work, verify_vote_slashing
from knitweb.p2p.wire import vote_slashing_from_record
from knitweb.pouw.job import SynapticCompileJob, execute, job_record_contradicts

WORK_KIND = "pls-work-attestation"


def _job():
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 7, "originator": "org-7",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/7"}]},
                             originator_pub=pub)
    return job, execute(job, priv)


def _attestation(job, digest, priv=None):
    priv = priv or crypto.generate_keypair()[0]
    record = {"kind": WORK_KIND, "issuance": "iss-cid", "job": job.cid, "job_digest": digest,
              "verdict": "useful", "attester": crypto.address(crypto.public_from_private(priv))}
    return attest(record, priv, author_field="attester")


@pytest.mark.property
def test_job_record_is_the_cid_record_and_re_execution_decides():
    job, proof = _job()
    rec = job.to_record()
    assert canonical.cid(rec) == job.cid
    assert not job_record_contradicts(rec, proof.digest)
    assert job_record_contradicts(rec, "00" * 32)
    for bad in ({}, {"kind": "other"}, dict(rec, relations=[{"x": 1}]), "nope"):
        assert not job_record_contradicts(bad, "00" * 32)


@pytest.mark.property
def test_a_false_useful_attestation_is_slashable_and_an_honest_one_is_not():
    job, proof = _job()
    honest = _attestation(job, proof.digest)
    assert prove_false_work(honest, job.to_record(), "r", work_check=job_record_contradicts) is None
    lie = _attestation(job, "00" * 32)
    ev = prove_false_work(lie, job.to_record(), "r", work_check=job_record_contradicts)
    assert ev is not None and ev.offence == FALSE_WORK and ev.offender == lie.author_pub
    assert ev.network is None
    assert verify_vote_slashing(ev, work_check=job_record_contradicts)
    assert not verify_vote_slashing(ev)  # re-execution is required
    # the record round-trips over the wire
    assert verify_vote_slashing(vote_slashing_from_record(ev.to_record()),
                                work_check=job_record_contradicts)


@pytest.mark.property
def test_tampered_false_work_evidence_does_not_verify():
    job, proof = _job()
    ev = prove_false_work(_attestation(job, "00" * 32), job.to_record(), "r",
                          work_check=job_record_contradicts)
    other_job, _ = _job()
    swaps = [
        dict(ev.__dict__, vote_b={"record": other_job.to_record(), "sig": ""}),  # CID mismatch
        dict(ev.__dict__, author_pub=crypto.generate_keypair()[1]),  # wrong key
        dict(ev.__dict__, vote_a={"record": dict(ev.vote_a["record"], verdict="useless"),
                                  "sig": ev.vote_a["sig"]}),
    ]
    for fields in swaps:
        assert not verify_vote_slashing(type(ev)(**fields), work_check=job_record_contradicts)
    with pytest.raises(TypeError):
        prove_false_work(_attestation(job, "00" * 32), job.to_record(), "r")  # work_check needed


@pytest.mark.property
def test_the_gadget_slashes_only_registered_attesters_through_on_slash():
    job, _ = _job()
    priv = crypto.generate_keypair()[0]
    ev = prove_false_work(_attestation(job, "00" * 32, priv), job.to_record(), "r",
                          work_check=job_record_contradicts)
    witness = crypto.generate_keypair()[1]
    slashed = []
    gadget = FinalityGadget(Checkpoint(0, None, "state-0"), [witness],
                            on_slash=slashed.append, work_check=job_record_contradicts)
    assert not gadget.add_evidence(ev)  # not a registered attester
    with pytest.raises(CheckpointError):
        gadget.register_attester(ev.author_pub, bond=0)  # no bond, no registration
    assert not gadget.add_evidence(ev)
    gadget.register_attester(ev.author_pub, bond=1)
    assert gadget.add_evidence(ev) and slashed == [ev]
    assert gadget.add_evidence(ev) and slashed == [ev]  # once per key
    no_check = FinalityGadget(Checkpoint(0, None, "state-0"), [witness])
    no_check.register_attester(ev.author_pub, bond=1)
    assert not no_check.add_evidence(ev)
    assert gadget.policy().witnesses == frozenset({witness})  # witness set untouched
