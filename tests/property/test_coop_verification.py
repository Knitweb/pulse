"""Cooperative verification (#423): work assignment, confidence states, fraud path, efficiency."""

from __future__ import annotations

import hashlib
import sys
from fractions import Fraction
from math import comb
from pathlib import Path

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric import coop
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import Checkpoint, FinalityGadget
from knitweb.fabric.coop import FINAL, RECEIVED, REJECTED, SAMPLED, CoopConfig, CoopVerifier
from knitweb.fabric.equivocation import (
    FALSE_ATTESTATION,
    VoteSlashing,
    prove_false_attestation,
    verify_vote_slashing,
)
from knitweb.fabric.node import _record_signable
from knitweb.p2p.wire import vote_slashing_from_record

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import coop_bench  # noqa: E402


def _priv(tag) -> str:
    return hashlib.sha256(f"coop-test|{tag}".encode()).hexdigest()


AUTHOR = _priv("author")
AUTHOR_PUB = crypto.public_from_private(AUTHOR)


def _envelope(n: int, *, forged: bool = False) -> tuple[str, dict, str]:
    record = {"kind": "note", "n": n}
    signed = {"other": n} if forged else record
    return AUTHOR_PUB, record, crypto.sign(AUTHOR, _record_signable(signed))


def _web(n: int, config: CoopConfig = CoopConfig(), **kwargs) -> list[CoopVerifier]:
    privs = [_priv(i) for i in range(n)]
    pubs = [crypto.public_from_private(p) for p in privs]
    return [CoopVerifier(p, pubs, config, seed=bytes([i]) * 32, **kwargs)
            for i, p in enumerate(privs)]


def _batch(node: CoopVerifier, *envelopes) -> Attestation:
    """A batch ``node`` signs for ``envelopes`` without checking them (a lazy liar)."""
    entries = sorted(coop.envelope_id(canonical.cid(r), a, s) for a, r, s in envelopes)
    body = {"kind": coop.RECORDS_VERIFIED_KIND, "network": node.config.network,
            "witness": node.address, "batch": entries}
    return Attestation(body, node.pub, crypto.sign(node.priv, canonical.encode(body)))


def _deliver(nodes, atts) -> None:
    for node in nodes:
        for att in atts:
            node.add_attestation(att)


# -- the full check and the assignment ----------------------------------------------------------


def test_the_full_check_is_the_fabric_ingest_check():
    from knitweb.fabric.node import _RECORD_TAG

    assert coop.RECORD_TAG == _RECORD_TAG
    author, record, sig = _envelope(1)
    assert coop.envelope_ok(author, record, sig)
    assert not coop.envelope_ok(*_envelope(1, forged=True))
    assert not coop.envelope_ok(author, {"x": 1.5}, sig)   # non-canonical never verifies


def test_assignment_is_deterministic_balanced_and_moves_only_the_slots_of_a_departed_key():
    pubs = [crypto.public_from_private(_priv(i)) for i in range(10)]
    a, b = coop.Assignment(pubs, 3), coop.Assignment(reversed(pubs), 3)
    load = {key: 0 for key in pubs}
    for slot in range(coop.SLOTS):
        got = a.of_slot(slot)
        assert got == b.of_slot(slot) and len(got) == 3 and got <= set(pubs)
        for key in got:
            load[key] += 1
    expected = coop.SLOTS * 3 // 10
    assert all(abs(n - expected) < expected // 4 for n in load.values())

    gone = pubs[0]
    smaller = coop.Assignment(pubs[1:], 3)
    derived = a.without([gone])
    for slot in range(coop.SLOTS):
        assert derived.of_slot(slot) == smaller.of_slot(slot)
        if gone not in a.of_slot(slot):
            assert smaller.of_slot(slot) == a.of_slot(slot)


def test_spot_checks_follow_the_rate_and_a_secret_seed():
    one, two = _web(2, CoopConfig(spot_bps=500))
    ids = [coop.envelope_id(f"cid{i}", "a", "s") for i in range(8000)]
    picked_one = {e for e in ids if one._spot(e)}
    picked_two = {e for e in ids if two._spot(e)}
    assert 0.03 < len(picked_one) / len(ids) < 0.07
    assert len(picked_one & picked_two) < len(picked_one) // 4   # independent per node
    assert not any(_web(1, CoopConfig(spot_bps=0))[0]._spot(e) for e in ids)


# -- states ------------------------------------------------------------------------------------


def test_a_record_moves_from_received_through_sampled_to_final():
    nodes = _web(6, CoopConfig(spot_bps=0))
    envelope = _envelope(7)
    cid = canonical.cid(envelope[1])
    assigned = nodes[0].assign(cid)
    states = {n.pub: n.receive(*envelope).state for n in nodes}
    for node in nodes:
        assert states[node.pub] == (SAMPLED if node.pub in assigned else RECEIVED)
    _deliver(nodes, [att for n in nodes for att in n.flush()])

    other = next(n for n in nodes if n.pub not in assigned)
    status = other.status(cid)
    assert status.state == SAMPLED and status.attesters == 2 and not status.checked
    assert status.risk_ppm == coop.to_ppm(Fraction(3, 10) ** 2) == 90_000
    assert other.stats["record_checks"] == 0
    assert other.stats["batch_checks"] == 2           # stops at the quorum k = 2 of r = 3

    for node in nodes:
        node.finalise(1)
    final = other.status(cid)
    assert final.state == FINAL
    assert final.risk_ppm == coop.to_ppm(coop.undetected_risk(6, 3000, 3, 0))
    assert next(n for n in nodes if n.pub in assigned).status(cid).risk_ppm == 0


def test_a_record_whose_verifiers_stay_silent_is_checked_at_finalisation():
    node = _web(6, CoopConfig(spot_bps=0))[0]
    envelope = next(e for e in (_envelope(i) for i in range(50))
                    if node.pub not in node.assign(canonical.cid(e[1])))
    cid = canonical.cid(envelope[1])
    assert node.receive(*envelope).state == RECEIVED
    node.finalise(1)
    assert node.status(cid) == coop.RecordStatus(FINAL, 0, 0, True)
    assert node.stats["record_checks"] == 1


def test_a_cid_mismatch_or_unencodable_record_is_refused():
    node = _web(3)[0]
    author, record, sig = _envelope(1)
    with pytest.raises(coop.CoopError):
        node.receive(author, record, sig, cid="bafy-not-it")
    with pytest.raises(coop.CoopError):
        node.receive(author, {"x": 0.5}, sig)


def test_use_policy_is_opt_in():
    sampled = coop.RecordStatus(SAMPLED, 90_000, 2, False)
    final = coop.RecordStatus(FINAL, 3, 2, False)
    assert not coop.UsePolicy().allows(sampled, 1)
    assert coop.UsePolicy().allows(final, 10**30)
    small = coop.UsePolicy(sampled_limit=1_000, max_risk_ppm=100_000)
    assert small.allows(sampled, 1_000) and not small.allows(sampled, 1_001)
    assert not coop.UsePolicy(sampled_limit=1_000, max_risk_ppm=50_000).allows(sampled, 1)
    assert not small.allows(coop.RecordStatus(RECEIVED, 0, 0, False), 1)
    assert not small.allows(None, 1)


def test_undetected_risk_formula():
    s = 1 - Fraction(500, 10_000)
    assert coop.undetected_risk(30, 3000, 3, 500) == Fraction(comb(9, 3), comb(30, 3)) * s ** 21
    assert coop.undetected_risk(30, 3000, 3, 500, grinding=True) == s ** 21
    assert coop.undetected_risk(10, 1000, 3, 500) == 0          # one byzantine key cannot fill r
    assert coop.undetected_risk(10, 1000, 3, 500, grinding=True) == 0
    assert coop.to_ppm(Fraction(1, 3)) == 333_334                # rounded up


# -- fraud path --------------------------------------------------------------------------------


def test_a_false_attestation_is_slashable_evidence_routed_to_the_gadget():
    slashed = []
    nodes = _web(6, CoopConfig(spot_bps=0))
    gadget = FinalityGadget(Checkpoint(0, None, "genesis"), [nodes[5].pub],
                            on_slash=slashed.append)
    honest = nodes[1]
    honest.gadget = gadget
    liar = nodes[0]
    forged = _envelope(3, forged=True)
    cid = canonical.cid(forged[1])

    assert honest.receive(*forged, force=True).state == REJECTED
    assert honest.add_attestation(_batch(liar, forged)) == "slashable"
    evidence = honest.evidence[liar.pub]
    assert evidence.offence == FALSE_ATTESTATION and verify_vote_slashing(evidence)
    assert verify_vote_slashing(vote_slashing_from_record(evidence.to_record()))
    assert honest.outbox == [evidence]
    assert gadget.evidence[liar.pub] == evidence and slashed == [evidence]   # once, via the hook
    assert not FinalityGadget(Checkpoint(0, None, "g"), [nodes[5].pub]).add_evidence(evidence)

    other = nodes[2]
    assert other.receive(*forged).state == RECEIVED
    assert other.add_evidence(evidence)
    assert other.status(cid).state == REJECTED
    assert liar.pub in other.evidence


def test_a_slashed_verifier_no_longer_counts_and_its_share_is_reassigned():
    nodes = _web(6, CoopConfig(spot_bps=0))
    liar, watcher = nodes[0], nodes[1]
    good = next(e for e in (_envelope(i) for i in range(200))
                if liar.pub in watcher.assign(canonical.cid(e[1]))
                and watcher.pub not in watcher.assign(canonical.cid(e[1])))
    forged = _envelope(999, forged=True)
    watcher.receive(*good)
    watcher.add_attestation(_batch(liar, good, forged))
    co = next(n for n in nodes if n.pub in watcher.assign(canonical.cid(good[1]))
              and n is not liar)
    co.receive(*good)
    watcher.add_attestation(co.flush()[0])
    assert watcher.status(canonical.cid(good[1])).state == SAMPLED

    finder = nodes[2]
    finder.receive(*forged, force=True)
    finder.add_attestation(_batch(liar, good, forged))
    assert watcher.add_evidence(finder.outbox[0])
    assert liar.pub not in watcher.assign(canonical.cid(good[1]))   # reassigned without it
    after = watcher.status(canonical.cid(good[1]))
    if watcher.pub in watcher.assign(canonical.cid(good[1])):    # its share now: checked here
        assert after == coop.RecordStatus(SAMPLED, 0, 0, True)
    else:
        assert after.state == RECEIVED and after.attesters == 1


def test_an_honest_attester_cannot_be_framed_with_a_broken_copy():
    honest = _web(3, CoopConfig(spot_bps=0))[0]
    author, record, sig = _envelope(5)
    honest.receive(author, record, sig, force=True)
    (att,) = honest.flush()
    broken = crypto.sign(AUTHOR, b"something else")
    assert prove_false_attestation(att, author, record, broken, "reporter") is None
    forged = VoteSlashing(honest.pub, FALSE_ATTESTATION, {"record": att.record, "sig": att.sig},
                          {"record": {"author": author, "record": record}, "sig": broken}, "r")
    assert not verify_vote_slashing(forged)
    assert prove_false_attestation(att, author, record, sig, "reporter") is None   # valid record


def test_malformed_batches_are_refused():
    node, peer = _web(2)
    att = _batch(peer, _envelope(1))
    for bad in ({**att.record, "batch": []}, {**att.record, "batch": ["b", "a"]},
                {**att.record, "network": 2}, {**att.record, "extra": 1}):
        with pytest.raises(coop.CoopError):
            node.add_attestation(Attestation(bad, peer.pub, att.sig))
    stranger = CoopVerifier(_priv("stranger"), [])
    with pytest.raises(coop.CoopError):
        node.add_attestation(_batch(stranger, _envelope(1)))
    assert node.add_attestation(att) == "kept"
    assert node.add_attestation(att) == "duplicate"


# -- measured efficiency -----------------------------------------------------------------------


@pytest.mark.parametrize("f_bps", [0, 3000])
def test_bench_work_per_node_and_detection(f_bps):
    row = coop_bench.run(30, f_bps, m=400, bad_bps=300, mode="random")
    before, after = row["before"], row["after_mean"]
    assert after["cids"] == before["cids"] == 400              # integrity stays per record
    # Target r/N + s = 15 %. With 30 % liars, all caught and slashed, the 70 % honest nodes take
    # over their share, and one epoch of 400 records amortises few batch signatures.
    assert row["sig_ratio"] < (0.5 if f_bps else 0.25)
    assert row["detected"] == 1.0 and row["good_final"] == 1.0
