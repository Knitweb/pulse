"""Finality gadget (#403): FFG-style checkpoints, accountable safety, liveness and evidence.

The safety tests are seeded property tests: random checkpoint trees, random honest/byzantine
splits of the witness set and random vote schedules. Honest witnesses sign through
``CheckpointWitness`` (which refuses slashable votes); byzantine witnesses sign anything.
"""
from __future__ import annotations

import hashlib
import itertools
import random

import pytest

from knitweb.core import canonical
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import (
    Checkpoint,
    CheckpointError,
    CheckpointWitness,
    FinalityGadget,
    sign_vote,
)
from knitweb.fabric.equivocation import (
    DOUBLE_VOTE,
    SURROUND_VOTE,
    VoteSlashing,
    prove_vote_slashing,
    slashable_offence,
    verify_vote_slashing,
)
from knitweb.ledger.knit import MAINNET
from knitweb.p2p.wire import vote_slashing_from_record

GENESIS = Checkpoint(0, None, "state-0")


def _priv(tag: str) -> str:
    return hashlib.sha256(f"finality-test:{tag}".encode()).hexdigest()


def _witnesses(n: int, tag: str) -> list[CheckpointWitness]:
    return [CheckpointWitness(_priv(f"{tag}-{i}")) for i in range(n)]


def _quorum(n: int) -> int:
    return 2 * n // 3 + 1


def _chain(length: int, tag: str = "main") -> list[Checkpoint]:
    chain = [GENESIS]
    for _ in range(length):
        chain.append(chain[-1].child(f"{tag}-{chain[-1].epoch + 1}"))
    return chain


def _gadget(witnesses, checkpoints=(), **kw) -> FinalityGadget:
    gadget = FinalityGadget(GENESIS, [w.pub for w in witnesses], **kw)
    for cp in sorted(checkpoints, key=lambda c: c.epoch):
        if cp.epoch:
            gadget.add_checkpoint(cp)
    return gadget


def _path(leaf: Checkpoint, by_cid: dict) -> list[Checkpoint]:
    path = [leaf]
    while path[-1].parent is not None:
        path.append(by_cid[path[-1].parent])
    return path[::-1]   # path[e] is the checkpoint at epoch e


# -- random scenarios ------------------------------------------------------------------------


def _random_tree(rng: random.Random, depth: int, universe=None) -> list[list[Checkpoint]]:
    """Checkpoints by epoch; with ``universe`` some checkpoints declare a random witness set."""
    by_epoch = [[GENESIS]]
    for e in range(1, depth + 1):
        layer = []
        for i in range(rng.choice((1, 2, 2, 3))):
            witnesses = None
            if universe is not None and rng.random() < 0.25:
                witnesses = rng.sample(universe, rng.randint(3, len(universe)))
            layer.append(rng.choice(by_epoch[e - 1]).child(f"s{e}-{i}", witnesses))
        by_epoch.append(layer)
    return by_epoch


def _honest_votes(rng, witness: CheckpointWitness, leaves, by_cid, depth, split_leaf):
    """Votes of a witness that follows the rules: along one fork, or switching forks at random."""
    leaf = split_leaf or rng.choice(leaves)
    path = _path(leaf, by_cid)
    votes = []
    for e in range(1, depth + 1):
        if split_leaf is None and rng.random() < 0.25:
            path = _path(rng.choice(leaves), by_cid)
        if rng.random() < 0.1:
            continue   # offline this epoch
        low = witness.last[0] if witness.last else 0
        sources = path[low:e]
        if not sources:
            continue
        source = sources[-1] if split_leaf or rng.random() < 0.7 else rng.choice(sources)
        try:
            votes.append(witness.vote(source, path[e]))
        except CheckpointError:
            pass
    return votes


def _byzantine_votes(rng, witness: CheckpointWitness, leaves, by_cid, depth, fork_leaves):
    """Votes of a witness that ignores the rules: both forks of an attack, plus random links."""
    votes = []
    for leaf in fork_leaves:
        path = _path(leaf, by_cid)
        votes += [sign_vote(witness.priv, path[e - 1], path[e]) for e in range(1, depth + 1)]
    for _ in range(rng.randint(0, 4)):
        path = _path(rng.choice(leaves), by_cid)
        s, t = sorted(rng.sample(range(depth + 1), 2))
        votes.append(sign_vote(witness.priv, path[s], path[t]))
    return votes


def _scenario(seed: int, *, set_changes: bool):
    rng = random.Random(seed)
    if set_changes:
        universe = _witnesses(rng.randint(4, 8), f"u{seed}")
        initial = rng.sample(universe, rng.randint(3, len(universe)))
    else:
        universe = initial = _witnesses(rng.randint(3, 7), f"w{seed}")
    depth = rng.randint(3, 5)
    by_epoch = _random_tree(rng, depth, [w.pub for w in universe] if set_changes else None)
    by_cid = {cp.cid: cp for layer in by_epoch for cp in layer}
    leaves = by_epoch[-1]
    fork_leaves = rng.sample(leaves, min(2, len(leaves)))
    byzantine = set(rng.sample(range(len(universe)), rng.randint(0, len(universe))))
    split = rng.random() < 0.6   # honest witnesses split over the two attacked forks
    votes = []
    for i, w in enumerate(universe):
        if i in byzantine:
            votes += _byzantine_votes(rng, w, leaves, by_cid, depth, fork_leaves)
        else:
            leaf = rng.choice(fork_leaves) if split else None
            votes += _honest_votes(rng, w, leaves, by_cid, depth, leaf)
    rng.shuffle(votes)
    gadget = FinalityGadget(GENESIS, [w.pub for w in initial])
    for layer in by_epoch[1:]:
        for cp in layer:
            gadget.add_checkpoint(cp)
    for vote in votes:
        if vote.author_pub in gadget.known_keys:
            gadget.add_vote(vote)
    byzantine_pubs = {universe[i].pub for i in byzantine}
    return rng, gadget, votes, byzantine_pubs, by_epoch


def _slashable(votes) -> set[str]:
    """Keys with a double or surround pair among all votes (brute force, from the records)."""
    by_key: dict[str, list[Attestation]] = {}
    for v in votes:
        by_key.setdefault(v.author_pub, []).append(v)
    return {
        pub for pub, vs in by_key.items()
        if any(slashable_offence(a.record, b.record) for a, b in itertools.combinations(vs, 2))
    }


def _conflicts(gadget: FinalityGadget) -> list[tuple[str, str]]:
    return [(a, b) for a, b in itertools.combinations(sorted(gadget.finalised), 2)
            if gadget.conflicting(a, b)]


# -- safety ----------------------------------------------------------------------------------


def test_safety_no_conflicting_finality_without_a_slashable_third():
    """Conflicting finalised checkpoints imply ≥ 2q − n (≥ n/3) provably slashable witnesses."""
    conflicts_seen = 0
    for seed in range(100):
        rng, gadget, votes, byzantine, _ = _scenario(seed, set_changes=False)
        counted = [v for v in votes if v.author_pub in gadget.initial.witnesses]
        slashable = _slashable(counted)
        assert slashable <= byzantine, "an honest witness was slashable"
        assert set(gadget.evidence) == slashable
        assert all(verify_vote_slashing(ev) for ev in gadget.evidence.values())
        n, q = len(gadget.initial.witnesses), gadget.initial.required
        if _conflicts(gadget):
            conflicts_seen += 1
            assert len(slashable) >= 2 * q - n
            assert 3 * len(slashable) >= n
        # Fewer byzantine witnesses than 2q − n can never finalise two forks.
        if len(byzantine) < 2 * q - n:
            assert not _conflicts(gadget)
        # Any view (a subset of the votes, in any order) finalises a subset of the full view.
        subset = rng.sample(counted, rng.randint(0, len(counted)))
        view = FinalityGadget(GENESIS, gadget.initial.witnesses)
        for cp in sorted(gadget.checkpoints.values(), key=lambda c: c.epoch)[1:]:
            view.add_checkpoint(cp)
        for vote in subset:
            view.add_vote(vote)
        assert view.justified <= gadget.justified
        assert view.finalised <= gadget.finalised
    assert conflicts_seen > 0, "the adversary never forced a conflict: the test is vacuous"


def test_safety_holds_across_witness_set_changes():
    """With set changes, a conflict implies ≥ 2q − n slashable members of some declared set."""
    conflicts_seen = 0
    for seed in range(60):
        rng, gadget, votes, byzantine, by_epoch = _scenario(1000 + seed, set_changes=True)
        counted = [v for v in votes if v.author_pub in gadget.known_keys]
        slashable = _slashable(counted)
        assert slashable <= byzantine
        # Order independence also holds while finality moves the sets a link needs.
        rng.shuffle(counted)
        again = FinalityGadget(GENESIS, gadget.initial.witnesses)
        for layer in by_epoch[1:]:
            for cp in layer:
                again.add_checkpoint(cp)
        for vote in counted:
            again.add_vote(vote)
        assert (again.justified, again.finalised) == (gadget.justified, gadget.finalised)
        if not _conflicts(gadget):
            continue
        conflicts_seen += 1
        sets = [gadget.initial, *gadget.declared.values()]
        assert any(len(slashable & p.witnesses) >= 2 * p.required - len(p.witnesses)
                   for p in sets)
    assert conflicts_seen > 0


def test_finalisation_is_independent_of_vote_order():
    _, gadget, votes, _, by_epoch = _scenario(7, set_changes=False)
    counted = [v for v in votes if v.author_pub in gadget.initial.witnesses]
    for seed in range(5):
        random.Random(seed).shuffle(counted)
        again = FinalityGadget(GENESIS, gadget.initial.witnesses)
        for layer in by_epoch[1:]:
            for cp in layer:
                again.add_checkpoint(cp)
        for vote in counted:
            again.add_vote(vote)
        assert (again.justified, again.finalised) == (gadget.justified, gadget.finalised)


def test_a_fork_with_two_thirds_byzantine_overlap_is_caught():
    """n = 4, q = 3: two byzantine witnesses double-vote and finalise two forks; both are caught."""
    ws = _witnesses(4, "fork")
    a, b = _chain(2, "a"), _chain(2, "b")
    gadget = _gadget(ws, a + b)
    groups = [(a, [ws[0], ws[2], ws[3]]), (b, [ws[1], ws[2], ws[3]])]
    for chain, group in groups:
        for w in group:
            for e in (1, 2):
                gadget.add_vote(sign_vote(w.priv, chain[e - 1], chain[e]))
    assert {a[1].cid, b[1].cid} <= gadget.finalised
    assert gadget.conflicting(a[1].cid, b[1].cid)
    assert set(gadget.evidence) == {ws[2].pub, ws[3].pub}
    assert {ev.offence for ev in gadget.evidence.values()} == {DOUBLE_VOTE}


# -- the FFG rules ---------------------------------------------------------------------------


def test_justification_and_finalisation_follow_the_quorum():
    ws = _witnesses(4, "rule")
    chain = _chain(3)
    gadget = _gadget(ws, chain)
    for w in ws[:2]:
        gadget.add_vote(w.vote(GENESIS, chain[1]))
    assert chain[1].cid not in gadget.justified          # 2 of 4 < quorum 3
    gadget.add_vote(ws[2].vote(GENESIS, chain[1]))
    assert chain[1].cid in gadget.justified
    assert gadget.last_finalised == GENESIS              # genesis -> direct child finalises genesis
    for w in ws[:3]:
        gadget.add_vote(w.vote(chain[1], chain[2]))
    assert gadget.last_finalised == chain[1]
    assert gadget.last_justified == chain[2]


def test_finalisation_needs_a_quorum_link_to_the_direct_child():
    ws = _witnesses(4, "child")
    chain = _chain(3)
    gadget = _gadget(ws, chain)
    for w in ws[:3]:
        gadget.add_vote(w.vote(GENESIS, chain[1]))
    for w in ws[:3]:   # chain[2] is justified, but from genesis rather than from chain[1]
        gadget.add_vote(sign_vote(w.priv, GENESIS, chain[2]))
    assert chain[2].cid in gadget.justified
    assert chain[1].cid not in gadget.finalised
    for w in ws[:3]:
        gadget.add_vote(sign_vote(w.priv, chain[2], chain[3]))
    assert chain[2].cid in gadget.finalised


def test_links_across_forks_never_count():
    ws = _witnesses(4, "cross")
    a, b = _chain(1, "a"), _chain(2, "b")
    gadget = _gadget(ws, a + b)
    for w in ws:
        gadget.add_vote(sign_vote(w.priv, GENESIS, a[1]))
        gadget.add_vote(sign_vote(w.priv, a[1], b[2]))   # a[1] is not an ancestor of b[2]
    assert b[2].cid not in gadget.justified
    assert (a[1].cid, b[2].cid) not in gadget.links


def test_votes_that_do_not_fit_are_refused():
    ws = _witnesses(4, "refuse")
    chain = _chain(2)
    gadget = _gadget(ws, chain[:2])
    outsider = CheckpointWitness(_priv("outsider"))
    good = ws[0].vote(GENESIS, chain[1])
    other_web = sign_vote(ws[1].priv, GENESIS, chain[1], network=MAINNET + 1)
    forged = Attestation(good.record, ws[1].pub, good.sig)
    backwards = Attestation({**good.record, "source": good.record["target"]}, ws[0].pub, good.sig)
    unknown = sign_vote(ws[2].priv, chain[1], chain[2])
    for vote, reason in [
        (sign_vote(outsider.priv, GENESIS, chain[1]), "not a witness"),
        (other_web, "another web"),
        (forged, "not signed"),
        (backwards, "later epoch"),
        (unknown, "unknown"),
        (Attestation({"kind": "checkpoint-vote"}, ws[0].pub, good.sig), "well-formed"),
    ]:
        with pytest.raises(CheckpointError, match=reason):
            gadget.add_vote(vote)
    assert gadget.add_vote(good) == "kept"
    assert gadget.add_vote(good) == "duplicate"
    assert gadget.add_vote(unknown, [chain[2]]) == "kept"   # the record rides along


def test_checkpoint_records_round_trip_and_validate():
    w = _witnesses(2, "rec")
    cp = GENESIS.child("s1", [w[1].pub, w[0].pub])
    assert cp.witnesses == tuple(sorted([w[0].pub, w[1].pub]))
    assert Checkpoint.from_record(cp.to_record()) == cp
    assert Checkpoint.from_record(canonical.decode(canonical.encode(cp.to_record()))).cid == cp.cid
    bad = [
        {**cp.to_record(), "kind": "other"},
        {**cp.to_record(), "extra": 1},
        {**cp.to_record(), "epoch": -1},
        {**cp.to_record(), "parent": None},
        {**cp.to_record(), "state": ""},
        {**cp.to_record(), "witnesses": []},
        {**cp.to_record(), "witnesses": list(reversed(cp.witnesses))},
        {**cp.to_record(), "witnesses": ["not-a-key"]},
        {**cp.to_record(), "witnesses": [1, "a"]},
    ]
    for record in bad:
        with pytest.raises(CheckpointError):
            Checkpoint.from_record(record)
    gadget = _gadget(w)
    with pytest.raises(CheckpointError, match="unknown parent"):
        gadget.add_checkpoint(cp.child("s2"))
    with pytest.raises(CheckpointError, match="epoch-0"):
        FinalityGadget(cp, [w[0].pub])
    with pytest.raises(CheckpointError, match="initial witness set"):
        FinalityGadget(Checkpoint(0, None, "g", (w[0].pub,)), [w[0].pub])


def test_checkpoint_witness_refuses_slashable_votes():
    w = CheckpointWitness(_priv("guard"))
    chain = _chain(5)
    fork = _chain(5, "fork")
    w.vote(chain[1], chain[3])
    with pytest.raises(CheckpointError, match="already voted"):
        w.vote(chain[1], fork[3])                           # double vote
    with pytest.raises(CheckpointError, match="source is older"):
        w.vote(chain[0], chain[4])                          # would surround (1 -> 3)
    with pytest.raises(CheckpointError, match="later epoch"):
        w.vote(chain[4], chain[4])
    w.vote(chain[2], chain[4])
    assert w.last == (2, 4)


# -- liveness --------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(6))
def test_liveness_an_honest_quorum_finalises_every_epoch(seed):
    rng = random.Random(seed)
    n = rng.randint(3, 10)
    f = rng.randint(0, n - _quorum(n))
    ws = _witnesses(n, f"live{seed}")
    rng.shuffle(ws)
    honest, byzantine = ws[f:], ws[:f]
    gadget = _gadget(ws)
    tip = GENESIS
    for e in range(1, 7):
        target, fork = tip.child(f"head-{e}"), tip.child(f"fork-{e}")
        gadget.add_checkpoint(target)
        gadget.add_checkpoint(fork)
        for w in byzantine:   # silent, voting for a fork, or voting both ways
            mode = rng.choice(("silent", "fork", "both"))
            if mode != "silent":
                gadget.add_vote(sign_vote(w.priv, gadget.source_for(fork), fork))
            if mode == "both":
                gadget.add_vote(sign_vote(w.priv, gadget.source_for(target), target))
        for w in honest:
            gadget.add_vote(w.vote(gadget.source_for(target), target))
        assert target.cid in gadget.justified
        assert gadget.last_finalised == tip
        tip = target
    assert set(gadget.evidence) <= {w.pub for w in byzantine}


def test_no_progress_without_an_honest_quorum():
    ws = _witnesses(4, "stall")
    chain = _chain(2)
    gadget = _gadget(ws, chain)
    for w in ws[:2]:
        gadget.add_vote(w.vote(GENESIS, chain[1]))
    assert gadget.justified == gadget.finalised == {GENESIS.cid}


# -- witness-set changes and slashing --------------------------------------------------------


def test_witness_set_changes_only_at_a_finalised_checkpoint():
    old, new = _witnesses(4, "old"), _witnesses(4, "new")
    c1 = GENESIS.child("1")
    hand_over = c1.child("2", [w.pub for w in new])
    c3 = hand_over.child("3")
    c4 = c3.child("4")
    gadget = _gadget(old, [c1, hand_over, c3, c4])
    for w in old[:3]:
        gadget.add_vote(w.vote(GENESIS, c1))
        gadget.add_vote(w.vote(c1, hand_over))
    assert hand_over.cid in gadget.justified
    assert gadget.policy().witnesses == frozenset(w.pub for w in old)
    for w in old[:3]:   # the old set alone cannot move past the declared change
        gadget.add_vote(w.vote(hand_over, c3))
    assert c3.cid not in gadget.justified
    assert gadget.policy().witnesses == frozenset(w.pub for w in old)
    for w in new[:3]:   # with the declared set co-signing, the hand-over is finalised
        gadget.add_vote(w.vote(hand_over, c3))
    assert hand_over.cid in gadget.finalised
    assert gadget.policy().witnesses == frozenset(w.pub for w in new)
    for w in old:       # from here the old set counts for nothing
        gadget.add_vote(sign_vote(w.priv, c3, c4))
    assert c4.cid not in gadget.justified
    for w in new[:3]:
        gadget.add_vote(w.vote(c3, c4))
    assert c3.cid in gadget.finalised


def test_a_slashed_witness_leaves_the_set_at_the_next_finalised_checkpoint():
    ws = _witnesses(4, "slash")
    honest, cheat = ws[:3], ws[3]
    calls = []
    c1, x1 = GENESIS.child("1"), GENESIS.child("1x")
    gadget = _gadget(ws, [c1, x1], on_slash=calls.append)
    for w in honest:
        gadget.add_vote(w.vote(GENESIS, c1))
    assert gadget.add_vote(sign_vote(cheat.priv, GENESIS, c1)) == "kept"
    assert gadget.add_vote(sign_vote(cheat.priv, GENESIS, x1)) == "slashable"
    assert [ev.author_pub for ev in calls] == [cheat.pub]
    assert verify_vote_slashing(calls[0])
    assert cheat.pub in gadget.policy().witnesses        # not final yet
    c2 = gadget.propose(c1, "2")
    assert c2.witnesses == tuple(sorted(w.pub for w in honest))
    gadget.add_checkpoint(c2)
    for w in honest:
        gadget.add_vote(w.vote(c1, c2))
    assert c1.cid in gadget.finalised and cheat.pub in gadget.policy().witnesses
    c3 = gadget.propose(c2, "3")
    assert c3.witnesses is None                          # the removal is already declared
    gadget.add_checkpoint(c3)
    for w in honest:
        gadget.add_vote(w.vote(c2, c3))
    assert c2.cid in gadget.finalised
    assert gadget.policy().witnesses == frozenset(w.pub for w in honest)
    gadget.add_vote(sign_vote(cheat.priv, c1, c3))       # more offences: the hook ran once
    assert len(calls) == 1


# -- evidence --------------------------------------------------------------------------------


def test_double_and_surround_votes_make_verifiable_evidence():
    w = CheckpointWitness(_priv("ev"))
    chain, fork = _chain(5), _chain(5, "fork")
    cases = [
        (sign_vote(w.priv, chain[1], chain[3]), sign_vote(w.priv, chain[1], fork[3]), DOUBLE_VOTE),
        (sign_vote(w.priv, chain[1], chain[3]), sign_vote(w.priv, chain[2], chain[3]), DOUBLE_VOTE),
        (sign_vote(w.priv, chain[0], chain[5]), sign_vote(w.priv, chain[2], chain[3]), SURROUND_VOTE),
    ]
    for a, b, offence in cases:
        ev = prove_vote_slashing(a, b, reporter="r")
        assert ev is not None and ev.offence == offence and ev.offender == w.pub
        assert verify_vote_slashing(ev)
        assert prove_vote_slashing(b, a, reporter="r").cid == ev.cid   # canonical order
        parsed = vote_slashing_from_record(canonical.decode(canonical.encode(ev.to_record())))
        assert parsed == ev and verify_vote_slashing(parsed)


def test_evidence_does_not_verify_when_tampered_or_not_slashable():
    w, other = CheckpointWitness(_priv("t1")), CheckpointWitness(_priv("t2"))
    chain, fork = _chain(4), _chain(4, "fork")
    a, b = sign_vote(w.priv, chain[1], chain[3]), sign_vote(w.priv, chain[1], fork[3])
    ev = prove_vote_slashing(a, b, reporter="r")
    rec_a = ev.vote_a["record"]
    tampered = {**rec_a, "target": {**rec_a["target"], "cid": "x"}}
    for bad in [
        VoteSlashing(ev.author_pub, ev.offence, {**ev.vote_a, "record": tampered}, ev.vote_b, "r"),
        VoteSlashing(ev.author_pub, ev.offence, {**ev.vote_a, "sig": ev.vote_b["sig"]},
                     ev.vote_b, "r"),
        VoteSlashing(ev.author_pub, SURROUND_VOTE, ev.vote_a, ev.vote_b, "r"),
        VoteSlashing(ev.author_pub, "other", ev.vote_a, ev.vote_b, "r"),
        VoteSlashing(other.pub, ev.offence, ev.vote_a, ev.vote_b, "r"),
        VoteSlashing(ev.author_pub, ev.offence, {"record": rec_a}, ev.vote_b, "r"),
    ]:
        assert not verify_vote_slashing(bad)
    resigned = sign_vote(w.priv, chain[1], chain[3])
    assert prove_vote_slashing(a, resigned, "r") is None            # same content
    assert prove_vote_slashing(a, sign_vote(other.priv, chain[1], fork[3]), "r") is None
    assert prove_vote_slashing(a, sign_vote(w.priv, chain[1], fork[3], MAINNET + 1), "r") is None
    assert prove_vote_slashing(a, sign_vote(w.priv, chain[2], chain[4]), "r") is None


@pytest.mark.parametrize("seed", range(5))
def test_votes_signed_by_an_honest_witness_never_form_evidence(seed):
    rng = random.Random(seed)
    w = CheckpointWitness(_priv(f"h{seed}"))
    chains = [_chain(12, f"f{i}") for i in range(3)]
    votes, refused = [], 0
    for _ in range(40):
        chain = rng.choice(chains)
        last_source, last_target = w.last or (0, 0)
        t = min(12, last_target + rng.randint(0, 2))
        s = rng.randint(max(0, last_source - 1), t)
        try:
            votes.append(w.vote(chain[s], chain[t]))
        except CheckpointError:
            refused += 1
    assert len(votes) >= 4 and refused > 0
    assert all(prove_vote_slashing(a, b, "r") is None for a, b in itertools.combinations(votes, 2))


def test_gossiped_evidence_slashes_once_and_only_on_its_own_web():
    ws = _witnesses(4, "gossip")
    chain, fork = _chain(1), _chain(1, "fork")
    ev = prove_vote_slashing(sign_vote(ws[3].priv, GENESIS, chain[1]),
                             sign_vote(ws[3].priv, GENESIS, fork[1]), reporter="r")
    calls = []
    gadget = _gadget(ws, on_slash=calls.append)
    assert gadget.add_evidence(ev) and gadget.add_evidence(ev)
    assert len(calls) == 1 and set(gadget.evidence) == {ws[3].pub}
    assert not _gadget(ws, network=MAINNET + 1).add_evidence(ev)
    assert not _gadget(_witnesses(4, "elsewhere")).add_evidence(ev)
