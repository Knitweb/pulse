"""#71: adaptive fanout and leaf early exit cut the reconcile constant factor.

#69's bisection split a mismatched range over the byte keyspace into a fixed
``FANOUT`` children. That keyspace is mostly empty (CIDs use a small alphabet),
so most child probes covered nothing on either side, and every dag-cbor CID
starts ``bafyrei`` while the split only reads the first six code points: real
CIDs were never separated, and every mismatch ended in a forced leaf holding
the whole inventory. These tests pin the fix:

  * **adaptive fanout** — a mismatched range is cut at the bisecting peer's own
    CIDs into ``ceil(count / leaf_max)`` children, clamped to ``[2, FANOUT]``;
    every child is populated on that side and the children tile the range;
  * **early exit** — a leaf exchange is one round trip: the side that opened
    the leaf does not answer the reply;
  * **reduction** — on a small diff over a 4000-CID inventory, with deterministic
    seeds, frames and leaf CIDs drop far below the keyspace split, for real and
    for synthetic CIDs;
  * **exact convergence** — both sides still learn exactly their symmetric
    difference.
"""

import random

import pytest

from knitweb.core import canonical
from knitweb.p2p import wire
from knitweb.p2p.reconcile import (
    FANOUT,
    FULL_HI,
    FULL_LO,
    LEAF_MAX,
    RECONCILE_LEAF,
    RECONCILE_PROBE,
    Reconciler,
    build_probe_frame,
    cid_fingerprint,
    parse_probe_frame,
    reconcile_pair,
    split_range,
)

SEEDS = (71, 72, 73)


def _real_cid(i: int) -> str:
    """A real CIDv1 dag-cbor sha2-256 (``bafyrei...``), deterministic."""
    return canonical.cid({"i": i})


def _hex_cid(i: int) -> str:
    """The synthetic CID shape used by test_reconcile.py."""
    import hashlib

    return "b" + hashlib.sha256(str(i).encode()).hexdigest()[:40]


def _split_sets(make, n_shared: int, diff: int, seed: int):
    """Shared inventory plus ``diff`` CIDs only on A and ``diff`` only on B."""
    universe = [make(i) for i in range(n_shared + 2 * diff)]
    random.Random(seed).shuffle(universe)
    a_only = universe[:diff]
    b_only = universe[diff:2 * diff]
    shared = universe[2 * diff:]
    return shared + a_only, shared + b_only


class _KeyspaceSplit(Reconciler):
    """#69's child split (fixed FANOUT over the byte keyspace), for comparison."""

    def _children(self, lo, hi, my_cids):
        return split_range(lo, hi, self._fanout)


def _drive(a_cids, b_cids, cls=Reconciler, b_cls=None):
    """Full exchange; returns (a, b, frames, leaf_frames, leaf_cids)."""
    a, b = cls(a_cids), (b_cls or cls)(b_cids)
    pending = a.open()
    receiver, sender = b, a
    frames = leaf_frames = leaf_cids = 0
    for _ in range(10_000):
        if not pending:
            break
        replies = []
        for frame in pending:
            frames += 1
            msg = wire.read_frame_bytes(frame)
            if msg["kind"] == RECONCILE_LEAF:
                leaf_frames += 1
                leaf_cids += len(msg["cids"])
            replies.extend(receiver.on_frame(frame))
        pending = replies
        receiver, sender = sender, receiver
    else:  # pragma: no cover - the exchange must terminate
        raise AssertionError("exchange did not converge")
    return a, b, frames, leaf_frames, leaf_cids


def _assert_exact(a, b, a_cids, b_cids):
    assert a.missing == set(b_cids) - set(a_cids)
    assert b.missing == set(a_cids) - set(b_cids)


# ── 1. reduction on a small diff over a 4000-CID inventory ────────────────────

@pytest.mark.parametrize("seed", SEEDS)
def test_real_cids_small_diff_is_o_diff_not_a_whole_inventory_leaf(seed):
    a_cids, b_cids = _split_sets(_real_cid, 4000, 2, seed)
    a, b, frames, _, leaf_cids = _drive(a_cids, b_cids)
    _assert_exact(a, b, a_cids, b_cids)
    # #69 on main: 196 frames and ~12000 leaf CIDs (the inventory, three times).
    assert frames <= 100
    assert leaf_cids <= 100

    _, _, old_frames, _, old_leaf_cids = _drive(a_cids, b_cids, _KeyspaceSplit)
    assert old_leaf_cids >= 4000          # the keyspace split leafs everything
    assert leaf_cids * 50 <= old_leaf_cids
    assert frames * 2 <= old_frames


@pytest.mark.parametrize("seed", SEEDS)
def test_synthetic_cids_small_diff_frames_drop(seed):
    a_cids, b_cids = _split_sets(_hex_cid, 4000, 2, seed)
    a, b, frames, _, leaf_cids = _drive(a_cids, b_cids)
    _assert_exact(a, b, a_cids, b_cids)
    # #69 on main: ~270 frames, ~200 of them over ranges empty on both sides.
    _, _, old_frames, _, _ = _drive(a_cids, b_cids, _KeyspaceSplit)
    assert frames <= 100
    assert frames * 3 <= old_frames


@pytest.mark.parametrize("make", [_real_cid, _hex_cid], ids=["real", "synthetic"])
@pytest.mark.parametrize("diff", [0, 1, 8, 50, 400])
def test_converges_exactly_across_diff_sizes(make, diff):
    a_cids, b_cids = _split_sets(make, 2000, diff, 71)
    res = reconcile_pair(a_cids, b_cids)
    assert res["a_missing"] == set(b_cids) - set(a_cids)
    assert res["b_missing"] == set(a_cids) - set(b_cids)


@pytest.mark.parametrize("seed", SEEDS)
def test_mixed_with_a_keyspace_split_peer_converges_exactly(seed):
    # Child bounds travel in every probe, so a peer still cutting over the
    # keyspace (#69) and one cutting at its CIDs reconcile with each other.
    a_cids, b_cids = _split_sets(_hex_cid, 1500, 20, seed)
    for a_cls, b_cls in ((Reconciler, _KeyspaceSplit), (_KeyspaceSplit, Reconciler)):
        a, b, *_ = _drive(a_cids, b_cids, a_cls, b_cls)
        _assert_exact(a, b, a_cids, b_cids)


def test_disjoint_and_subset_still_exact():
    xs = [_real_cid(i) for i in range(600)]
    for a_cids, b_cids in ((xs[:300], xs[300:]), (xs[:550], xs), (xs, [])):
        a, b, *_ = _drive(a_cids, b_cids)
        _assert_exact(a, b, a_cids, b_cids)


# ── 2. adaptive fanout: children cut at our own CIDs ──────────────────────────

def _child_probes(n_mine: int, their_count: int):
    mine = [_real_cid(i) for i in range(n_mine)]
    r = Reconciler(mine)
    probe = build_probe_frame(FULL_LO, FULL_HI, their_count, 1, 0)  # fp 1: mismatch
    return mine, [parse_probe_frame(f) for f in r.on_frame(probe)]


@pytest.mark.parametrize("n_mine, expect_k", [
    (LEAF_MAX + 1, 2),            # just over a leaf: 2 children, not FANOUT
    (2 * LEAF_MAX, 2),
    (3 * LEAF_MAX, 3),
    (4000, FANOUT),               # wide range: capped at FANOUT
])
def test_fanout_adapts_to_range_population(n_mine, expect_k):
    mine, probes = _child_probes(n_mine, their_count=n_mine + 1)
    assert len(probes) == expect_k
    # Children tile [FULL_LO, FULL_HI) exactly, in order, without gaps.
    assert probes[0][0] == FULL_LO and probes[-1][1] == FULL_HI
    for (_, hi, *_), (lo, *_) in zip(probes, probes[1:]):
        assert hi == lo
    # Every child is populated on our side, near-equally, and counts add up.
    counts = [p[2] for p in probes]
    assert all(c > 0 for c in counts) and sum(counts) == len(mine)
    assert max(counts) - min(counts) <= 1
    for lo, hi, count, fp, depth in probes:
        in_range = [c for c in mine if lo <= c < hi]
        assert (count, fp, depth) == (len(in_range), cid_fingerprint(in_range), 1)


def test_fewer_than_two_own_cids_falls_back_to_keyspace_split():
    # A tiny side probed by a peer whose range is over the single-leaf cap must
    # still bisect; with nothing of its own to cut at it uses split_range.
    r = Reconciler([_hex_cid(1)])
    huge = 10**9
    out = r.on_frame(build_probe_frame(FULL_LO, FULL_HI, huge, 1, 0))
    bounds = [parse_probe_frame(f)[:2] for f in out]
    assert bounds == split_range(FULL_LO, FULL_HI, FANOUT)


# ── 3. early exit: a leaf exchange is one round trip ──────────────────────────

def test_leaf_with_extras_on_both_sides_takes_two_leaf_frames_not_three():
    common = [_real_cid(i) for i in range(5)]       # under LEAF_MAX: leaf at root
    a_cids = common + [_real_cid(100)]
    b_cids = common + [_real_cid(200)]
    a, b, frames, leaf_frames, _ = _drive(a_cids, b_cids)
    _assert_exact(a, b, a_cids, b_cids)
    # root probe -> B's leaf -> A's reply leaf; B learned everything, stays silent.
    assert (frames, leaf_frames) == (3, 2)


def test_leaf_opener_still_learns_from_the_reply():
    common = [_real_cid(i) for i in range(5)]
    a = Reconciler(common + [_real_cid(100)])
    b = Reconciler(common + [_real_cid(200)])
    (leaf_b,) = b.on_frame(a.open()[0])
    assert wire.read_frame_bytes(leaf_b)["kind"] == RECONCILE_LEAF
    (leaf_a,) = a.on_frame(leaf_b)
    assert b.on_frame(leaf_a) == []                  # early exit: no third leaf
    assert b.missing == {_real_cid(100)} and a.missing == {_real_cid(200)}


def test_probe_kinds_are_unchanged_on_the_wire():
    # Only the choice of child bounds changed; frames are the #69 kinds.
    a_cids, b_cids = _split_sets(_real_cid, 500, 3, 71)
    a, b = Reconciler(a_cids), Reconciler(b_cids)
    kinds = {wire.read_frame_bytes(f)["kind"] for f in b.on_frame(a.open()[0])}
    assert kinds <= {RECONCILE_PROBE, RECONCILE_LEAF}
