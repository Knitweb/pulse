"""State snapshots (#460, part of #400): format, chunk checks, commitment and restore.

A snapshot is cut into chunks that are each checked against a manifest, and the manifest against
the committed root. The offer binds the snapshot to a checkpoint that is finalised, checked by
the joiner alone. The property test at the end is the point of it all: restoring a snapshot and
replaying what came after gives the state root of a node that never stopped.
"""
from __future__ import annotations

import copy

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from knitweb.core import canonical
from knitweb.fabric.checkpoint import CheckpointError, CheckpointWitness, FinalityGadget
from knitweb.fabric.finality_proof import StateTree, export_link, verify_link
from knitweb.fabric.state_snapshot import (
    Snapshot,
    SnapshotError,
    adopt,
    check_manifest,
    make_offer,
    sign_snapshot,
    state_items,
    verify_chunk,
    verify_meta,
    verify_offer,
)
from knitweb.ledger.finality import DebitWitness, FinalityError
from knitweb.p2p import catchup
from knitweb.p2p.checkpoint_duty import epoch_state
from tests.snapshot_support import (
    NET,
    PUBS,
    WKEYS,
    WPRIVS,
    N,
    _finalise,
    _gadget,
    _Node,
    _priv,
)


# -- chunks and manifest -------------------------------------------------------------------------


def _snapshot(n: int, chunk_leaves: int, epoch: int = 3, checkpoint: str = "cp") -> Snapshot:
    items = [{"kind": "snap-frozen", "pub": f"k{i:05d}"} for i in range(n)]
    return Snapshot.build(items, network=NET, epoch=epoch, checkpoint=checkpoint,
                          witnesses=["w"], quorum=1, chunk_leaves=chunk_leaves)


@given(n=st.integers(0, 300), k=st.integers(0, 10))
@settings(max_examples=120, deadline=None)
def test_the_manifest_is_a_layer_of_the_tree_and_every_chunk_verifies(n, k):
    snap = _snapshot(n, 2 ** k)
    total = n + 1   # the meta item
    assert check_manifest(snap.manifest) is None
    assert len(snap) == -(-total // 2 ** k)
    assert snap.manifest["nodes"] == snap.tree.layer(min(k, 20))
    rebuilt = [item for i in range(len(snap)) for item in snap.chunk(i)]
    assert rebuilt == snap.tree.items
    assert all(verify_chunk(snap.manifest, i, snap.chunk(i)) is None for i in range(len(snap)))
    assert snap.state_cid == StateTree(records=rebuilt).cid


def test_a_partial_last_chunk_and_a_single_chunk_verify():
    for n, size in ((4, 4), (5, 4), (8, 4), (0, 1024), (999, 1024), (1024, 1024)):
        snap = _snapshot(n, size)
        assert check_manifest(snap.manifest) is None
        assert all(verify_chunk(snap.manifest, i, snap.chunk(i)) is None
                   for i in range(len(snap)))
    snap = _snapshot(5, 4)
    assert len(snap) == 2 and len(snap.chunk(1)) == 2   # six items: 4 + 2
    assert _snapshot(0, 1024).chunk(0) == _snapshot(0, 1024).tree.items   # only the meta item


def test_a_tampered_or_truncated_chunk_is_rejected():
    snap = _snapshot(40, 8)
    m = snap.manifest
    chunk = copy.deepcopy(snap.chunk(2))
    assert verify_chunk(m, 2, chunk) is None
    altered = copy.deepcopy(chunk)
    altered[3]["pub"] = "k99999"
    assert verify_chunk(m, 2, altered) in ("bad-hash", "unsorted")
    assert verify_chunk(m, 2, chunk[:-1]) == "wrong-size"                  # truncated
    assert verify_chunk(m, 2, chunk + [chunk[-1]]) == "wrong-size"         # padded
    assert verify_chunk(m, 2, [chunk[1], chunk[0], *chunk[2:]]) == "unsorted"   # reordered
    assert verify_chunk(m, 2, snap.chunk(3)) == "bad-hash"                 # another chunk
    assert verify_chunk(m, 3, chunk) == "bad-hash"                         # at the wrong index
    assert verify_chunk(m, 99, chunk) == "wrong-index"
    assert verify_chunk(m, 2, [*chunk[:-1], "x"]) == "bad-item"
    assert verify_chunk(m, 2, [*chunk[:-1], {"x": 1.5}]) == "bad-item"     # no canonical bytes
    assert verify_chunk(m, 2, None) == "wrong-size"


def test_a_manifest_that_does_not_fold_to_its_root_is_rejected():
    snap = _snapshot(40, 8)
    for mutate in (
        lambda m: m["nodes"].__setitem__(1, "00" * 32),
        lambda m: m["nodes"].pop(),
        lambda m: m["nodes"].reverse(),
        lambda m: m["state"].__setitem__("root", "11" * 32),
        lambda m: m["state"].__setitem__("length", m["state"]["length"] + 8),
        lambda m: m.__setitem__("chunk_leaves", 4),
        lambda m: m.__setitem__("chunk_leaves", 3),
        lambda m: m.__setitem__("extra", 1),
    ):
        manifest = copy.deepcopy(snap.manifest)
        mutate(manifest)
        assert check_manifest(manifest) is not None
    assert check_manifest(None) == "malformed" and check_manifest({}) == "malformed"


def test_a_snapshot_survives_its_record_and_a_damaged_one_does_not():
    snap = _snapshot(30, 8)
    again = Snapshot.from_record(canonical.decode(canonical.encode(snap.to_record())))
    assert again.manifest == snap.manifest and again.state_cid == snap.state_cid
    record = snap.to_record()
    record["items"] = record["items"][:-1]
    with pytest.raises(SnapshotError):
        Snapshot.from_record(record)


# -- witnesses, finality and the offer -------------------------------------------------------------


def _witness_snapshot(epoch: int, checkpoint: str, ops=()) -> Snapshot:
    node = _Node(WPRIVS[0])
    for op in ops:
        node.apply(op)
    return Snapshot.build(state_items(node.witness, node.book), network=NET, epoch=epoch,
                          checkpoint=checkpoint, witnesses=WKEYS, quorum=3, chunk_leaves=2)


def _certify(snap: Snapshot, privs=WPRIVS):
    return [sign_snapshot(p, snap) for p in privs]


def test_an_offer_for_a_finalised_checkpoint_verifies_and_a_non_final_one_is_refused():
    gadget = _gadget()
    chain = _finalise(gadget, 8)
    trusted = gadget.initial.set_id(NET)
    assert gadget.last_finalised.epoch == 7
    snap = _witness_snapshot(5, chain[5].cid)
    offer = make_offer(gadget, snap, _certify(snap))
    result = verify_offer(offer.to_record(), trusted_set=trusted, network=NET)
    assert result.ok and result.checkpoint == chain[5] and result.quorum == 3
    assert verify_meta(snap.tree.items, network=NET, epoch=5, witnesses=result.witnesses,
                       quorum=3)

    # Epoch 8 is justified but not finalised: the server refuses to offer it...
    assert chain[8].cid in gadget.justified and chain[8].cid not in gadget.finalised
    late = _witness_snapshot(8, chain[8].cid)
    with pytest.raises(SnapshotError, match="finalised"):
        make_offer(gadget, late, _certify(late))
    # ... and a joiner refuses an offer that someone built by hand for it.
    forged = {**offer.to_record(), "manifest": late.manifest}
    assert verify_offer(forged, trusted_set=trusted, network=NET).reason == "wrong-checkpoint"
    other = _gadget()   # a checkpoint that no one voted for
    ghost = other.propose(other.genesis, epoch_state(NET, 99))
    other.add_checkpoint(ghost)
    with pytest.raises(SnapshotError):
        make_offer(other, _witness_snapshot(1, ghost.cid), [])


def test_the_joiner_checks_the_link_the_certificate_and_the_pinned_set():
    gadget = _gadget()
    chain = _finalise(gadget, 8)
    trusted = gadget.initial.set_id(NET)
    snap = _witness_snapshot(5, chain[5].cid)
    good = make_offer(gadget, snap, _certify(snap)).to_record()

    def check(mutate, **kw):
        offer = copy.deepcopy(good)
        mutate(offer)
        return verify_offer(offer, **{"trusted_set": trusted, "network": NET, **kw})

    assert check(lambda o: None).ok
    assert check(lambda o: None, trusted_set="0" * 8).detail == "untrusted-set"
    assert check(lambda o: None, network=2).detail == "wrong-network"
    assert check(lambda o: None, min_epoch=6).detail == "stale"
    assert check(lambda o: o["link"]["votes"].pop()).detail == "too-few-votes"
    assert check(lambda o: o["link"]["votes"][0].__setitem__(1, o["link"]["votes"][1][1])
                 ).detail == "bad-signature"
    assert check(lambda o: o["certificate"].pop()).reason == "uncommitted"
    assert check(lambda o: o["certificate"][0].__setitem__(1, o["certificate"][1][1])
                 ).reason == "uncommitted"
    assert check(lambda o: o.__setitem__("certificate", [])).reason == "uncommitted"
    assert check(lambda o: o["manifest"]["nodes"].reverse()).reason in ("bad-manifest",
                                                                         "uncommitted")
    assert check(lambda o: o["manifest"]["nodes"].__setitem__(0, "22" * 32)
                 ).reason == "bad-manifest"
    assert check(lambda o: o.__setitem__("manifest", None)).reason == "bad-manifest"
    assert check(lambda o: o.pop("link")).reason == "malformed"
    for junk in (None, [], {}, {"kind": "snapshot-offer"}, 7):
        assert not verify_offer(junk, trusted_set=trusted, network=NET).ok


def test_a_certificate_of_another_root_or_by_outsiders_does_not_commit():
    gadget = _gadget()
    chain = _finalise(gadget, 8)
    snap = _witness_snapshot(5, chain[5].cid)
    other = _witness_snapshot(5, chain[5].cid, ops=[("fund", 0, 5)])
    assert other.state_cid != snap.state_cid
    with pytest.raises(SnapshotError, match="committed"):   # a quorum signed another root
        make_offer(gadget, snap, _certify(other))
    outsiders = [_priv(f"outsider{i}") for i in range(N)]
    with pytest.raises(SnapshotError, match="committed"):
        make_offer(gadget, snap, _certify(snap, outsiders))
    with pytest.raises(SnapshotError, match="committed"):   # two of four witnesses: no quorum
        make_offer(gadget, snap, _certify(snap, WPRIVS[:2]))


def test_a_checkpoint_that_commits_the_snapshot_state_needs_no_certificate():
    gadget = _gadget()
    draft = _witness_snapshot(5, "placeholder")
    chain = _finalise(gadget, 8, states={5: draft.state_cid})
    snap = _witness_snapshot(5, chain[5].cid)
    assert chain[5].state == snap.state_cid        # the root does not depend on the checkpoint
    offer = make_offer(gadget, snap, [])
    assert offer.certificate == []
    assert verify_offer(offer.to_record(), trusted_set=gadget.initial.set_id(NET), network=NET).ok


def test_the_link_proof_is_a_subset_of_the_light_client_proof():
    gadget = _gadget()
    chain = _finalise(gadget, 5)
    link = export_link(gadget, chain[3])
    assert verify_link(link, trusted_set=gadget.initial.set_id(NET), network=NET).ok
    with pytest.raises(Exception, match="finalised"):
        export_link(gadget, chain[5])    # justified, not finalised


# -- anchoring the gadget ---------------------------------------------------------------------------


def _sync(full: FinalityGadget, client: FinalityGadget) -> None:
    for _ in range(10):
        final = client.last_finalised
        reply = catchup.sync_reply(full, {"network": NET, "after": final.epoch, "cid": final.cid})
        before = client.last_finalised.epoch, client.last_justified.epoch
        catchup.apply_chain(client, reply)
        if (client.last_finalised.epoch, client.last_justified.epoch) == before:
            return


def test_an_anchored_gadget_follows_the_chain_above_its_checkpoint():
    full, anchored = _gadget(), _gadget()
    chain = _finalise(full, 12)
    base = chain[6]
    assert anchored.anchor(base, full.initial)
    assert anchored.last_finalised == base and anchored.last_justified == base
    _sync(full, anchored)
    assert anchored.last_finalised.cid == full.last_finalised.cid
    assert anchored.last_justified.cid == full.last_justified.cid
    above = {c for c in full.finalised if full.checkpoints[c].epoch >= 6}
    assert above == anchored.finalised - {anchored.genesis.cid}
    # Votes whose source lies below the anchor cannot be placed; they are refused, not crashed on.
    witness = CheckpointWitness(WPRIVS[0], NET)
    old = witness.vote(chain[2], chain[3])
    with pytest.raises(CheckpointError):
        anchored.add_vote(old)
    # Anchoring at or below what is already final does nothing.
    assert not anchored.anchor(chain[4], full.initial)
    assert not anchored.anchor(anchored.last_finalised, full.initial)
    assert anchored.policy() == full.policy()


def test_an_anchored_gadget_counts_only_the_set_it_was_anchored_with():
    full, anchored = _gadget(), _gadget()
    chain = _finalise(full, 8)
    assert anchored.anchor(chain[4], full.initial)
    # Only the keys of the anchored set count toward a link above the anchor.
    outsiders = [CheckpointWitness(_priv(f"o{i}"), NET) for i in range(N)]
    target = anchored.propose(anchored.last_justified, epoch_state(NET, 5))
    anchored.add_checkpoint(target)
    for w in outsiders:
        with pytest.raises(CheckpointError):
            anchored.add_vote(w.vote(anchored.last_justified, target))
    assert anchored.last_justified.epoch == 4


# -- the state of a witness and its restore --------------------------------------------------------


OPS = st.one_of(
    st.tuples(st.just("fund"), st.integers(0, 3), st.integers(1, 50)),
    st.tuples(st.just("debit"), st.integers(0, 3), st.integers(0, 3), st.integers(1, 80)),
    st.tuples(st.just("issue"), st.integers(0, 3), st.integers(1, 40), st.integers(0, 6)),
    st.tuples(st.just("lock"), st.integers(0, 3), st.integers(1, 60), st.integers(1, 9)),
    st.tuples(st.just("release"), st.integers(0, 5)),
    st.tuples(st.just("expose"), st.integers(0, 3)),
)


def _root(node: _Node) -> str:
    snap = Snapshot.build(state_items(node.witness, node.book), network=NET, epoch=4,
                          checkpoint="cp", witnesses=WKEYS, quorum=3)
    return snap.state_cid


def _transfer(snap: Snapshot) -> list[dict]:
    """What a joiner does: take the chunks one by one, check each, and keep the items."""
    assert check_manifest(snap.manifest) is None
    items: list[dict] = []
    for i in range(len(snap)):
        wire = canonical.decode(canonical.encode(snap.chunk(i)))
        assert verify_chunk(snap.manifest, i, wire) is None
        items += wire
    return items


@given(ops=st.lists(OPS, max_size=45), cut=st.integers(0, 45), chunk=st.sampled_from([1, 2, 4, 64]))
@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_restoring_a_snapshot_and_replaying_forward_gives_the_root_of_a_node_that_never_stopped(
        ops, cut, chunk):
    cut = min(cut, len(ops))
    runner = _Node(WPRIVS[0])                    # never stops
    for op in ops[:cut]:
        runner.apply(op)
    snap = Snapshot.build(state_items(runner.witness, runner.book), network=NET, epoch=4,
                          checkpoint="cp", witnesses=WKEYS, quorum=3, chunk_leaves=chunk)
    items = _transfer(snap)

    joiner = _Node(WPRIVS[1])                    # another witness key, empty state
    assert verify_meta(items, network=NET, epoch=4, witnesses=WKEYS, quorum=3)
    assert adopt(joiner.witness, joiner.book, items)
    assert _root(joiner) == _root(runner)        # restored: the same state
    joiner.locks = list(runner.locks)

    for op in ops[cut:]:                         # replay what came after the snapshot
        runner.apply(op)
        joiner.apply(op)
    assert _root(joiner) == _root(runner)
    assert joiner.witness.state_items() == runner.witness.state_items()
    assert joiner.book.supply() == runner.book.supply()


def test_a_restored_witness_keeps_its_own_signatures_and_never_goes_backwards():
    ahead = _Node(WPRIVS[0])
    for op in [("debit", 0, 1, 10), ("debit", 0, 2, 5), ("issue", 1, 9, 1), ("lock", 3, 20, 4)]:
        ahead.apply(op)
    old = _Node(WPRIVS[0])
    for op in [("debit", 0, 1, 10)]:
        old.apply(op)
    own = dict(old.witness._attested)

    # A view that is behind adopts the snapshot and keeps the signatures it made itself.
    snap = Snapshot.build(state_items(ahead.witness, ahead.book), network=NET, epoch=4,
                          checkpoint="cp", witnesses=WKEYS, quorum=3)
    assert adopt(old.witness, old.book, snap.tree.items)
    assert old.witness._attested == own
    slot = (PUBS[0], NET, 0)
    again = old.witness.debit(PUBS[0], NET, 0, "subject-0-0", "PLS", 10, to_pub=PUBS[1])
    assert again is own[slot]                       # the same attestation, not a second one
    with pytest.raises(FinalityError, match="another knit"):
        old.witness.debit(PUBS[0], NET, 0, "other", "PLS", 10, to_pub=PUBS[1])
    assert old.witness.balance(PUBS[0]) == ahead.witness.balance(PUBS[0])

    # A view that is ahead of the snapshot keeps its own state and only anchors checkpoints.
    behind = _Node(WPRIVS[1])
    behind.apply(("debit", 0, 1, 10))
    stale = Snapshot.build(state_items(behind.witness, behind.book), network=NET, epoch=2,
                           checkpoint="cp", witnesses=WKEYS, quorum=3)
    before = ahead.witness.to_record()
    assert not adopt(ahead.witness, ahead.book, stale.tree.items)
    assert ahead.witness.to_record() == before


def test_adopted_work_survives_a_save_and_a_view_without_one_keeps_its_record():
    donor = _Node(WPRIVS[0])
    donor.apply(("issue", 0, 7, 3))
    snap = Snapshot.build(state_items(donor.witness, donor.book), network=NET, epoch=4,
                          checkpoint="cp", witnesses=WKEYS, quorum=3)
    joiner = _Node(WPRIVS[1])
    assert "issued_work" not in joiner.witness.to_record()      # nothing adopted: unchanged bytes
    assert adopt(joiner.witness, joiner.book, snap.tree.items)
    record = joiner.witness.to_record()
    assert record["issued_work"] == [["digest3", "iss3"]]
    restored = DebitWitness.from_record(WPRIVS[1], canonical.decode(canonical.encode(record)))
    # The work was issued before the snapshot: crediting it again is refused after a restart.
    with pytest.raises(FinalityError, match="already issued"):
        restored.credit_issuance("iss-other", "digest3", PUBS[1], 7)


def test_a_malformed_or_forged_snapshot_changes_nothing():
    donor = _Node(WPRIVS[0])
    donor.apply(("lock", 0, 20, 4))
    good = Snapshot.build(state_items(donor.witness, donor.book), network=NET, epoch=4,
                          checkpoint="cp", witnesses=WKEYS, quorum=3).tree.items
    joiner = _Node(WPRIVS[1])
    before = joiner.witness.to_record()
    forged = copy.deepcopy(good)
    for item in forged:
        if item.get("kind") == "snap-lock":
            item["lock"]["amount"] = 21           # the owner did not sign this
    with pytest.raises(ValueError):
        adopt(joiner.witness, joiner.book, forged)
    with pytest.raises(ValueError):
        adopt(joiner.witness, joiner.book, [i for i in good if i.get("kind") != "snap-supply"])
    negative = copy.deepcopy(good)
    next(i for i in negative if i.get("kind") == "snap-account")["balances"]["PLS"] = -1
    with pytest.raises(ValueError):
        adopt(joiner.witness, joiner.book, negative)
    assert joiner.witness.to_record() == before and not joiner.book.locks
    assert not verify_meta(good, network=NET, epoch=5, witnesses=WKEYS, quorum=3)
    assert not verify_meta(good, network=NET, epoch=4, witnesses=WKEYS[:3], quorum=3)
    assert not verify_meta([i for i in good if i.get("kind") != "snapshot-meta"], network=NET,
                           epoch=4, witnesses=WKEYS, quorum=3)
