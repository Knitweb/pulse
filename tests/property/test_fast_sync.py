"""Fast sync from untrusted peers (#460): the joiner proves everything it uses.

Peers here are in-process: each answers ``snapshot-request`` from a real keeper and gadget, and
some of them lie. A joiner must end up with the web's state from an honest peer, whatever the
others do, and with no change at all when no peer is honest.
"""
from __future__ import annotations

import asyncio
import copy

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.checkpoint import CheckpointWitness, FinalityGadget
from knitweb.fabric.state_snapshot import Snapshot, sign_snapshot, state_items
from knitweb.ledger.finality import DebitWitness
from knitweb.ledger.lock import LockBook
from knitweb.p2p import AsyncioP2PNode
from knitweb.p2p.checkpoint_duty import epoch_state, genesis_checkpoint
from knitweb.p2p.fastsync import CHUNK_KIND, SnapshotKeeper, fast_sync, snapshot_reply
from tests.snapshot_support import (
    GENESIS,
    NET,
    PUBS,
    WPRIVS,
    _finalise,
    _gadget,
    _Node,
    _priv,
)

OPS = [("debit", 0, 1, 30), ("debit", 1, 2, 7), ("fund", 3, 12), ("issue", 2, 9, 1),
       ("lock", 0, 25, 6), ("debit", 0, 3, 11), ("expose", 3)]


class Server:
    """A witness daemon with a gadget, a lock book and a keeper that holds one snapshot."""

    def __init__(self, *, epochs=8, at=5, chunk_leaves=2, ops=OPS, directory=None):
        self.gadget = _gadget()
        self.chain = _finalise(self.gadget, epochs)
        self.node = _Node(WPRIVS[0])
        for op in ops:
            self.node.apply(op)
        self.p2p = AsyncioP2PNode(gadget=self.gadget)
        self.p2p.debit_witness, self.p2p.lock_book = self.node.witness, self.node.book
        self.keeper = SnapshotKeeper(directory, every=1, chunk_leaves=chunk_leaves)
        self.p2p.snapshots = self.keeper
        self.at = at
        if at is not None:
            self.capture(at)

    def capture(self, epoch):
        att = self.keeper.capture(self.p2p, epoch, self.chain[epoch])
        snap = self.keeper.snapshots[epoch]
        for priv in WPRIVS[1:]:   # the other witnesses cut the same state
            self.keeper.keep_attestation(sign_snapshot(priv, snap), self.gadget)
        return att


class Peer:
    def __init__(self, name, server, mutate=None):
        self.name, self.server, self.mutate = name, server, mutate
        self.requests = []

    def uri(self):
        return f"test://{self.name}"

    def handle(self, msg):
        self.requests.append(msg)
        reply = snapshot_reply(self.server.keeper, self.server.gadget, msg)
        return self.mutate(msg, copy.deepcopy(reply)) if self.mutate else reply


def _client(*, anchor_floor=0):
    gadget = _gadget()
    p2p = AsyncioP2PNode(gadget=gadget)
    p2p.debit_witness = DebitWitness(_priv("joiner"), genesis=copy.deepcopy(GENESIS), network=NET)
    p2p.lock_book = LockBook(p2p.debit_witness)
    peers = []

    async def roundtrip(peer, msg):
        return peer.handle(msg)

    p2p._roundtrip = roundtrip
    return p2p, peers


def _sync(client, peers):
    return asyncio.run(fast_sync(client, peers, timeout_s=1.0))


def _corrupt(msg, reply):
    if reply.get("kind") == CHUNK_KIND:
        item = next(i for i in reply["items"] if i.get("kind") == "snap-account")
        item["balances"]["PLS"] += 1            # one coin more than the committed state
    return reply


def _truncate(msg, reply):
    if reply.get("kind") == CHUNK_KIND:
        reply["items"] = reply["items"][:-1]
    return reply


def _same_state(client, server):
    return (state_items(client.debit_witness, client.lock_book)
            == state_items(server.node.witness, server.node.book))


def test_an_honest_peer_gives_the_state_and_the_anchor():
    server = Server()
    client, _ = _client()
    result = _sync(client, [Peer("a", server)])
    assert result.ok, result.reason
    assert result.epoch == 5 and result.restored and result.rejected == 0
    assert result.chunks == len(server.keeper.snapshots[5]) > 1
    assert _same_state(client, server)
    assert client.gadget.last_finalised == server.chain[5]
    assert client.gadget.last_justified == server.chain[5]
    mine, theirs = client.gadget.policy(), server.gadget.policy()
    assert (mine.witnesses, mine.required) == (theirs.witnesses, theirs.required)
    assert mine.set_id(NET) == theirs.set_id(NET)
    # The checkpoints before the anchor were never needed.
    assert {cp.epoch for cp in client.gadget.checkpoints.values()} == {0, 5}


def test_a_corrupted_chunk_is_rejected_and_asked_from_another_peer():
    server = Server()
    client, _ = _client()
    liar, honest = Peer("liar", server, _corrupt), Peer("honest", server)
    result = _sync(client, [liar, honest])
    assert result.ok and result.rejected >= 1
    assert result.bad_peers and result.bad_peers[0][0] == liar.uri()
    assert _same_state(client, server)
    # Once caught lying, the liar is not asked again: it is caught once, not once per chunk.
    assert result.rejected == 1 and len(result.bad_peers) == 1


def test_a_truncated_chunk_is_rejected_and_asked_from_another_peer():
    server = Server()
    client, _ = _client()
    result = _sync(client, [Peer("short", server, _truncate), Peer("honest", server)])
    assert result.ok and result.rejected >= 1
    assert _same_state(client, server)


def test_no_honest_peer_means_no_change_at_all():
    server = Server()
    for mutate in (_corrupt, _truncate):
        client, _ = _client()
        before = client.debit_witness.to_record(), client.lock_book.to_record()
        result = _sync(client, [Peer("a", server, mutate), Peer("b", server, mutate)])
        assert not result.ok and result.reason.endswith("unavailable")
        assert (client.debit_witness.to_record(), client.lock_book.to_record()) == before
        assert client.gadget._anchor is None and client.gadget.last_finalised.epoch == 0


def test_a_snapshot_of_a_checkpoint_that_is_not_final_is_refused_by_both_sides():
    server = Server(epochs=8, at=5)
    server.capture(8)                         # epoch 8 is justified, not finalised
    assert server.chain[8].cid not in server.gadget.finalised
    cid8 = server.keeper.snapshots[8].manifest_cid
    # The server serves its newest *finalised* snapshot, and no chunk of the other.
    offer = snapshot_reply(server.keeper, server.gadget, {"network": NET, "want": "offer"})
    assert offer["manifest"]["epoch"] == 5
    reply = snapshot_reply(server.keeper, server.gadget,
                           {"network": NET, "want": "chunk", "manifest": cid8, "index": 0})
    assert reply["kind"] == "error"

    # A lying peer that swaps in the manifest of epoch 8 is refused by the joiner.
    def swap(msg, reply):
        if msg["want"] == "offer":
            reply["manifest"] = server.keeper.snapshots[8].manifest
        return reply

    client, _ = _client()
    result = _sync(client, [Peer("liar", server, swap)])
    assert not result.ok and result.reason == "no-offer"
    assert result.bad_peers[0][1].startswith("wrong-checkpoint")
    assert client.gadget._anchor is None


def test_a_root_nobody_vouched_for_is_refused():
    server = Server()
    other = Server(ops=OPS + [("fund", 0, 1)])      # another state, genuinely cut and finalised
    # The liar offers the other state's manifest under this web's finalised checkpoint.
    forged = Snapshot.from_record(other.keeper.snapshots[5].to_record())

    def swap(msg, reply):
        if msg["want"] == "offer":
            reply["manifest"] = {**forged.manifest, "checkpoint": server.chain[5].cid}
        return reply

    client, _ = _client()
    result = _sync(client, [Peer("liar", server, swap)])
    assert not result.ok and result.reason == "no-offer"
    assert result.bad_peers[0][1].startswith("uncommitted")


def test_a_link_signed_by_other_keys_or_without_a_quorum_is_refused():
    server = Server()

    def weak(msg, reply):
        if msg["want"] == "offer":
            reply["link"]["votes"].pop()
        return reply

    def stolen(msg, reply):                       # a link from another web's witnesses
        if msg["want"] == "offer":
            other = FinalityGadget(genesis_checkpoint(NET, [crypto.public_from_private(
                _priv(f"x{i}")) for i in range(4)], None, 0, 100),
                [crypto.public_from_private(_priv(f"x{i}")) for i in range(4)], network=NET)
            privs = [_priv(f"x{i}") for i in range(4)]
            chain = _finalise_with(other, 8, privs)
            from knitweb.fabric.finality_proof import export_link
            reply["link"] = export_link(other, chain[5])
        return reply

    for mutate in (weak, stolen):
        client, _ = _client()
        result = _sync(client, [Peer("liar", server, mutate)])
        assert not result.ok and result.reason == "no-offer"
        assert result.bad_peers[0][1].startswith("link")


def _finalise_with(gadget, epochs, privs):
    witnesses = [CheckpointWitness(p, network=NET) for p in privs]
    chain = [gadget.genesis]
    for epoch in range(1, epochs + 1):
        source = gadget.last_justified
        target = gadget.propose(source, epoch_state(NET, epoch))
        gadget.add_checkpoint(target)
        for w in witnesses:
            gadget.add_vote(w.vote(source, target))
        chain.append(target)
    return chain


def test_a_node_already_past_the_snapshot_does_not_take_it():
    server = Server(epochs=8, at=3)
    client, _ = _client()
    _finalise(client.gadget, 6)                    # this node's own chain is finalised to 5
    result = _sync(client, [Peer("a", server)])
    assert not result.ok and result.reason == "no-offer"
    assert client.gadget._anchor is None


def test_the_newest_offer_wins_and_peers_without_one_are_skipped():
    server = Server(epochs=10, at=3)
    server.capture(7)
    empty = Server(at=None)
    client, _ = _client()
    result = _sync(client, [Peer("none", empty), Peer("a", server)])
    assert result.ok and result.epoch == 7
    assert _same_state(client, server)


def test_a_view_that_is_ahead_keeps_its_state_and_still_anchors():
    server = Server()
    client, _ = _client()
    # This view attested a debit the snapshot does not show: adopting would undo it.
    client.debit_witness.debit(PUBS[2], NET, 0, "own", "PLS", 1, to_pub=PUBS[3])
    mine = client.debit_witness.to_record()
    result = _sync(client, [Peer("a", server)])
    assert result.ok and not result.restored
    assert client.debit_witness.to_record() == mine
    assert client.gadget.last_finalised == server.chain[5]


def test_a_node_without_a_witness_view_only_anchors():
    server = Server()
    client = AsyncioP2PNode(gadget=_gadget())

    async def roundtrip(peer, msg):
        return peer.handle(msg)

    client._roundtrip = roundtrip
    result = _sync(client, [Peer("a", server)])
    assert result.ok and not result.restored and client.gadget.last_finalised == server.chain[5]


# -- the keeper: attestations, retention, disk -----------------------------------------------------


def test_the_keeper_only_keeps_attestations_that_a_witness_signed():
    server = Server()
    snap = server.keeper.snapshots[5]
    good = sign_snapshot(WPRIVS[1], snap)
    assert server.keeper.keep_attestation(good, server.gadget) == "duplicate"   # already held
    outsider = sign_snapshot(_priv("outsider"), snap)
    for att in (outsider, type(good)({**good.record, "network": 9}, good.author_pub, good.sig),
                type(good)(good.record, good.author_pub, outsider.sig),
                type(good)({**good.record, "kind": "other"}, good.author_pub, good.sig)):
        with pytest.raises(ValueError):
            server.keeper.keep_attestation(att, server.gadget)
    # A flood of roots cannot grow an epoch's table.
    from knitweb.fabric import state_snapshot as ss
    for i in range(20):
        rec = ss.attestation_record(NET, 5, "cp", f"state{i}", crypto.address(
            crypto.public_from_private(WPRIVS[0])))
        att = type(good)(rec, crypto.public_from_private(WPRIVS[0]),
                         crypto.sign(WPRIVS[0], canonical.encode(rec)))
        server.keeper.keep_attestation(att, server.gadget)
    assert len(server.keeper.attestations[5]) <= 4


def test_retention_keeps_the_last_two_finalised_and_never_drops_the_only_one(tmp_path):
    server = Server(epochs=9, at=None, directory=str(tmp_path / "snaps"))
    keeper, gadget = server.keeper, server.gadget
    assert gadget.last_finalised.epoch == 8
    for epoch in range(1, 10):
        server.capture(epoch)
        keeper.prune(gadget)
    on_disk = lambda: sorted(p.name for p in (tmp_path / "snaps").iterdir())  # noqa: E731
    # Epochs 1..8 are finalised: the last two of those, plus the newer one that is not final.
    assert sorted(keeper.snapshots) == [7, 8, 9]
    assert len(on_disk()) == 3
    assert [s.epoch for s, _ in keeper.offers(gadget)] == [8, 7]

    # With nothing finalised past epoch 2, however many newer ones pile up, epoch 2 stays.
    young = Server(epochs=3, at=None, directory=str(tmp_path / "young"))
    assert young.gadget.last_finalised.epoch == 2
    for epoch in (1, 2, 3):
        young.capture(epoch)
        young.keeper.prune(young.gadget)
    assert 2 in young.keeper.snapshots and 1 in young.keeper.snapshots   # the last two final
    assert [s.epoch for s, _ in young.keeper.offers(young.gadget)] == [2, 1]


def test_snapshots_on_disk_are_reloaded_and_a_damaged_file_is_skipped(tmp_path):
    server = Server(directory=str(tmp_path / "snaps"))
    assert (tmp_path / "snaps").exists()
    files = sorted((tmp_path / "snaps").iterdir())
    assert len(files) == 1
    (tmp_path / "snaps" / "000000000009.snapshot").write_bytes(b"not a snapshot")
    again = SnapshotKeeper(str(tmp_path / "snaps"), every=1)
    assert again.load() == 1
    assert again.snapshots[5].manifest == server.keeper.snapshots[5].manifest
    files[0].write_bytes(files[0].read_bytes()[:-5])    # truncated on disk
    assert SnapshotKeeper(str(tmp_path / "snaps"), every=1).load() == 0


def test_a_chunk_request_for_nothing_is_an_error():
    server = Server()
    cid = server.keeper.snapshots[5].manifest_cid
    for msg in ({"want": "chunk", "manifest": "nope", "index": 0},
                {"want": "chunk", "manifest": cid, "index": 99},
                {"want": "chunk", "manifest": cid, "index": True},
                {"want": "chunk", "manifest": cid},
                {"want": "other"}, {}):
        reply = snapshot_reply(server.keeper, server.gadget, {"network": NET, **msg})
        assert reply["kind"] == "error"
    assert snapshot_reply(server.keeper, server.gadget, {"network": 2, "want": "offer"})["kind"] \
        == "error"
    assert snapshot_reply(None, server.gadget, {"network": NET, "want": "offer"})["kind"] == "error"
