"""Snapshot export, serving and fast sync (#460, part of #400; ``docs/FAST_SYNC.md``).

**Export** (``pulse node --snapshot-every N``). A witness daemon cuts a snapshot of its view at
the first tick of every N-th epoch (:meth:`SnapshotKeeper.capture`), writes it to
``<wallet>.snapshots/``, signs a ``snapshot-attestation`` of its root and sends it to the
checkpoint peers, who keep the attestations of the other witnesses
(:meth:`SnapshotKeeper.keep_attestation`). A snapshot is **offered** only once its checkpoint is
finalised in this node's own gadget and the root is committed (``state_snapshot.make_offer``),
so a snapshot of a checkpoint that is not final is never served. The last two offerable
snapshots are kept, and any newer ones that are not offerable yet; older files are deleted.

**Serve** (``snapshot-request``). ``want: offer`` returns the newest offerable snapshot: its
manifest, the finality link of its checkpoint and the certificate. ``want: chunk`` returns one
chunk of a named manifest, again only while it is offerable.

**Fast sync** (:func:`fast_sync`, ``pulse node --fast-sync``). The joining node asks the
checkpoint peers for offers and verifies each one itself against the witness-set id it pins from
its own configuration (``state_snapshot.verify_offer``): it needs no votes from before the
checkpoint. It downloads the chunks of the newest verified offer, checks each against the
manifest (a corrupted or truncated chunk is dropped and asked from another peer), restores the
state, anchors its gadget at the checkpoint (:meth:`FinalityGadget.anchor`) and then catches up
above it with the existing path (:func:`~knitweb.p2p.catchup.catch_up`). No peer is trusted for
anything it cannot prove.
"""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from ..core import canonical
from ..fabric.attest import Attestation
from ..fabric.state_snapshot import (
    ATTESTATION_KIND,
    OFFER_KIND,
    Offer,
    Snapshot,
    SnapshotError,
    adopt,
    make_offer,
    policy_of,
    sign_snapshot,
    state_items,
    verify_chunk,
    verify_meta,
    verify_offer,
)

__all__ = [
    "CHUNK_KIND",
    "REQUEST_KIND",
    "FastSyncResult",
    "SnapshotKeeper",
    "fast_sync",
    "snapshot_reply",
]

REQUEST_KIND = "snapshot-request"
CHUNK_KIND = "snapshot-chunk"
MAX_ATTESTED_EPOCHS = 16      # epochs whose attestations are kept in memory
MAX_ATTESTED_GROUPS = 4       # distinct (checkpoint, state) pairs kept per epoch
MAX_PENDING = 4               # captured snapshots that are not offerable yet
MAX_OFFER_PEERS = 8           # peers asked for an offer in one fast sync
SNAPSHOT_SUFFIX = ".snapshot"


def _error(code: str, message: str) -> dict:
    return {"kind": "error", "code": code, "message": message}


class SnapshotKeeper:
    """The snapshots a node cut itself, the attestations it holds, and what it may offer."""

    def __init__(self, directory: Optional[str], *, every: int, retain: int = 2,
                 chunk_leaves: Optional[int] = None) -> None:
        if every < 1 or retain < 1:
            raise ValueError("every and retain must be >= 1")
        self.directory, self.every, self.retain = directory, every, retain
        self.chunk_leaves = chunk_leaves   # None: the largest that keeps chunks under 1 MiB
        self.snapshots: dict[int, Snapshot] = {}      # epoch -> snapshot this node holds
        # epoch -> (checkpoint cid, state cid) -> witness key -> its snapshot attestation
        self.attestations: dict[int, dict[tuple, dict[str, Attestation]]] = {}
        self._offers: dict[str, Offer] = {}           # manifest cid -> offer once offerable
        self._sent: dict[str, set[str]] = {}          # peer uri -> attestation CIDs acknowledged
        self.captured = 0

    # -- disk -------------------------------------------------------------------------------

    def _path(self, epoch: int) -> Optional[str]:
        if self.directory is None:
            return None
        return os.path.join(self.directory, f"{epoch:012d}{SNAPSHOT_SUFFIX}")

    def load(self) -> int:
        """Read the snapshots on disk (each is rebuilt and compared with its manifest)."""
        from .. import store

        if self.directory is None or not os.path.isdir(self.directory):
            return 0
        for name in sorted(os.listdir(self.directory)):
            if not name.endswith(SNAPSHOT_SUFFIX):
                continue
            try:
                snap = Snapshot.from_record(store.load_snapshot_record(
                    os.path.join(self.directory, name)))
            except (SnapshotError, ValueError, OSError):
                continue   # a damaged file is not served; the next capture replaces it
            self.snapshots[snap.epoch] = snap
        return len(self.snapshots)

    def _write(self, snap: Snapshot) -> None:
        from .. import store

        path = self._path(snap.epoch)
        if path is not None:
            os.makedirs(self.directory, exist_ok=True)
            store.save_snapshot_record(path, snap.to_record())

    # -- export -----------------------------------------------------------------------------

    def due(self, epoch: int) -> bool:
        """True iff ``epoch`` is one this node cuts a snapshot at, and has not yet."""
        return epoch >= 1 and epoch % self.every == 0 and epoch not in self.snapshots

    def capture(self, p2p, epoch: int, checkpoint) -> Optional[Attestation]:
        """Cut this witness's snapshot at ``epoch`` (``checkpoint`` is that epoch's checkpoint).

        It is written to disk, then signed: the attestation is returned, and counted here. A
        node that is not a witness has no view to cut and returns None.
        """
        witness = p2p.debit_witness
        gadget = p2p.gadget
        if witness is None or gadget is None or not self.due(epoch):
            return None
        policy = gadget._set_in_force(checkpoint.cid)
        snap = Snapshot.build(
            state_items(witness, p2p.lock_book), network=gadget.network, epoch=epoch,
            checkpoint=checkpoint.cid, witnesses=policy.witnesses, quorum=policy.required,
            chunk_leaves=self.chunk_leaves)
        self._write(snap)
        self.snapshots[epoch] = snap
        self.captured += 1
        att = sign_snapshot(witness.priv, snap)
        self._store(att)
        self.prune(gadget)
        return att

    def keep_attestation(self, att: Attestation, gadget) -> str:
        """Keep a witness's snapshot attestation: ``"kept"`` or ``"duplicate"``.

        Raises ``ValueError`` for another web, a key outside the known witness sets, a bad
        signature or an epoch this node is not tracking.
        """
        rec = att.record
        epoch = rec.get("epoch") if isinstance(rec, dict) else None
        if (not isinstance(rec, dict) or rec.get("kind") != ATTESTATION_KIND
                or rec.get("network") != gadget.network or not isinstance(epoch, int)
                or isinstance(epoch, bool) or epoch < 1):
            raise ValueError("not a snapshot attestation for this web")
        if att.author_pub not in gadget.known_keys:
            raise ValueError("not a witness key")
        if not isinstance(rec.get("checkpoint"), str) or not isinstance(rec.get("state"), str):
            raise ValueError("malformed snapshot attestation")
        if not att.verify(author_field="witness"):
            raise ValueError("attestation is not signed by its witness")
        return self._store(att)

    def _store(self, att: Attestation) -> str:
        rec = att.record
        groups = self.attestations.setdefault(rec["epoch"], {})
        key = (rec["checkpoint"], rec["state"])
        if key not in groups and len(groups) >= MAX_ATTESTED_GROUPS:
            return "duplicate"   # an epoch holds a few roots at most: a flood cannot grow it
        kept = groups.setdefault(key, {})
        if att.author_pub in kept:
            return "duplicate"
        kept[att.author_pub] = att
        for epoch in sorted(self.attestations)[:-MAX_ATTESTED_EPOCHS]:
            del self.attestations[epoch]
        return "kept"

    def own_attestations(self, witness_pub: str) -> list[Attestation]:
        """This node's attestations of snapshots it holds that are not offerable yet."""
        out = []
        for epoch, snap in sorted(self.snapshots.items()):
            if snap.manifest_cid in self._offers:
                continue
            att = self.attestations.get(epoch, {}).get(
                (snap.checkpoint, snap.state_cid), {}).get(witness_pub)
            if att is not None:
                out.append(att)
        return out

    # -- offers -----------------------------------------------------------------------------

    def offer_for(self, gadget, snap: Snapshot) -> Optional[Offer]:
        """The offer of ``snap`` if its checkpoint is finalised here and it is committed."""
        cached = self._offers.get(snap.manifest_cid)
        if cached is not None:
            return cached
        atts = self.attestations.get(snap.epoch, {}).get((snap.checkpoint, snap.state_cid), {})
        try:
            offer = make_offer(gadget, snap, atts.values())
        except SnapshotError:
            return None
        self._offers[snap.manifest_cid] = offer
        return offer

    def offers(self, gadget) -> list[tuple[Snapshot, Offer]]:
        """Every offerable snapshot, newest first."""
        found = []
        for epoch in sorted(self.snapshots, reverse=True):
            snap = self.snapshots[epoch]
            offer = self.offer_for(gadget, snap)
            if offer is not None:
                found.append((snap, offer))
        return found

    def find(self, gadget, manifest_cid: str) -> Optional[Snapshot]:
        """The offerable snapshot with this manifest CID."""
        for snap, _ in self.offers(gadget):
            if snap.manifest_cid == manifest_cid:
                return snap
        return None

    def prune(self, gadget) -> None:
        """Keep the last ``retain`` offerable snapshots and the newer ones not offerable yet."""
        ready = sorted(snap.epoch for snap, _ in self.offers(gadget))
        keep = set(ready[-self.retain:])
        newest = ready[-1] if ready else -1
        pending = sorted(e for e in self.snapshots if e > newest)
        keep |= set(pending[-MAX_PENDING:])
        for epoch in sorted(set(self.snapshots) - keep):
            snap = self.snapshots.pop(epoch)
            self._offers.pop(snap.manifest_cid, None)
            path = self._path(epoch)
            if path is not None and os.path.exists(path):
                os.remove(path)

    async def push(self, p2p, send_timeout_s: float = 2.0) -> None:
        """Send this witness's attestations of pending snapshots to the checkpoint peers."""
        witness = p2p.debit_witness
        if witness is None:
            return
        for att in self.own_attestations(witness.pub):
            for peer in list(p2p.checkpoint_peers):
                sent = self._sent.setdefault(peer.uri(), set())
                if att.cid in sent:
                    continue
                try:
                    await asyncio.wait_for(p2p.send_attestation(peer, att), send_timeout_s)
                except (asyncio.TimeoutError, OSError, ValueError, RuntimeError):
                    continue
                sent.add(att.cid)


# -- serving -----------------------------------------------------------------------------------


def snapshot_reply(keeper: Optional[SnapshotKeeper], gadget, msg: dict) -> dict:
    """Answer a ``snapshot-request``: ``want`` is ``offer`` or ``chunk``."""
    if keeper is None or gadget is None:
        return _error("unknown-subject", "this node serves no snapshots")
    if msg.get("network") != gadget.network:
        return _error("bad-request", "snapshot request for another web")
    want = msg.get("want")
    if want == "offer":
        offers = keeper.offers(gadget)
        if not offers:
            return _error("unknown-subject", "no finalised snapshot yet")
        return offers[0][1].to_record()
    if want == "chunk":
        cid, index = msg.get("manifest"), msg.get("index")
        snap = keeper.find(gadget, cid) if isinstance(cid, str) else None
        if snap is None:
            return _error("unknown-subject", "no finalised snapshot with this manifest")
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(snap):
            return _error("bad-request", "no such chunk")
        return {"kind": CHUNK_KIND, "manifest": cid, "index": index, "items": snap.chunk(index)}
    return _error("bad-request", "want is offer or chunk")


# -- fast sync ---------------------------------------------------------------------------------


@dataclass
class FastSyncResult:
    """What a fast sync did. ``ok`` is True when the gadget was anchored at ``epoch``."""

    ok: bool
    reason: str = ""
    epoch: int = 0
    restored: bool = False        # the witness view was replaced by the snapshot
    chunks: int = 0
    rejected: int = 0             # chunks refused (corrupt, truncated) and asked elsewhere
    bytes_in: int = 0             # canonical bytes of the replies used (offers and chunks)
    seconds: float = 0.0
    bad_peers: list = field(default_factory=list)


async def fast_sync(p2p, peers, *, timeout_s: float = 2.0) -> FastSyncResult:
    """Restore a snapshot of a finalised checkpoint from ``peers``; anchor the gadget at it.

    Nothing a peer says is taken as given. The offer is checked by
    :func:`~knitweb.fabric.state_snapshot.verify_offer` against the witness-set id of this
    node's own configured set, every chunk against the manifest, and the snapshot's meta item
    against the verified checkpoint. A peer that serves a bad offer or chunk is skipped for the
    rest of the sync. After success, call :meth:`AsyncioP2PNode.catch_up_checkpoints` for the
    chain above the checkpoint.
    """
    started = time.perf_counter()
    result = FastSyncResult(False)

    def done(ok: bool, reason: str = "") -> FastSyncResult:
        result.ok, result.reason = ok, reason
        result.seconds = time.perf_counter() - started
        return result

    gadget = p2p.gadget
    if gadget is None:
        return done(False, "no-gadget")
    network = gadget.network
    trusted = gadget.initial.set_id(network)
    floor = gadget.last_finalised.epoch + 1

    async def ask(peer, msg):
        try:
            reply = await asyncio.wait_for(p2p._roundtrip(peer, msg), timeout_s)
        except (asyncio.TimeoutError, OSError, ValueError, RuntimeError):
            return None   # P2PError is a RuntimeError, WireError a ValueError
        return reply if isinstance(reply, dict) else None

    # 1. Offers: ask a few peers, verify each one exactly, take the newest.
    verified = []
    for peer in list(peers)[:MAX_OFFER_PEERS]:
        reply = await ask(peer, {"kind": REQUEST_KIND, "network": network, "want": "offer"})
        if reply is None or reply.get("kind") != OFFER_KIND:
            continue
        checked = verify_offer(reply, trusted_set=trusted, network=network, min_epoch=floor)
        if not checked.ok:
            result.bad_peers.append((peer.uri(), f"{checked.reason} {checked.detail}".strip()))
            continue
        result.bytes_in += len(canonical.encode(reply))
        verified.append((peer, checked))
    if not verified:
        return done(False, "no-offer")
    best = max(checked.checkpoint.epoch for _, checked in verified)
    chosen = next(checked for _, checked in verified if checked.checkpoint.epoch == best)
    manifest, cp = chosen.manifest, chosen.checkpoint
    cid = canonical.cid(manifest)
    holders = [peer for peer, checked in verified if canonical.cid(checked.manifest) == cid]
    others = [peer for peer in peers if peer not in holders and
              peer.uri() not in {u for u, _ in result.bad_peers}]
    sources = holders + others

    # 2. Chunks: each is checked against the manifest; a bad one is asked from the next peer.
    items: list[dict] = []
    bad = {u for u, _ in result.bad_peers}
    for index in range(len(manifest["nodes"])):
        got = None
        for step in range(len(sources)):
            peer = sources[(index + step) % len(sources)]   # spread the load over the holders
            if peer.uri() in bad:
                continue
            reply = await ask(peer, {"kind": REQUEST_KIND, "network": network, "want": "chunk",
                                     "manifest": cid, "index": index})
            if reply is not None and reply.get("kind") == CHUNK_KIND:
                result.bytes_in += len(canonical.encode(reply))   # corrupt chunks cost bytes too
            ok = (reply is not None and reply.get("kind") == CHUNK_KIND
                  and reply.get("manifest") == cid and reply.get("index") == index
                  and verify_chunk(manifest, index, reply.get("items")) is None)
            if ok:
                got = reply["items"]
                break
            if reply is not None and reply.get("kind") == CHUNK_KIND:
                result.rejected += 1   # it answered with a chunk that does not verify
                bad.add(peer.uri())
                result.bad_peers.append((peer.uri(), f"chunk {index}"))
        if got is None:
            return done(False, f"chunk-{index}-unavailable")
        items += got
        result.chunks += 1
    result.epoch = cp.epoch

    # 3. The snapshot must name the verified web, epoch and validator set.
    policy = policy_of(chosen)
    if not verify_meta(items, network=network, epoch=cp.epoch, witnesses=chosen.witnesses,
                       quorum=chosen.quorum):
        return done(False, "bad-meta")

    # 4. Restore, then anchor. A node whose own view is ahead keeps it and only anchors.
    if p2p.debit_witness is not None:
        try:
            result.restored = adopt(p2p.debit_witness, p2p.lock_book, items)
        except ValueError:
            return done(False, "bad-state")
    if not gadget.anchor(cp, policy):
        return done(False, "not-above-finalised")
    p2p._sync_witness_policy()
    p2p.save_state()
    return done(True)
