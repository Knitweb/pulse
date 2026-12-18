"""State snapshots: a chunked copy of the state a node needs, committed to a finalised checkpoint.

A node that joins late, or was offline for long, should not replay all of history. A full node
cuts its state into a **snapshot**; a joining node verifies it against a finalised checkpoint
without trusting the peer that serves it, restores it, and syncs only what comes after
(``docs/FAST_SYNC.md``, #460, part of #400).

**Items.** The snapshot is a set of canonical maps, one per fact: ``snap-account`` (balances and
nonce of a key), ``snap-supply``, ``snap-frozen``, ``snap-issued`` (work already issued), the lock
book (``snap-lock``, ``snap-burned``, ``snap-exposure``), signed feed heads, and one
``snapshot-meta`` item with the web id, the epoch and the witness set and quorum in force. Every
witness's own signatures stay out: they are not state that another witness can adopt.

**Root.** The items are the leaves of a :class:`~.finality_proof.StateTree`: ``sha256`` of the
canonical item, sorted, under a duplicate-last SHA-256 Merkle root. That is the root of
``checkpoint-state`` of #455, so a snapshot item can also be proved to a light client.

**Chunks.** Leaves are cut into aligned runs of ``2**k``. The **manifest** lists the tree nodes
one level above the leaves of a run (``StateTree.layer(k)``). It is checked once against the
root; then every chunk is checked on its own, by hashing it to the node the manifest names. A
truncated, reordered or altered chunk fails; so does a manifest that does not fold to the root.

**Commitment.** The root is bound to a finalised checkpoint in one of two ways, and the checkpoint
record does not change:

* the checkpoint's own ``state`` is the CID of the snapshot's ``checkpoint-state`` record, for a
  web whose witnesses agree on the items of an epoch (``run_node(checkpoint_state=...)``); or
* a quorum of the witness set signed a ``snapshot-attestation`` naming the epoch, the checkpoint
  and the state CID. Witnesses' views are not identical at an epoch boundary, so a root put into
  ``Checkpoint.state`` could stall finality; a certificate that does not reach a quorum only
  means that no snapshot is offered for that epoch.

**Anchor.** The offer also carries a :func:`~.finality_proof.export_link` proof that the
checkpoint is finalised. :func:`verify_offer` checks it against the pinned witness-set id, as the
light-client proofs of #455 are checked, so the joiner needs no votes from before the checkpoint.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from ..core import canonical, crypto
from ..ledger.finality import FinalityPolicy
from ..ledger.knit import MAINNET
from .attest import Attestation
from .checkpoint import Checkpoint, FinalityGadget
from .feed import FeedHead
from .finality_proof import (
    STATE_KIND,
    ProofError,
    StateTree,
    _height,
    _is_hash_hex,
    _leaf,
    _node,
    export_link,
    verify_link,
)

__all__ = [
    "ATTESTATION_KIND",
    "MANIFEST_KIND",
    "META_KIND",
    "OFFER_KIND",
    "OFFER_REASONS",
    "CHUNK_REASONS",
    "Offer",
    "Snapshot",
    "SnapshotError",
    "adopt",
    "attestation_record",
    "check_manifest",
    "make_offer",
    "sign_snapshot",
    "state_items",
    "verify_chunk",
    "verify_meta",
    "verify_offer",
]

SNAPSHOT_VERSION = 1
META_KIND = "snapshot-meta"
MANIFEST_KIND = "snapshot-manifest"
ATTESTATION_KIND = "snapshot-attestation"
OFFER_KIND = "snapshot-offer"
FILE_KIND = "snapshot-file"

MAX_CHUNK_LEAVES = 1024          # leaves per chunk, at most (a power of two)
MAX_CHUNK_BYTES = 1 << 20        # a chunk's canonical encoding stays under this (the frame cap is 8 MiB)
MAX_ITEMS = 1 << 22              # a manifest for more leaves is refused

MANIFEST_FIELDS = frozenset({"kind", "v", "network", "epoch", "checkpoint", "state",
                             "chunk_leaves", "nodes"})
OFFER_FIELDS = frozenset({"kind", "manifest", "link", "certificate"})

OFFER_REASONS = ("malformed", "link", "wrong-checkpoint", "bad-manifest", "uncommitted")
CHUNK_REASONS = ("bad-manifest", "wrong-index", "wrong-size", "bad-item", "unsorted", "bad-hash")


class SnapshotError(ValueError):
    """A snapshot cannot be built or offered (not finalised, not committed, malformed)."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# -- items ---------------------------------------------------------------------------------


def meta_item(network: int, epoch: int, witnesses: Iterable[str], quorum: int) -> dict:
    """The item that binds a snapshot to its web, epoch and validator set."""
    return {"kind": META_KIND, "v": SNAPSHOT_VERSION, "network": network, "epoch": epoch,
            "witnesses": sorted(witnesses), "quorum": quorum}


def state_items(witness, lock_book=None) -> list[dict]:
    """The state of a witness daemon as snapshot items: its view and, with one, its lock book."""
    items = witness.state_items()
    if lock_book is not None:
        items += lock_book.state_items()
    return items


def adopt(witness, lock_book, items: Iterable[dict]) -> bool:
    """Restore a verified snapshot's ``items`` into a witness view (and lock book).

    Both are replaced or neither: False (nothing changed) when this node's own view is ahead of
    the snapshot, which then only anchors its checkpoints. ``ValueError`` for a malformed one.
    """
    items = list(items)
    if not witness.adopt_items(items, check_only=True):
        return False
    if lock_book is not None and not lock_book.adopt_items(items, check_only=True):
        return False
    witness.adopt_items(items)
    if lock_book is not None:
        lock_book.adopt_items(items)
    return True


def verify_meta(items: Iterable[dict], *, network: int, epoch: int, witnesses, quorum: int) -> bool:
    """True iff the items hold exactly one ``snapshot-meta`` and it matches the verified offer."""
    metas = [i for i in items if isinstance(i, dict) and i.get("kind") == META_KIND]
    return len(metas) == 1 and metas[0] == meta_item(network, epoch, witnesses, quorum)


# -- the snapshot ----------------------------------------------------------------------------


def _chunk_count(length: int, chunk_leaves: int) -> int:
    return -(-length // chunk_leaves)


def _fold(nodes: list[bytes]) -> bytes:
    """Fold a layer of tree nodes to the root with the duplicate-last rule."""
    level = list(nodes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


class Snapshot:
    """A built snapshot: its items under a state tree, cut into chunks, with its manifest."""

    def __init__(self, tree: StateTree, *, network: int, epoch: int, checkpoint: str,
                 chunk_leaves: int) -> None:
        self.tree = tree
        self.network, self.epoch, self.checkpoint = network, epoch, checkpoint
        self.chunk_leaves = chunk_leaves
        k = chunk_leaves.bit_length() - 1
        self.manifest = {
            "kind": MANIFEST_KIND, "v": SNAPSHOT_VERSION, "network": network, "epoch": epoch,
            "checkpoint": checkpoint, "state": tree.record, "chunk_leaves": chunk_leaves,
            "nodes": tree.layer(k),
        }

    @classmethod
    def build(cls, items: Iterable[dict], *, network: int, epoch: int, checkpoint: str,
              witnesses: Iterable[str], quorum: int, heads: Iterable[FeedHead] = (),
              chunk_leaves: Optional[int] = None) -> "Snapshot":
        """Build the snapshot of ``items`` (and signed feed ``heads``) at ``epoch``.

        ``checkpoint`` is the CID of the checkpoint of that epoch. ``chunk_leaves`` is the
        largest power of two up to :data:`MAX_CHUNK_LEAVES` whose chunks stay under
        :data:`MAX_CHUNK_BYTES`, unless given.
        """
        try:
            tree = StateTree(records=[meta_item(network, epoch, witnesses, quorum), *items],
                             heads=heads)
        except ProofError as exc:
            raise SnapshotError(str(exc)) from None
        size = chunk_leaves
        if size is None:
            size = MAX_CHUNK_LEAVES
            while size > 1 and max(
                    len(canonical.encode(tree.items[i:i + size]))
                    for i in range(0, len(tree), size)) > MAX_CHUNK_BYTES:
                size //= 2
        if size < 1 or size & (size - 1) or size > MAX_CHUNK_LEAVES:
            raise SnapshotError("chunk_leaves must be a power of two up to the cap")
        return cls(tree, network=network, epoch=epoch, checkpoint=checkpoint, chunk_leaves=size)

    @property
    def state_cid(self) -> str:
        """The CID a checkpoint's ``state`` has when it commits to this snapshot."""
        return self.tree.cid

    @property
    def manifest_cid(self) -> str:
        return canonical.cid(self.manifest)

    def __len__(self) -> int:
        return _chunk_count(len(self.tree), self.chunk_leaves)

    def chunk(self, index: int) -> list[dict]:
        """The items of chunk ``index``."""
        if not 0 <= index < len(self):
            raise SnapshotError("no such chunk")
        return self.tree.items[index * self.chunk_leaves:(index + 1) * self.chunk_leaves]

    def size(self) -> int:
        """Bytes of the manifest and all chunks, canonically encoded (what a joiner downloads)."""
        return len(canonical.encode(self.manifest)) + sum(
            len(canonical.encode(self.chunk(i))) for i in range(len(self)))

    def to_record(self) -> dict:
        """The snapshot as one record for disk: its manifest and every item."""
        return {"kind": FILE_KIND, "v": SNAPSHOT_VERSION, "manifest": self.manifest,
                "items": self.tree.items}

    @classmethod
    def from_record(cls, record) -> "Snapshot":
        """Rebuild a snapshot written by :meth:`to_record`; the manifest is recomputed and compared."""
        if not isinstance(record, dict) or record.get("kind") != FILE_KIND \
                or not isinstance(record.get("items"), list):
            raise SnapshotError("not a snapshot file")
        manifest = record.get("manifest")
        if check_manifest(manifest) is not None:
            raise SnapshotError("the snapshot manifest is malformed")
        try:
            tree = StateTree(records=record["items"])
        except ProofError as exc:
            raise SnapshotError(str(exc)) from None
        snap = cls(tree, network=manifest["network"], epoch=manifest["epoch"],
                   checkpoint=manifest["checkpoint"], chunk_leaves=manifest["chunk_leaves"])
        if snap.manifest != manifest:
            raise SnapshotError("the snapshot items do not match their manifest")
        return snap


# -- the manifest and its chunks ---------------------------------------------------------------


def check_manifest(manifest) -> Optional[str]:
    """None when ``manifest`` is well formed and its nodes fold to its state root, else why not."""
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        return "malformed"
    state, nodes, size = manifest["state"], manifest["nodes"], manifest["chunk_leaves"]
    if manifest["kind"] != MANIFEST_KIND or manifest["v"] != SNAPSHOT_VERSION:
        return "malformed"
    if not (_is_int(manifest["network"]) and _is_int(manifest["epoch"]) and manifest["epoch"] >= 0
            and isinstance(manifest["checkpoint"], str) and manifest["checkpoint"]):
        return "malformed"
    if not (isinstance(state, dict) and set(state) == {"kind", "root", "length"}
            and state["kind"] == STATE_KIND and _is_hash_hex(state["root"])
            and _is_int(state["length"]) and 0 < state["length"] <= MAX_ITEMS):
        return "malformed"
    if not (_is_int(size) and 1 <= size <= MAX_CHUNK_LEAVES and size & (size - 1) == 0):
        return "malformed"
    if not isinstance(nodes, list) or not all(map(_is_hash_hex, nodes)) \
            or len(nodes) != _chunk_count(state["length"], size):
        return "malformed"
    if _fold([bytes.fromhex(n) for n in nodes]).hex() != state["root"]:
        return "does-not-fold"
    return None


def verify_chunk(manifest: dict, index: int, items) -> Optional[str]:
    """None when ``items`` is chunk ``index`` of the (checked) ``manifest``, else the reason.

    The chunk must have exactly the leaves the manifest expects (a truncated or padded chunk is
    ``wrong-size``), canonical map items in strictly increasing leaf order, and must hash to
    the manifest's node for that run (``bad-hash``). A manifest that was not checked first
    (:func:`check_manifest`) is refused as ``bad-manifest`` when it is not even of the right shape.
    """
    try:
        nodes, size, length = (manifest["nodes"], manifest["chunk_leaves"],
                               manifest["state"]["length"])
    except (KeyError, TypeError):
        return "bad-manifest"
    if not (isinstance(nodes, list) and _is_int(size) and 1 <= size <= MAX_CHUNK_LEAVES
            and _is_int(length) and length > 0):
        return "bad-manifest"
    if not _is_int(index) or not 0 <= index < len(nodes):
        return "wrong-index"
    if not isinstance(items, list) or len(items) != min(size, length - index * size):
        return "wrong-size"
    leaves = []
    for item in items:
        if not isinstance(item, dict):
            return "bad-item"
        try:
            leaves.append(_leaf(item))
        except (canonical.CanonicalError, TypeError, ValueError):
            return "bad-item"
    if any(a >= b for a, b in zip(leaves, leaves[1:])):
        return "unsorted"
    level = leaves
    for _ in range(min(size.bit_length() - 1, _height(length))):
        if len(level) % 2:
            level = level + [level[-1]]
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    if len(level) != 1 or level[0].hex() != nodes[index]:
        return "bad-hash"
    return None


# -- the commitment ----------------------------------------------------------------------------


def attestation_record(network: int, epoch: int, checkpoint: str, state: str, witness: str) -> dict:
    """The record a witness signs to vouch for a snapshot: ``state`` is the state CID."""
    return {"kind": ATTESTATION_KIND, "v": SNAPSHOT_VERSION, "network": network, "epoch": epoch,
            "checkpoint": checkpoint, "state": state, "witness": witness}


def sign_snapshot(priv: str, snap: Snapshot) -> Attestation:
    """A witness vouches for ``snap``: its view at that epoch has this state root."""
    pub = crypto.public_from_private(priv)
    record = attestation_record(snap.network, snap.epoch, snap.checkpoint, snap.state_cid,
                                crypto.address(pub))
    return Attestation(record, pub, crypto.sign(priv, canonical.encode(record)))


def _certified(pairs, witnesses, quorum: int, network: int, epoch: int, checkpoint: str,
               state: str) -> bool:
    """True iff ``pairs`` (sorted ``[pub, sig]``) hold a quorum of valid signatures by members."""
    members, previous = set(witnesses), None
    if not isinstance(pairs, list):
        return False
    for pair in pairs:
        if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(v, str) for v in pair)):
            return False
        if pair[0] not in members or (previous is not None and pair[0] <= previous):
            return False
        previous = pair[0]
    if len(pairs) < quorum:
        return False
    for pub, sig in pairs:
        record = attestation_record(network, epoch, checkpoint, state, crypto.address(pub))
        if not crypto.verify(pub, canonical.encode(record), sig):
            return False
    return True


@dataclass(frozen=True)
class Offer:
    """What a peer sends for a snapshot: the manifest, the finality link and the certificate."""

    manifest: dict
    link: dict
    certificate: list

    def to_record(self) -> dict:
        return {"kind": OFFER_KIND, "manifest": self.manifest, "link": self.link,
                "certificate": self.certificate}


def make_offer(gadget: FinalityGadget, snap: Snapshot,
               attestations: Iterable[Attestation] = ()) -> Offer:
    """Offer ``snap`` from a full node's ``gadget`` and the witnesses' ``attestations`` of it.

    Refused (:class:`SnapshotError`) unless the snapshot's checkpoint is **finalised in this
    gadget** with a quorum link to its child, and the snapshot is committed: the checkpoint's
    ``state`` is the snapshot's, or a quorum of the set in force signed it.
    """
    try:
        link = export_link(gadget, snap.checkpoint)
    except ProofError as exc:
        raise SnapshotError(str(exc)) from None
    cp = gadget.checkpoints[snap.checkpoint]
    if cp.epoch != snap.epoch or gadget.network != snap.network:
        raise SnapshotError("the snapshot does not belong to this checkpoint")
    pairs: list = []
    if cp.state != snap.state_cid:
        keep = {}
        for att in attestations:
            r = att.record
            if (att.author_pub in link["witnesses"] and r == attestation_record(
                    snap.network, snap.epoch, snap.checkpoint, snap.state_cid,
                    crypto.address(att.author_pub))
                    and att.verify(author_field="witness")):
                keep[att.author_pub] = att.sig
        pairs = [[pub, keep[pub]] for pub in sorted(keep)][:link["quorum"]]
        if len(pairs) < link["quorum"]:
            raise SnapshotError("the snapshot is not committed by the checkpoint or a quorum")
    return Offer(snap.manifest, link, pairs)


@dataclass(frozen=True)
class OfferResult:
    """The verdict on an offer. ``ok``: ``checkpoint`` is final and the manifest is committed."""

    ok: bool
    reason: str
    detail: str = ""
    checkpoint: Optional[Checkpoint] = None
    witnesses: tuple[str, ...] = ()
    quorum: int = 0
    manifest: Optional[dict] = None


def verify_offer(offer, *, trusted_set: str, network: int = MAINNET, min_epoch: int = 0) -> OfferResult:
    """Check an offer received from a peer, trusting nothing in it but the pinned set id.

    In order: the shape; the finality link under ``trusted_set`` (as the light-client proof of
    #455); the manifest names that checkpoint and folds to its root; the root is committed by the
    checkpoint's ``state`` or by a quorum certificate of the set that signed the link. Never
    raises. The chunks are checked next, one by one (:func:`verify_chunk`).
    """
    def fail(reason: str, detail: str = "") -> OfferResult:
        return OfferResult(False, reason, detail)

    try:
        if not isinstance(offer, dict) or set(offer) != OFFER_FIELDS or offer["kind"] != OFFER_KIND:
            return fail("malformed")
        link = verify_link(offer["link"], trusted_set=trusted_set, network=network,
                           min_epoch=min_epoch)
        if not link.ok:
            return fail("link", link.reason)
        cp, manifest = link.checkpoint, offer["manifest"]
        problem = check_manifest(manifest)
        if problem is not None:
            return fail("bad-manifest", problem)
        if (manifest["network"], manifest["epoch"], manifest["checkpoint"]) != (
                network, cp.epoch, cp.cid):
            return fail("wrong-checkpoint")
        state = canonical.cid(manifest["state"])
        if cp.state != state and not _certified(offer["certificate"], link.witnesses, link.quorum,
                                                network, cp.epoch, cp.cid, state):
            return fail("uncommitted")
        return OfferResult(True, "ok", "", cp, link.witnesses, link.quorum, manifest)
    except Exception:   # a verifier fails closed
        return fail("malformed")


def policy_of(result: OfferResult) -> FinalityPolicy:
    """The witness set and quorum that signed a verified offer's link."""
    return FinalityPolicy(frozenset(result.witnesses), result.quorum)
