"""Light-client finality proofs: "this record or feed head is final as of epoch E".

A full node runs the finality gadget (:mod:`.checkpoint`). A light client, such as the browser
node, does not: it holds no votes and no checkpoint tree. This module gives it a compact,
self-contained proof that it can check with a pinned witness-set id and nothing else
(``docs/LIGHT_CLIENT.md``, #453, part of #400).

**State root.** A checkpoint's ``state`` is the CID of a ``checkpoint-state`` record
``{kind, root, length}``. ``root`` is a duplicate-last SHA-256 Merkle root
(``core.crypto.merkle_root``, the tree a feed uses) over the leaves ``sha256(canonical(item))``,
sorted. That leaf is also the digest of the item's CID. An item is a record (a map) or a signed
feed head in its wire form ``{feed, root, length, fork, sig}``; :class:`StateTree` keeps at most
one head per feed. Witnesses must agree on the state, as they already must for any ``state``
(``docs/FINALITY.md``, Limits).

**Proof.** :func:`export_proof` reads a :class:`~.checkpoint.FinalityGadget` and returns one
canonical record:

* the finalised checkpoint ``c`` and its direct child ``c'``;
* the signatures of a quorum of the witness set on the vote ``c -> c'``. Each vote record is
  rebuilt by the verifier, so a vote travels as ``[pub, sig]``;
* the witness set and its quorum, which hash to the set id ``FinalityPolicy.set_id``;
* the state record, the item, its leaf index and its sibling path.

**Why one link is enough.** An honest witness votes from the highest justified ancestor of the
target (``FinalityGadget.source_for``). A vote ``c -> c'`` with ``c'.parent == c`` is therefore
signed by an honest witness only if ``c`` was justified in its view. Under the safety assumption
of the gadget, fewer than ``2q - n`` byzantine witnesses (fewer than ``q`` in particular), at
least one of the ``q`` signers is honest. So ``c`` is justified in the view that holds all votes,
and with the quorum link to its direct child it is finalised there. The proof does not replay the
justification from genesis.

**Verification** (:func:`verify_proof`) is a pure function that never raises. It returns a
:class:`ProofResult` with a reason code, the same codes in the same order as
``verifyFinalityProof`` in ``web/lightnode.js``. ``spec/vectors/v3`` pins both.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional, Union

from ..core import canonical, crypto
from ..ledger.knit import MAINNET
from .checkpoint import Checkpoint, CheckpointError, FinalityGadget, vote_record
from .feed import FeedHead

__all__ = [
    "LINK_KIND",
    "LINK_REASONS",
    "LinkResult",
    "PROOF_KIND",
    "STATE_KIND",
    "REASONS",
    "ProofError",
    "ProofResult",
    "StateTree",
    "export_link",
    "export_proof",
    "proof_size",
    "set_id",
    "verify_link",
    "verify_proof",
]

PROOF_KIND = "finality-proof"
LINK_KIND = "finality-link"   # the quorum link alone, no item (fast sync, #460)
LINK_FIELDS = frozenset({"kind", "network", "witnesses", "quorum", "checkpoint", "child", "votes"})
STATE_KIND = "checkpoint-state"
WITNESS_SET_KIND = "witness-set"   # the record FinalityPolicy.set_id hashes
PROOF_FIELDS = frozenset({"kind", "network", "witnesses", "quorum", "checkpoint", "child",
                          "votes", "state", "item", "index", "path"})
STATE_FIELDS = frozenset({"kind", "root", "length"})
HEAD_FIELDS = frozenset({"feed", "root", "length", "fork", "sig"})

# Reason codes, in the order the checks run. The first failing check names the reason.
REASONS = (
    "malformed",        # not a well-formed proof record
    "wrong-network",    # the proof is for another PLS web
    "untrusted-set",    # the witness set and quorum do not hash to the pinned set id
    "weak-quorum",      # the committed quorum is not above 2/3 of the set
    "set-change",       # the checkpoint or its child declares a new witness set
    "not-a-child",      # the child does not extend the checkpoint by one epoch
    "stale",            # final, but at an epoch below the one the client requires
    "state-mismatch",   # the state record is not the checkpoint's state
    "not-a-record",     # the item is not a map
    "bad-path",         # the Merkle path does not lead from the item to the state root
    "bad-feed-head",    # the item has the shape of a feed head, but its signature fails
    "bad-vote",         # a vote entry is malformed, repeated, unsorted or from outside the set
    "too-few-votes",    # fewer votes than the quorum
    "bad-signature",    # a vote signature does not verify
)


class ProofError(ValueError):
    """A proof cannot be exported (the checkpoint is not provably final, or the item is absent)."""


@dataclass(frozen=True)
class ProofResult:
    """The verdict. ``ok`` with ``epoch`` E means: the item with CID ``cid`` is final as of E."""

    ok: bool
    reason: str
    epoch: Optional[int] = None
    cid: Optional[str] = None
    kind: Optional[str] = None   # "record" or "feed-head"


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hash_hex(value) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(ch in "0123456789abcdef" for ch in value))


def _leaf(item) -> bytes:
    return crypto.sha256(canonical.encode(item))


def _node(left: bytes, right: bytes) -> bytes:
    return crypto.sha256(left + right)


def _height(length: int) -> int:
    """The path length of a duplicate-last tree of ``length`` leaves."""
    height = 0
    while length > 1:
        length = (length + 1) // 2
        height += 1
    return height


def head_record(head: FeedHead) -> dict:
    """A signed feed head as a state item: its wire form (``p2p.wire.feed_head_to_record``)."""
    return {"feed": head.feed, "root": head.root, "length": head.length, "fork": head.fork,
            "sig": head.sig}


def set_id(network: int, witnesses: Iterable[str], quorum: int) -> str:
    """The id of a witness set and quorum, exactly ``FinalityPolicy(...).set_id(network)``."""
    return canonical.cid({"kind": WITNESS_SET_KIND, "network": network,
                          "witnesses": sorted(witnesses), "quorum": quorum})


class StateTree:
    """The state a checkpoint commits to: records and feed heads under one Merkle root.

    Leaves are sorted, so the same items give the same root on every node. At most one head per
    feed: the head in the tree is that feed's head as of the checkpoint.
    """

    def __init__(self, records: Iterable[dict] = (), heads: Iterable[FeedHead] = ()) -> None:
        heads = list(heads)
        feeds = [h.feed for h in heads]
        if len(set(feeds)) != len(feeds):
            raise ProofError("a state holds at most one head per feed")
        items = [head_record(h) for h in heads]
        for record in records:
            if not isinstance(record, dict):
                raise ProofError("a state item must be a map")
            items.append(record)
        pairs = sorted(((_leaf(item), item) for item in items), key=lambda p: p[0])
        leaves = [leaf for leaf, _ in pairs]
        if len(set(leaves)) != len(leaves):
            raise ProofError("an item appears twice")
        self.items = [item for _, item in pairs]
        self._index = {leaf: i for i, leaf in enumerate(leaves)}
        self._levels = [leaves]
        while len(self._levels[-1]) > 1:
            level = self._levels[-1]
            if len(level) % 2:
                level = level + [level[-1]]
            self._levels.append([_node(level[i], level[i + 1]) for i in range(0, len(level), 2)])
        self.root = (self._levels[-1][0] if leaves else crypto.sha256(b"")).hex()
        assert self.root == crypto.merkle_root(leaves).hex()

    def __len__(self) -> int:
        return len(self.items)

    @property
    def record(self) -> dict:
        return {"kind": STATE_KIND, "root": self.root, "length": len(self.items)}

    @property
    def cid(self) -> str:
        """The CID to use as ``Checkpoint.state``."""
        return canonical.cid(self.record)

    def layer(self, level: int) -> list[str]:
        """The node hashes of one tree level, hex, leaf level 0; the root level for a higher one.

        Level ``k`` holds one node per aligned run of ``2**k`` leaves (the last run may be
        shorter), each computed with the duplicate-last rule of the whole tree. A snapshot
        manifest is such a layer (``fabric.state_snapshot``).
        """
        if not self._levels[0]:
            return []
        return [node.hex() for node in self._levels[min(level, len(self._levels) - 1)]]

    def prove(self, item) -> tuple[int, list[str]]:
        """``(index, path)`` of ``item``: one sibling hash per level, leaf level first."""
        index = self._index.get(_leaf(item))
        if index is None:
            raise ProofError("the item is not in this state")
        path, pos = [], index
        for level in self._levels[:-1]:
            sibling = pos ^ 1
            path.append((level[sibling] if sibling < len(level) else level[pos]).hex())
            pos //= 2
        return index, path


def _quorum_link(gadget: FinalityGadget, cp: Checkpoint):
    """The direct child of ``cp`` and the sorted keys of a quorum link ``cp -> child``."""
    sets = gadget._live_sets(cp.cid)
    if len(sets) != 1:   # a finalised source has exactly the set in force at it
        raise ProofError("the checkpoint is not finalised")
    policy = sets[0]
    children = sorted((c for c in gadget.checkpoints.values() if c.parent == cp.cid),
                      key=lambda c: c.cid)
    for child in children:
        keys = sorted(gadget.links.get((cp.cid, child.cid), set()) & policy.witnesses)
        if len(keys) >= policy.required:
            return policy, child, keys[:policy.required]
    raise ProofError("no quorum link from the checkpoint to a direct child")


def _link_parts(gadget: FinalityGadget, cp: Checkpoint):
    """``(policy, child, votes)`` of the quorum link that finalises ``cp``, or :class:`ProofError`."""
    policy, child, keys = _quorum_link(gadget, cp)
    if cp.witnesses is not None or child.witnesses is not None:
        raise ProofError("the checkpoint changes the witness set: prove a later one")
    if 3 * policy.required <= 2 * len(policy.witnesses):
        raise ProofError("the quorum is not above 2/3 of the witness set")
    votes = []
    for key in keys:
        for vote in gadget.votes[key].values():
            record = vote.record
            if record["source"]["cid"] == cp.cid and record["target"]["cid"] == child.cid:
                votes.append([key, vote.sig])
                break
    return policy, child, votes


def export_link(gadget: FinalityGadget, checkpoint: Union[Checkpoint, str]) -> dict:
    """The proof that ``checkpoint`` is finalised, without an item (fast sync, #460).

    The same quorum link as :func:`export_proof`: a quorum of the set in force signed the vote
    from the checkpoint to its direct child. Refused for the same four cases that need no item.
    """
    cid = checkpoint if isinstance(checkpoint, str) else checkpoint.cid
    cp = gadget.checkpoints.get(cid)
    if cp is None or cid not in gadget.finalised:
        raise ProofError("not a finalised checkpoint")
    policy, child, votes = _link_parts(gadget, cp)
    return {"kind": LINK_KIND, "network": gadget.network, "witnesses": sorted(policy.witnesses),
            "quorum": policy.required, "checkpoint": cp.to_record(), "child": child.to_record(),
            "votes": votes}


def export_proof(
    gadget: FinalityGadget, checkpoint: Union[Checkpoint, str], tree: StateTree, item
) -> dict:
    """The finality proof of ``item`` under the finalised ``checkpoint`` (a full node exports it).

    ``tree`` is the checkpoint's state (``tree.cid == checkpoint.state``). Raises
    :class:`ProofError` when the checkpoint is not finalised in ``gadget``, when the checkpoint or
    its child changes the witness set, when the set's quorum is not above 2/3, or when the item
    is not in the tree.
    """
    cid = checkpoint if isinstance(checkpoint, str) else checkpoint.cid
    cp = gadget.checkpoints.get(cid)
    if cp is None or cid not in gadget.finalised:
        raise ProofError("not a finalised checkpoint")
    if cp.state != tree.cid:
        raise ProofError("the tree is not the checkpoint's state")
    policy, child, votes = _link_parts(gadget, cp)
    index, path = tree.prove(item)
    return {
        "kind": PROOF_KIND,
        "network": gadget.network,
        "witnesses": sorted(policy.witnesses),
        "quorum": policy.required,
        "checkpoint": cp.to_record(),
        "child": child.to_record(),
        "votes": votes,
        "state": tree.record,
        "item": item,
        "index": index,
        "path": path,
    }


def proof_size(proof: dict) -> int:
    """Bytes of the proof's canonical encoding (what goes on the wire)."""
    return len(canonical.encode(proof))


def _checkpoint(record) -> Optional[Checkpoint]:
    try:
        cp = Checkpoint.from_record(record)
    except (CheckpointError, TypeError, ValueError):
        return None
    return cp if cp.to_record() == record else None


def _verify(proof, trusted_set: str, network: int, min_epoch: int) -> ProofResult:
    def fail(reason: str) -> ProofResult:
        return ProofResult(False, reason)

    if not isinstance(proof, dict) or set(proof) != PROOF_FIELDS or proof["kind"] != PROOF_KIND:
        return fail("malformed")
    witnesses, quorum = proof["witnesses"], proof["quorum"]
    if not _is_int(proof["network"]) or not isinstance(witnesses, list) or not _is_int(quorum):
        return fail("malformed")
    if not witnesses or witnesses != sorted(set(witnesses)) or not 1 <= quorum <= len(witnesses):
        return fail("malformed")
    for key in witnesses:
        if not isinstance(key, str):
            return fail("malformed")
        crypto.address(key)   # raises on a key that is not in canonical notation
    cp, child = _checkpoint(proof["checkpoint"]), _checkpoint(proof["child"])
    state, index, path = proof["state"], proof["index"], proof["path"]
    if cp is None or child is None:
        return fail("malformed")
    if not (isinstance(state, dict) and set(state) == STATE_FIELDS and state["kind"] == STATE_KIND
            and _is_hash_hex(state["root"]) and _is_int(state["length"]) and state["length"] >= 0):
        return fail("malformed")
    if not _is_int(index) or not isinstance(path, list) or not all(map(_is_hash_hex, path)):
        return fail("malformed")
    if not isinstance(proof["votes"], list):
        return fail("malformed")
    item = proof["item"]
    canonical.encode(item)   # raises CanonicalError on a value without canonical bytes

    if proof["network"] != network:
        return fail("wrong-network")
    if set_id(network, witnesses, quorum) != trusted_set:
        return fail("untrusted-set")
    if 3 * quorum <= 2 * len(witnesses):
        return fail("weak-quorum")
    if cp.witnesses is not None or child.witnesses is not None:
        return fail("set-change")
    if child.parent != cp.cid or child.epoch != cp.epoch + 1:
        return fail("not-a-child")
    if cp.epoch < min_epoch:
        return fail("stale")
    if canonical.cid(state) != cp.state:
        return fail("state-mismatch")
    if not isinstance(item, dict):
        return fail("not-a-record")

    length = state["length"]
    if not 0 <= index < length or len(path) != _height(length):
        return fail("bad-path")
    node, pos, width = _leaf(item), index, length
    for sibling_hex in path:
        sibling = bytes.fromhex(sibling_hex)
        if pos % 2:
            node = _node(sibling, node)
        else:
            if pos == width - 1 and sibling != node:   # the last node of an odd level pairs with itself
                return fail("bad-path")
            node = _node(node, sibling)
        pos, width = pos // 2, (width + 1) // 2
    if node.hex() != state["root"]:
        return fail("bad-path")

    kind = "record"
    if set(item) == HEAD_FIELDS:
        kind = "feed-head"
        ok = (isinstance(item["feed"], str) and isinstance(item["root"], str)
              and _is_int(item["length"]) and _is_int(item["fork"]) and isinstance(item["sig"], str))
        if not ok or not FeedHead(item["feed"], item["root"], item["length"], item["fork"],
                                  item["sig"]).verify():
            return fail("bad-feed-head")

    votes, members, previous = proof["votes"], set(witnesses), None
    for vote in votes:
        if not (isinstance(vote, list) and len(vote) == 2 and all(isinstance(v, str) for v in vote)):
            return fail("bad-vote")
        if vote[0] not in members or (previous is not None and vote[0] <= previous):
            return fail("bad-vote")
        previous = vote[0]
    if len(votes) < quorum:
        return fail("too-few-votes")
    for pub, sig in votes:
        message = canonical.encode(vote_record(cp, child, crypto.address(pub), network))
        if not crypto.verify(pub, message, sig):
            return fail("bad-signature")
    return ProofResult(True, "ok", cp.epoch, canonical.cid(item), kind)


def verify_proof(
    proof, *, trusted_set: str, network: int = MAINNET, min_epoch: int = 0
) -> ProofResult:
    """Check a finality proof against the pinned witness-set id ``trusted_set``.

    ``trusted_set`` is ``FinalityPolicy.set_id(network)`` of the web's witness set, which the
    client pins out of band (``pulse node`` prints it). It is never taken from the proof.
    ``min_epoch`` is the freshness requirement: a proof final at a lower epoch is ``stale``.
    Never raises: anything unexpected is ``malformed``.
    """
    try:
        return _verify(proof, trusted_set, network, min_epoch)
    except Exception:   # a verifier fails closed
        return ProofResult(False, "malformed")


# -- the link alone (fast sync, #460) ---------------------------------------------------------

LINK_REASONS = ("malformed", "wrong-network", "untrusted-set", "weak-quorum", "set-change",
                "not-a-child", "stale", "bad-vote", "too-few-votes", "bad-signature")


@dataclass(frozen=True)
class LinkResult:
    """The verdict on a finality link. ``ok``: ``checkpoint`` is final, under the pinned set."""

    ok: bool
    reason: str
    checkpoint: Optional[Checkpoint] = None
    witnesses: tuple[str, ...] = ()
    quorum: int = 0


def _verify_link(link, trusted_set: str, network: int, min_epoch: int) -> LinkResult:
    def fail(reason: str) -> LinkResult:
        return LinkResult(False, reason)

    if not isinstance(link, dict) or set(link) != LINK_FIELDS or link["kind"] != LINK_KIND:
        return fail("malformed")
    witnesses, quorum = link["witnesses"], link["quorum"]
    if not _is_int(link["network"]) or not isinstance(witnesses, list) or not _is_int(quorum):
        return fail("malformed")
    if not witnesses or witnesses != sorted(set(witnesses)) or not 1 <= quorum <= len(witnesses):
        return fail("malformed")
    for key in witnesses:
        if not isinstance(key, str):
            return fail("malformed")
        crypto.address(key)   # raises on a key that is not in canonical notation
    cp, child = _checkpoint(link["checkpoint"]), _checkpoint(link["child"])
    if cp is None or child is None or not isinstance(link["votes"], list):
        return fail("malformed")
    if link["network"] != network:
        return fail("wrong-network")
    if set_id(network, witnesses, quorum) != trusted_set:
        return fail("untrusted-set")
    if 3 * quorum <= 2 * len(witnesses):
        return fail("weak-quorum")
    if cp.witnesses is not None or child.witnesses is not None:
        return fail("set-change")
    if child.parent != cp.cid or child.epoch != cp.epoch + 1:
        return fail("not-a-child")
    if cp.epoch < min_epoch:
        return fail("stale")
    votes, members, previous = link["votes"], set(witnesses), None
    for vote in votes:
        if not (isinstance(vote, list) and len(vote) == 2 and all(isinstance(v, str) for v in vote)):
            return fail("bad-vote")
        if vote[0] not in members or (previous is not None and vote[0] <= previous):
            return fail("bad-vote")
        previous = vote[0]
    if len(votes) < quorum:
        return fail("too-few-votes")
    for pub, sig in votes:
        message = canonical.encode(vote_record(cp, child, crypto.address(pub), network))
        if not crypto.verify(pub, message, sig):
            return fail("bad-signature")
    return LinkResult(True, "ok", cp, tuple(witnesses), quorum)


def verify_link(
    link, *, trusted_set: str, network: int = MAINNET, min_epoch: int = 0
) -> LinkResult:
    """Check that the checkpoint in ``link`` is final under the pinned witness-set id.

    The checks of :func:`verify_proof` that do not involve an item, in the same order; the
    reason codes are a subset of :data:`REASONS`. Never raises. On ``ok`` the result carries the
    checkpoint and the witness set and quorum that signed it.
    """
    try:
        return _verify_link(link, trusted_set, network, min_epoch)
    except Exception:   # a verifier fails closed
        return LinkResult(False, "malformed")
