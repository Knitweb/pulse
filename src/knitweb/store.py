"""Durable persistence for Knitweb node state (M3).

A running node must survive a restart with its ledger and feed intact — otherwise
balances and history evaporate on every crash. This module snapshots the two state
chains to disk and restores them, using the project's own **canonical CBOR**
(`core.canonical`) as the on-disk format: zero extra dependencies, and because the
encoding is deterministic the restored objects reproduce **byte-identical CIDs**.

What it persists:
  * a :class:`~knitweb.ledger.braid.Braid` — an account's hash-chained ledger history;
  * a :class:`~knitweb.fabric.feed.Feed` — an author's signed append-only log;
  * an :class:`~knitweb.ledger.node.AccountNode` — key + network-id + braid together;
  * a daemon's escrowed rewards (:func:`save_escrow`), next to its wallet.

Writes are atomic (write a temp file, then ``os.replace``) so a crash mid-write can
never corrupt an existing snapshot. Restoring a Braid replays every Fiber through
``Braid.weave``, so a tampered snapshot fails its invariants on load rather than
silently corrupting state.

Security note: ``save_node`` writes the account private key in clear text (file mode
0600). That is fine for local/dev MVP nodes; production key custody (encryption /
external signer) is out of scope here.
"""

from __future__ import annotations

import os
from typing import Any

from .core import canonical, crypto
from .fabric.feed import Feed
from .ledger.braid import Braid
from .ledger.fiber import Fiber
from .ledger.node import AccountNode

__all__ = [
    "save_braid",
    "load_braid",
    "save_feed",
    "load_feed",
    "save_node",
    "load_node",
    "save_escrow",
    "load_escrow",
    "save_witness_memory",
    "load_witness_memory",
    "StoreError",
]

_VERSION = 1


class StoreError(ValueError):
    """Raised when a snapshot is malformed or fails its integrity check on load."""


# ---------------------------------------------------------------------------
# Atomic canonical-CBOR file I/O
# ---------------------------------------------------------------------------

def _write_atomic(path: str, record: dict) -> None:
    data = canonical.encode(record)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(data)
        while view:  # os.write may write less than asked
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)  # atomic on POSIX
    try:  # make the rename itself durable, not only the file contents
        dir_fd = os.open(parent, os.O_RDONLY)
    except OSError:
        return  # platforms without directory handles
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _read(path: str) -> Any:
    with open(path, "rb") as fh:
        return canonical.decode(fh.read())


def _fiber_from_record(rec: dict) -> Fiber:
    try:
        return Fiber(
            owner=rec["owner"],
            seq=rec["seq"],
            balances=dict(rec["balances"]),
            nonce=rec["nonce"],
            prev=rec["prev"],
            knit=rec["knit"],
        )
    except (KeyError, TypeError) as exc:
        raise StoreError(f"malformed fiber record: {exc}") from exc


# ---------------------------------------------------------------------------
# Braid (ledger chain)
# ---------------------------------------------------------------------------

def save_braid(braid: Braid, path: str) -> None:
    """Snapshot a Braid (its full Fiber chain) to ``path``."""
    _write_atomic(path, {
        "kind": "braid-snapshot",
        "v": _VERSION,
        "head": braid.head.cid,
        "fibers": [f.to_record() for f in braid.fibers],
    })


def load_braid(path: str) -> Braid:
    """Restore a Braid from ``path``, replaying every Fiber through its invariants."""
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "braid-snapshot":
        raise StoreError("not a braid snapshot")
    fibers = rec.get("fibers") or []
    if not fibers:
        raise StoreError("braid snapshot has no genesis fiber")
    braid = Braid(_fiber_from_record(fibers[0]))
    for frec in fibers[1:]:
        braid.weave(_fiber_from_record(frec))  # re-checks seq/link/nonce/spent-knit
    if rec.get("head") != braid.head.cid:
        raise StoreError("braid snapshot head CID mismatch")
    return braid


# ---------------------------------------------------------------------------
# Feed (signed append-only log)
# ---------------------------------------------------------------------------

def save_feed(feed: Feed, path: str) -> None:
    """Snapshot a Feed's entries + fork counter to ``path`` (the private key is
    NOT stored — supply it on load)."""
    head = feed.head()
    _write_atomic(path, {
        "kind": "feed-snapshot",
        "v": _VERSION,
        "head": {
            "feed": head.feed,
            "root": head.root,
            "length": head.length,
            "fork": head.fork,
        },
        "fork": feed.fork,
        "entries": list(feed.entries),
    })


def load_feed(priv_hex: str, path: str) -> Feed:
    """Restore a Feed under ``priv_hex`` from ``path``."""
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "feed-snapshot":
        raise StoreError("not a feed snapshot")
    feed = Feed(priv_hex, fork=rec.get("fork", 0))
    for entry in rec.get("entries") or []:
        feed.append(entry)
    expected = rec.get("head")
    if not isinstance(expected, dict):
        raise StoreError("feed snapshot missing head")
    actual = feed.head()
    if (
        expected.get("feed") != actual.feed
        or expected.get("root") != actual.root
        or expected.get("length") != actual.length
        or expected.get("fork") != actual.fork
    ):
        raise StoreError("feed snapshot head mismatch")
    return feed


# ---------------------------------------------------------------------------
# AccountNode (key + network-id + braid)
# ---------------------------------------------------------------------------

def save_node(node: AccountNode, path: str) -> None:
    """Snapshot a full AccountNode (key, network-id, braid) to ``path`` (mode 0600).

    WARNING: writes the private key in clear text — local/dev MVP use only.
    """
    _write_atomic(path, {
        "kind": "node-snapshot",
        "v": _VERSION,
        "priv": node.priv,
        "pub": node.pub,
        "network": node.network,
        "head": node.braid.head.cid,
        "fibers": [f.to_record() for f in node.braid.fibers],
        "pending": [_knit_record(k) for k in node.pending.values()],
        "received_nonces": [list(slot) for slot in sorted(node.received_nonces)],
    })


def load_node(path: str) -> AccountNode:
    """Restore an AccountNode from ``path`` with its ledger history intact."""
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "node-snapshot":
        raise StoreError("not a node snapshot")
    try:
        priv, pub = rec["priv"], rec["pub"]
    except KeyError as exc:
        raise StoreError(f"malformed node key record: {exc}") from exc
    try:
        derived_pub = crypto.public_from_private(priv)
    except ValueError as exc:
        raise StoreError("malformed node private key") from exc
    if derived_pub != pub:
        raise StoreError("snapshot public key does not match private key")
    node = AccountNode(priv=priv, pub=pub, network=rec.get("network", 1))
    fibers = rec.get("fibers") or []
    if not fibers:
        raise StoreError("node snapshot has no genesis fiber")
    braid = Braid(_fiber_from_record(fibers[0]))
    if braid.owner != node.pub:
        raise StoreError("snapshot braid owner does not match node key")
    for frec in fibers[1:]:
        braid.weave(_fiber_from_record(frec))
    if rec.get("head") != braid.head.cid:
        raise StoreError("node snapshot head CID mismatch")
    node.braid = braid
    for krec in rec.get("pending") or []:  # absent in older snapshots
        try:
            node.apply_received(_knit_from_record(krec))  # re-validated, stays pending
        except ValueError as exc:
            raise StoreError(f"invalid pending knit in node snapshot: {exc}") from exc
    for slot in rec.get("received_nonces") or []:  # absent in older snapshots
        if (not isinstance(slot, list) or len(slot) != 3 or not isinstance(slot[0], str)
                or not all(isinstance(v, int) and not isinstance(v, bool) for v in slot[1:])):
            raise StoreError("malformed received nonce in node snapshot")
        node.received_nonces.add((slot[0], slot[1], slot[2]))
    return node


def _knit_record(knit) -> dict:
    from .p2p.wire import knit_to_record  # local: store stays importable without p2p

    return knit_to_record(knit)


def _knit_from_record(record):
    from .p2p.wire import knit_from_record

    return knit_from_record(record)


# ---------------------------------------------------------------------------
# Escrowed rewards (a daemon's Treasury, next to its wallet)
# ---------------------------------------------------------------------------

def save_escrow(treasury, path: str, owners=()) -> None:
    """Snapshot ``treasury``'s escrow (:meth:`~knitweb.token.mint.Treasury.escrow_record`).

    ``owners`` are verified ``(profile, delegation)`` pairs (:mod:`knitweb.p2p.owner`), or
    ``(profile, delegation, anchor)`` in personhood mode, kept so the owners a release needs
    are known again after a restart. Save the wallet first, then
    this file: a reward paid out before this file is rewritten is dropped on load.
    """
    _write_atomic(path, {
        "kind": "escrow-snapshot",
        "v": _VERSION,
        **treasury.escrow_record(),
        "owners": [list(records) for records in owners],
    })


def save_witness_memory(path: str, last: tuple[int, int]) -> None:
    """Persist a checkpoint witness's last signed ``(source epoch, target epoch)``.

    Written before a vote leaves the daemon, so a restart never signs a slashable vote
    (:class:`knitweb.fabric.checkpoint.CheckpointWitness`).
    """
    source, target = last
    _write_atomic(path, {"kind": "checkpoint-witness", "v": _VERSION,
                         "source": source, "target": target})


def load_witness_memory(path: str) -> tuple[int, int] | None:
    """The persisted ``(source epoch, target epoch)``, or ``None`` when there is no file."""
    if not os.path.exists(path):
        return None
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "checkpoint-witness":
        raise StoreError("not a checkpoint witness record")
    source, target = rec.get("source"), rec.get("target")
    if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in (source, target)):
        raise StoreError("invalid checkpoint witness record")
    return source, target


def save_debit_witness(witness, path: str, lock_book=None) -> None:
    """Persist a daemon's :class:`~knitweb.ledger.finality.DebitWitness` view (no private key).

    Written before any attestation it signs leaves the daemon, so a restarted witness never
    attests a second Knit for a sender nonce or credits one piece of work twice (#410). The
    witness's :class:`~knitweb.ledger.lock.LockBook` goes in the same file, so the view and its
    locks are always saved together (#439).
    """
    rec = {"kind": "debit-witness-snapshot", "v": _VERSION, "view": witness.to_record()}
    if lock_book is not None:
        rec["locks"] = lock_book.to_record()
    _write_atomic(path, rec)


def load_lock_book(path: str, witness):
    """The persisted lock book of ``witness`` (its restored view), or ``None`` when none."""
    from .ledger.lock import LockBook

    if not os.path.exists(path):
        return None
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "debit-witness-snapshot":
        raise StoreError("not a debit witness snapshot")
    if rec.get("locks") is None:
        return None
    try:
        return LockBook.from_record(witness, rec["locks"])
    except (KeyError, TypeError, ValueError) as exc:
        raise StoreError(f"invalid lock book: {exc}") from exc


def save_snapshot_record(path: str, record: dict) -> None:
    """Persist one state snapshot (``fabric.state_snapshot.Snapshot.to_record``), atomically."""
    _write_atomic(path, record)


def load_snapshot_record(path: str) -> dict:
    """The record :func:`save_snapshot_record` wrote. Raises :class:`StoreError` if unreadable."""
    try:
        rec = _read(path)
    except (OSError, ValueError) as exc:
        raise StoreError(f"cannot read snapshot {path}: {exc}") from exc
    if not isinstance(rec, dict):
        raise StoreError("not a snapshot file")
    return rec


def save_bond_state(path: str, record: dict) -> None:
    """Persist a daemon's attester bonds: the proofs it knows and its own locks (#439)."""
    _write_atomic(path, {"kind": "bond-state", "v": _VERSION, "state": record})


def load_bond_state(path: str) -> "dict | None":
    """The record :func:`save_bond_state` wrote, or ``None`` when there is no file."""
    if not os.path.exists(path):
        return None
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "bond-state":
        raise StoreError("not a bond state snapshot")
    return rec.get("state")


def load_debit_witness(path: str, priv: str):
    """The persisted witness view for ``priv``, or ``None`` when there is no file."""
    from .ledger.finality import DebitWitness

    if not os.path.exists(path):
        return None
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "debit-witness-snapshot":
        raise StoreError("not a debit witness snapshot")
    try:
        return DebitWitness.from_record(priv, rec.get("view"))
    except (KeyError, TypeError, ValueError) as exc:
        raise StoreError(f"invalid debit witness snapshot: {exc}") from exc


def load_escrow(path: str, treasury, worker: AccountNode) -> list[tuple]:
    """Restore escrow from ``path`` into a fresh ``treasury``; return the owner records.

    A missing file means no escrow. Payouts go to ``worker``. Owner records are returned
    unverified: pass them to ``AsyncioP2PNode.learn_owner``.
    """
    if not os.path.exists(path):
        return []
    rec = _read(path)
    if not isinstance(rec, dict) or rec.get("kind") != "escrow-snapshot":
        raise StoreError("not an escrow snapshot")
    try:
        treasury.restore_escrow(rec, worker)
    except (KeyError, TypeError, ValueError) as exc:
        raise StoreError(f"invalid escrow snapshot: {exc}") from exc
    return [
        tuple(records) for records in rec.get("owners") or []
        if isinstance(records, list) and len(records) in (2, 3)
        and isinstance(records[0], dict) and isinstance(records[1], dict)
        and (len(records) == 2 or records[2] is None or isinstance(records[2], dict))
    ]
