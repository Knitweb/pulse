"""Sampled re-execution of work units, with the metered units bound to a commitment (#448).

An attester that re-executes the whole job (``token.mint.attest_useful_work``) costs as much
compute as the work. Here a job's output is cut into **units** (blocks), the worker commits to
them, and each attester re-executes a sample of them.

* **Commitment.** The worker builds a Merkle-sum tree over its units (:class:`UnitTree`). A leaf
  binds the unit's index, its weight (its size in bytes) and the digest of its bytes. A node
  binds its children and the sum of their weights. The root binds the number of units and the
  total, so ``units`` (the metered work the mint follows) is the root's sum, and no weight can
  change without changing the root. A leaf is opened with its path (:func:`open_unit`).
* **Sample.** Attester ``A`` re-executes the units at :func:`unit_sample`, which are drawn from
  a beacon seed, the job, ``A``'s key and the root. Each attester draws its own sample, so ``k``
  attesters cover about ``k * s`` units. The seed must not be known when the worker commits:
  :data:`Beacon` is the interface (``seed(epoch) -> bytes | None``). The commit-reveal beacon of
  #438 can supply it. Checkpoint CIDs cannot, because they are predictable: an epoch's ``state``
  is a marker without payload. Without a seed for the epoch there is no sample, and an
  attester re-executes the whole job, as before.
* **Evidence.** A ``work-unit`` record (:func:`unit_record`) opens one unit of a sampled
  attestation's root. It proves the attestation false (``false-work``,
  :func:`~knitweb.fabric.equivocation.verify_vote_slashing`) when the index lies in that
  attester's own sample and either the opened total differs from the signed ``units`` or
  re-executing that unit contradicts the leaf. An honest attester checked every unit of its
  sample, and a reporter cannot open a different leaf under the same root, so an honest
  attester can never be reported. An attester that did not draw a bad unit is not reportable
  either: it only vouches for its own sample.

A unit's output comes from the job class (``pouw.job.unit_output``). For the synaptic-compile
job a unit is a :data:`UNIT_BYTES` slice of the compiled bundle, so the weights add up to the
bundle's length, which is ``metered_units``: the mint does not change. Its term interning is
global, so producing one slice compiles the bundle. For this class the sample saves what the
attester hashes and receives, not the compile. A job class whose units are independent (a batch
of inputs, tiles) produces one unit alone, and its attester's compute drops to ``s / n``.
"""

from __future__ import annotations

from typing import Callable, Optional

from ..core import canonical, crypto
from .challenge import sample_indices

__all__ = [
    "UNIT_BYTES",
    "UNIT_KIND",
    "Beacon",
    "UnitTree",
    "blocks_of",
    "no_beacon",
    "open_unit",
    "sample_salt",
    "unit_record",
    "unit_sample",
]

UNIT_KIND = "work-unit"
UNIT_BYTES = 256            # bytes of compiled output per unit of a synaptic-compile job
SAMPLE_DOMAIN = "knitweb-work-sample:v1"
_LEAF, _NODE, _ROOT = b"\x00", b"\x01", b"\x02"

Beacon = Callable[[int], Optional[bytes]]


def no_beacon(epoch: int) -> Optional[bytes]:
    """The placeholder beacon: no seed for any epoch, so attesters re-execute everything."""
    return None


def _u64(value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 2**64:
        raise ValueError("a unit index, weight or count must be an int in [0, 2**64)")
    return value.to_bytes(8, "big")


def _leaf(index: int, weight: int, digest: bytes) -> bytes:
    return crypto.sha256(_LEAF + _u64(index) + _u64(weight) + digest)


def _node(left: tuple[bytes, int], right: tuple[bytes, int]) -> tuple[bytes, int]:
    total = left[1] + right[1]
    return crypto.sha256(_NODE + left[0] + _u64(left[1]) + right[0] + _u64(right[1])), total


def _root(n: int, top: tuple[bytes, int]) -> str:
    return crypto.sha256(_ROOT + _u64(n) + top[0] + _u64(top[1])).hex()


def blocks_of(output: bytes, size: int = UNIT_BYTES) -> list[bytes]:
    """``output`` cut into units of ``size`` bytes (the last one may be shorter)."""
    return [output[i:i + size] for i in range(0, len(output), size)]


class UnitTree:
    """A worker's Merkle-sum commitment to its units.

    ``root`` (hex) binds ``blocks`` (the number of units), every leaf and ``units`` (the sum of
    the weights). :meth:`reveal` opens one unit for an attester or a reporter. An odd node at
    the end of a level moves up unchanged, so every count has exactly one tree shape.
    """

    def __init__(self, blocks: list[bytes]) -> None:
        if not blocks:
            raise ValueError("a job without output has no units")
        level = [(_leaf(i, len(b), crypto.sha256(b)), len(b)) for i, b in enumerate(blocks)]
        self.levels = [level]
        while len(level) > 1:
            nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
            if len(level) % 2:
                nxt.append(level[-1])
            self.levels.append(nxt)
            level = nxt
        self.blocks = len(blocks)
        self.units = level[0][1]
        self.root = _root(self.blocks, level[0])
        self._digests = [crypto.sha256(b).hex() for b in blocks]

    def reveal(self, index: int) -> dict:
        """Unit ``index`` opened: ``{index, weight, digest, path}``; ``path`` is ``[[hash, sum]]``."""
        if not 0 <= index < self.blocks:
            raise IndexError("no such unit")
        path, idx = [], index
        for level in self.levels[:-1]:
            sib = idx ^ 1
            if sib < len(level):
                path.append([level[sib][0].hex(), level[sib][1]])
            idx //= 2
        return {"index": index, "weight": self.levels[0][index][1],
                "digest": self._digests[index], "path": path}


def open_unit(n: int, index: int, weight: int, digest: str, path) -> Optional[tuple[str, int]]:
    """``(root, total)`` that the unit and its path open to, or ``None`` if malformed.

    The shape follows from ``n`` and ``index``, so the path carries only sibling hashes and sums.
    """
    try:
        if not 0 <= index < n or not isinstance(path, list):
            return None
        leaf_digest = bytes.fromhex(digest)
        if len(leaf_digest) != 32:
            return None
        h = (_leaf(index, weight, leaf_digest), weight)
        idx, width, used = index, n, 0
        while width > 1:
            sib = idx ^ 1
            if sib < width:
                sib_hash, sib_sum = path[used]
                sib_node = (bytes.fromhex(sib_hash), sib_sum)
                if len(sib_node[0]) != 32:
                    return None
                _u64(sib_sum)
                used += 1
                h = _node(h, sib_node) if sib > idx else _node(sib_node, h)
            idx //= 2
            width = (width + 1) // 2
        if used != len(path):
            return None
        return _root(n, h), h[1]
    except (ValueError, TypeError, IndexError):
        return None


def sample_salt(seed: bytes, job_cid: str, attester_pub: str, root: str) -> bytes:
    """The salt one attester's sample is drawn from: the beacon seed, the job, its key, the root."""
    return crypto.sha256(canonical.encode([SAMPLE_DOMAIN, seed.hex(), job_cid, attester_pub, root]))


def unit_sample(seed: bytes, job_cid: str, attester_pub: str, root: str, n: int,
                size: int) -> list[int]:
    """The ``min(size, n)`` distinct unit indices this attester re-executes."""
    return sample_indices(sample_salt(seed, job_cid, attester_pub, root), n, size)


def unit_record(job_record: dict, blocks: int, opened: dict, seed: Optional[bytes]) -> dict:
    """The ``work-unit`` record that names one opened unit of a job, for evidence.

    ``opened`` is :meth:`UnitTree.reveal`'s answer; ``seed`` is the beacon seed of the
    attestation's epoch (``None`` for an attestation without a sample).
    """
    return {"kind": UNIT_KIND, "job": job_record, "blocks": blocks, "index": opened["index"],
            "weight": opened["weight"], "digest": opened["digest"],
            "path": [list(p) for p in opened["path"]], "seed": seed.hex() if seed else ""}
