"""An RFC 6962 Merkle log — append in O(log n), prove inclusion *and* append-only growth.

This is the tree behind Certificate Transparency (RFC 6962 §2.1, restated in RFC 9162
§2.1), implemented on Knitweb's SHA-256. It is deliberately the *standard* construction,
not a new one: the hashing is checked against the known-answer vectors published with
Google's reference implementation (see ``tests/property/test_merkle_log.py`` and
``NOTICE``), so a proof made here verifies in any conforming implementation and the
other way round.

Why it exists next to ``core.crypto.merkle_root`` (the duplicate-last tree that
``fabric.feed`` signs):

* **Domain separation.** A leaf is ``SHA-256(0x00 ‖ data)`` and an inner node is
  ``SHA-256(0x01 ‖ left ‖ right)``, so an inner node can never be passed off as a leaf.
  No node is ever duplicated, so two different leaf lists never share a root.
* **Consistency proofs.** O(log n) hashes prove that the tree of size ``m`` is a prefix
  of the tree of size ``n`` — that a log only grew — *without any entries*. The
  duplicate-last tree cannot do this; ``feed.check_prefix_conflict`` needs every entry.
* **Incremental append.** Every perfect subtree is hashed once and kept, so an append is
  amortised O(1) hashes and a root is O(log n), instead of re-hashing the whole tree.

It is additive: nothing that is already hashed or signed changes. Hashes are raw
``bytes`` here; callers that sign a root put its hex into a canonical map.

The verifiers never raise: any malformed argument is simply ``False``.

**A root is only meaningful together with its size.** As in RFC 6962, the verifier
walks the path as the claimed ``size`` and ``index`` dictate; it proves a statement about
the tree *of that size*. Given the true size, a proof verifies for exactly one leaf at
exactly one index. Given a wrong size under the same root, none of that holds: index 0
under the root of 8 entries also verifies for claimed sizes 5, 6 and 7; leaf 1 of a
2-entry tree verifies as index 2 of size 3; and an inner node can be passed off as a
leaf with a shortened path. So ``root`` and ``size`` must come from one authenticated
statement — a signed head naming both, as Certificate Transparency's signed tree head
does and as ``anchor.knowledge_proof.SignedAssetHead`` does — and the leaf hash should be
recomputed from the entry, not accepted. Never take the size from whoever supplies the
proof.
"""

from __future__ import annotations

from ..core.crypto import sha256

__all__ = [
    "EMPTY_ROOT",
    "MAX_SIZE",
    "leaf_hash",
    "node_hash",
    "MerkleLog",
    "verify_inclusion",
    "verify_consistency",
]

EMPTY_ROOT = sha256(b"")          # RFC 6962: the hash of an empty tree
MAX_SIZE = 1 << 63                # sizes are positive int64, as in RFC 6962
_HASH_LEN = 32


def leaf_hash(data: bytes) -> bytes:
    """``SHA-256(0x00 ‖ data)`` — the hash of one log entry."""
    return sha256(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    """``SHA-256(0x01 ‖ left ‖ right)`` — the hash of an inner node."""
    return sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    """The largest power of two strictly less than ``n`` (``n`` >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class MerkleLog:
    """An append-only list of entries with O(log n) roots and proofs.

    ``_levels[h][i]`` is the hash of the perfect subtree over leaves
    ``[i * 2**h, (i + 1) * 2**h)``. Each is computed exactly once, when its last leaf
    arrives, so the structure holds fewer than ``2 * size`` hashes in total.
    """

    __slots__ = ("_levels",)

    def __init__(self) -> None:
        self._levels: list[list[bytes]] = [[]]

    @property
    def size(self) -> int:
        return len(self._levels[0])

    def append(self, data: bytes) -> int:
        """Append one entry; return its index."""
        if type(data) is not bytes:
            raise TypeError("a log entry is bytes")
        return self.append_leaf_hash(leaf_hash(data))

    def append_leaf_hash(self, digest: bytes) -> int:
        """Append an entry by its already-computed :func:`leaf_hash`; return its index."""
        if type(digest) is not bytes or len(digest) != _HASH_LEN:
            raise ValueError("a leaf hash is 32 bytes")
        levels = self._levels
        if len(levels[0]) >= MAX_SIZE:
            raise OverflowError("log is full")
        levels[0].append(digest)
        h = 0
        while len(levels[h]) % 2 == 0:                 # a perfect subtree just completed
            if h + 1 == len(levels):
                levels.append([])
            levels[h + 1].append(node_hash(levels[h][-2], levels[h][-1]))
            h += 1
        return len(levels[0]) - 1

    def extend(self, entries) -> int:
        """Append every entry, or none of them; return the new size."""
        batch = list(entries)
        if any(type(data) is not bytes for data in batch):
            raise TypeError("a log entry is bytes")
        for data in batch:
            self.append(data)
        return self.size

    def leaf(self, index: int) -> bytes:
        """The leaf hash at ``index``."""
        self._check_index(index, self.size)
        return self._levels[0][index]

    # -- hashing ---------------------------------------------------------------------

    def _mth(self, lo: int, hi: int) -> bytes:
        """MTH over leaves ``[lo, hi)`` — O(log n), reading the stored perfect subtrees."""
        n = hi - lo
        if n & (n - 1) == 0 and lo % n == 0:           # an aligned perfect subtree
            return self._levels[n.bit_length() - 1][lo // n]
        k = _split(n)
        return node_hash(self._mth(lo, lo + k), self._mth(lo + k, hi))

    def root(self, size: int | None = None) -> bytes:
        """The root of the first ``size`` entries (default: all of them)."""
        size = self._check_size(size)
        return self._mth(0, size) if size else EMPTY_ROOT

    # -- proofs (RFC 6962 §2.1.1, §2.1.2) ---------------------------------------------

    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        """The audit path for leaf ``index`` in the tree of the first ``size`` entries."""
        size = self._check_size(size)
        self._check_index(index, size)
        path: list[bytes] = []
        lo, hi = 0, size
        stack: list[bytes] = []
        while hi - lo > 1:
            k = _split(hi - lo)
            if index < lo + k:
                stack.append(self._mth(lo + k, hi))
                hi = lo + k
            else:
                stack.append(self._mth(lo, lo + k))
                lo = lo + k
        path.extend(reversed(stack))                    # leaf-to-root order
        return path

    def consistency_proof(self, first: int, second: int | None = None) -> list[bytes]:
        """Proof that the tree of size ``first`` is a prefix of the tree of size ``second``."""
        second = self._check_size(second)
        if type(first) is not int or not 0 <= first <= second:
            raise ValueError("first must satisfy 0 <= first <= second")
        if first == 0 or first == second:
            return []
        return self._subproof(first, 0, second, True)

    def _subproof(self, m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
        n = hi - lo
        if m == n:
            return [] if complete else [self._mth(lo, hi)]
        k = _split(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, complete) + [self._mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]

    # -- argument checks ---------------------------------------------------------------

    def _check_size(self, size: "int | None") -> int:
        if size is None:
            return self.size
        if type(size) is not int or not 0 <= size <= self.size:
            raise ValueError(f"size must be an int in [0, {self.size}]")
        return size

    @staticmethod
    def _check_index(index: int, size: int) -> None:
        if type(index) is not int or not 0 <= index < size:
            raise IndexError(f"leaf index out of range for size {size}")


# -------------------------------------------------------------------------------------
# Verification — the algorithms of RFC 9162 §2.1.3.2 and §2.1.4.2. Pure functions over
# plain values; they need no log, only the root(s) the verifier already trusts.
# -------------------------------------------------------------------------------------

def _is_hash(value: object) -> bool:
    return type(value) is bytes and len(value) == _HASH_LEN


def _is_size(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_SIZE


def _is_path(path: object) -> bool:
    # A valid path is shorter than 64 hashes for any int64 size; bound it before hashing.
    return type(path) in (list, tuple) and len(path) <= 64 and all(_is_hash(p) for p in path)


def verify_inclusion(index: int, size: int, leaf: bytes, path, root: bytes) -> bool:
    """True iff ``leaf`` (a leaf hash) is entry ``index`` of the ``size``-entry tree ``root``."""
    if not (_is_size(index) and _is_size(size) and _is_hash(leaf) and _is_hash(root)
            and _is_path(path)):
        return False
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes,
                       path) -> bool:
    """True iff the ``first``-entry tree ``first_root`` is a prefix of the ``second``-entry
    tree ``second_root`` — i.e. the log only grew between the two roots."""
    if not (_is_size(first) and _is_size(second) and _is_hash(first_root)
            and _is_hash(second_root) and _is_path(path)):
        return False
    if first > second:
        return False
    if first == second:
        if first == 0 and first_root != EMPTY_ROOT:
            return False
        return not path and first_root == second_root
    if first == 0:
        # Every tree extends the empty tree; the only valid proof is the empty one.
        return not path and first_root == EMPTY_ROOT
    path = list(path)
    if first & (first - 1) == 0:                       # first is a power of two
        path.insert(0, first_root)
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root
