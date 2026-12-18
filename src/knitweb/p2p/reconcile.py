"""Erlay-style bounded set reconciliation over CIDs in ~O(diff).

Two peers that have both been gossiping a busy Web hold *almost* the same
inventory: their CID sets overlap by far more than they differ. The cheapest
way to relay a new record is the inventory ``inv -> getdata`` path
(:mod:`knitweb.p2p.inventory`), but that still requires *announcing* every CID
— an ``inv`` flood proportional to the **whole** inventory, not to the handful
of records the peer actually lacks. After a partition heals, or when a fresh
peer joins a long-lived Web, that announce flood is the dominant cost.

Bitcoin's **Erlay** (BIP-330) attacks exactly this: instead of announcing the
full inventory, two peers *reconcile* — they exchange compact summaries and
converge on their **symmetric set difference** in traffic proportional to the
size of the *difference*, not the inventory. Erlay's production core uses
PinSketch / BCH set sketches (Minisketch) to decode the difference from a
single fixed-size sketch; that decoder is heavy linear-algebra over GF(2^k) and
is deliberately **out of scope** here (it is not stdlib, and it needs float-free
field math we do not want to vendor).

This module ports the *tractable, stdlib-friendly* half of the idea — recursive
**range bisection** over the lexically-sorted CID set, the same shape as a
Merkle-trie range diff:

  * A peer summarizes a half-open CID range ``[lo, hi)`` of its sorted inventory
    by an integer ``(count, fingerprint)`` where ``count`` is how many of its
    CIDs fall in the range and ``fingerprint`` is the XOR of their SHA-256
    digests (an order-independent, integer, collision-resistant set fold).
  * Two peers compare summaries for the *same* range. Matching
    ``(count, fingerprint)`` proves the range is **identical** on both sides
    (XOR-fold equality), so it is pruned — no CIDs travel for the overlap.
  * A mismatch **bisects** the range into at most ``FANOUT`` child sub-ranges
    and recurses, so probing zeroes in on the differing CIDs in ``~O(diff)``
    small fixed-size summary frames. The bisecting peer cuts the range at its
    *own* CIDs (equal-population children), and the fanout adapts to the range:
    ``ceil(count / LEAF_MAX)`` children, between 2 and ``FANOUT`` (#71). The child
    bounds travel in each probe frame, so the other peer never has to derive
    them. Cutting at real CIDs keeps every child populated even when all CIDs
    share a long prefix (every dag-cbor CID starts ``bafyrei``), which a split of
    the byte keyspace cannot separate.
  * When a range is small enough (``<= LEAF_MAX`` CIDs on either side) it is a
    **leaf**: the peers exchange the raw CID lists for just that range and take
    the set difference directly. The leaf bound caps how many CIDs a single
    mismatching frame carries. A leaf exchange is one round trip: the peer that
    sent the first leaf for a range does not answer the reply (early exit).

The resulting *missing-CID set* is handed to the existing inventory
``getdata`` path (:meth:`knitweb.p2p.inventory.InventoryRelay.on_getdata`) for
byte-identical body fetch — reconciliation only ever moves **CIDs**, never
record bodies, so a signed record's byte-identity (and therefore its CID) is
untouched by this module.

Like :mod:`knitweb.p2p.inventory` and :mod:`knitweb.p2p.anti_entropy` it is a
**transport-free, socket-free state machine**: every method consumes/produces
``bytes`` frames built with :func:`knitweb.p2p.wire.write_frame_bytes`, never a
socket, so the O(diff)-convergence property is provable without a real peer and
it cannot stall on a handshake. A node adopts it by feeding inbound reconcile
frames to :meth:`Reconciler.on_frame` and writing back the returned reply
frames; the loop terminates when both sides have pruned every range.

Determinism: the only orderings are **lexical CID order** and **integer XOR**;
recursion depth and children-per-level are integer-bounded; there is no
wall-clock and no randomness on any path. Two peers replaying the same pair of
CID sets always exchange the identical sequence of frames and learn the
identical difference.
"""

from __future__ import annotations

import bisect
import hashlib
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

from . import wire

__all__ = [
    "ReconcileError",
    "RECONCILE_PROBE",
    "RECONCILE_LEAF",
    "FANOUT",
    "LEAF_MAX",
    "MAX_DEPTH",
    "FULL_LO",
    "FULL_HI",
    "cid_fingerprint",
    "range_summary",
    "split_range",
    "build_probe_frame",
    "parse_probe_frame",
    "build_leaf_frame",
    "parse_leaf_frame",
    "Reconciler",
    "ReconcileSession",
    "reconcile_pair",
]

# Frame kinds, namespaced under ``reconcile-`` so they never collide with the
# ``inv-*`` inventory kinds or any ``fabric-*`` record kind on the wire.
RECONCILE_PROBE = "reconcile-probe"  # one range's (lo, hi, count, fingerprint)
RECONCILE_LEAF = "reconcile-leaf"    # the raw CID list for one small range

# Most children per level when a range mismatches. A binary split (2) is the
# minimal Erlay-style bisection; a wider fanout trades more bytes/level for fewer
# levels. A range only a few leaves wide gets fewer children (see _on_probe).
FANOUT = 4

# A range with at most this many CIDs (on the side summarizing it) is a leaf:
# the peer ships its raw CID list instead of recursing. Bounds the CID count a
# single mismatch frame carries — the whole point of reconciling over flooding.
LEAF_MAX = 8

# Hard recursion-depth ceiling. The keyspace is split byte-string-lexically, so
# depth is bounded by the keyspace anyway; this is the defensive backstop that
# guarantees bounded compute even on adversarial inputs.
MAX_DEPTH = 64

# The full CID keyspace as a half-open ``[FULL_LO, FULL_HI)`` byte interval.
# CIDs are printable strings (base32/hex multihash text); the empty string is a
# lower bound below every CID and ``"￿"`` is an upper bound above every
# printable CID, so the root range covers the entire sorted inventory.
FULL_LO = ""
FULL_HI = "￿"

# Cap on raw CIDs a single leaf frame may carry — a peer cannot force an
# unbounded allocation by claiming a giant leaf. wire.MAX_FRAME_BYTES backstops.
MAX_LEAF_CIDS = 100_000

# The XOR-fold fingerprint is a SHA-256-width value: 32 bytes / 256 bits. It
# travels as a fixed-width byte string (canonical CBOR major type 2) rather than
# an integer because CBOR caps integers at 64 bits; the compute stays integer
# (``int.from_bytes`` / ``int.to_bytes``), only the wire encoding is bytes.
FINGERPRINT_BYTES = 32


class ReconcileError(ValueError):
    """Raised for malformed or unsafe reconcile frames / arguments."""


# ---------------------------------------------------------------------------
# Integer set fold: count + XOR-of-SHA256 fingerprint over a CID range
# ---------------------------------------------------------------------------

def cid_fingerprint(cids: Iterable[str]) -> int:
    """Return the order-independent integer fingerprint of a CID set.

    The fingerprint is the XOR-fold of ``SHA-256(cid_utf8)`` over the set,
    read as a big-endian 256-bit integer. XOR is associative and commutative,
    so the fold is **independent of iteration order** — two peers holding the
    same set of CIDs in a range compute the identical fingerprint regardless of
    how they sorted or stored them. A duplicate CID would XOR-cancel itself, so
    callers must pass a de-duplicated set (the :class:`Reconciler` does).

    This is the integer, float-free, collision-resistant analogue of Erlay's
    set sketch: a fixed-width summary whose equality proves set equality with
    cryptographic confidence, while travelling in a tiny frame regardless of how
    many CIDs the range holds.
    """
    acc = 0
    for cid in cids:
        if not isinstance(cid, str):
            raise ReconcileError("cid must be str")
        if not cid:
            raise ReconcileError("cid must be non-empty")
        digest = hashlib.sha256(cid.encode("utf-8")).digest()
        acc ^= int.from_bytes(digest, "big")
    return acc


def range_summary(sorted_cids: Sequence[str], lo: str, hi: str) -> Tuple[int, int]:
    """Summarize the half-open range ``[lo, hi)`` of a sorted CID list.

    Returns ``(count, fingerprint)``: how many CIDs fall in ``lo <= cid < hi``
    and the XOR-of-SHA256 fingerprint of exactly those CIDs. ``sorted_cids``
    must be lexically sorted and de-duplicated. The summary is what travels in a
    probe frame; equal ``(count, fingerprint)`` on both peers proves the range
    is identical and can be pruned.
    """
    in_range = _slice_range(sorted_cids, lo, hi)
    return len(in_range), cid_fingerprint(in_range)


def _slice_range(sorted_cids: Sequence[str], lo: str, hi: str) -> List[str]:
    """Return the sub-list of ``sorted_cids`` with ``lo <= cid < hi``.

    Uses bisection on the already-sorted list, so a range slice is O(log n + k)
    rather than a full scan — keeping per-probe work bounded on a large
    inventory.
    """
    left = bisect.bisect_left(sorted_cids, lo)
    right = bisect.bisect_left(sorted_cids, hi)
    return list(sorted_cids[left:right])


def split_range(lo: str, hi: str, fanout: int = FANOUT) -> List[Tuple[str, str]]:
    """Split ``[lo, hi)`` into ``fanout`` bounded lexical child sub-ranges.

    The split is over the **byte-string keyspace**, not the population, so it is
    a pure function of the bounds alone, and an empty child simply summarizes to
    ``(0, 0)``. :class:`Reconciler` cuts at its own CIDs instead and only falls
    back to this split when it holds fewer than two CIDs in the range (#71): the
    keyspace split wastes levels on empty children and cannot separate CIDs that
    share their first ``_KEY_CHARS`` code points. Boundaries are computed by
    mapping the shared prefix-stripped first code points to integers and
    partitioning that integer interval into ``fanout`` equal pieces; a
    non-splittable range (the bounds are adjacent or
    equal) returns a single child equal to itself, which the depth ceiling then
    forces into a leaf.
    """
    if fanout < 2:
        raise ReconcileError("fanout must be >= 2")
    lo_key = _key_int(lo)
    hi_key = _key_int(hi)
    if hi_key <= lo_key + 1:
        # Keyspace exhausted at this granularity: cannot bisect further.
        return [(lo, hi)]
    width = hi_key - lo_key
    children: List[Tuple[str, str]] = []
    for i in range(fanout):
        a = lo_key + (width * i) // fanout
        b = lo_key + (width * (i + 1)) // fanout
        if i == fanout - 1:
            b = hi_key
        if b <= a:
            continue
        child_lo = lo if i == 0 else _int_key(a)
        child_hi = hi if i == fanout - 1 else _int_key(b)
        if child_hi <= child_lo:
            continue
        children.append((child_lo, child_hi))
    if not children:
        return [(lo, hi)]
    return children


# CIDs are short printable strings; we partition the keyspace by reading a fixed
# integer "key" from the leading code points of a bound. Three leading code
# points (each < 2**21 for valid Unicode, but bounded to 2**16 here since CIDs
# are ASCII/base32 text) give ample fanout resolution while staying integer-only.
_KEY_RADIX = 1 << 16
_KEY_CHARS = 6

# The UTF-16 surrogate code points U+D800..U+DFFF are NOT valid scalar values and
# cannot be UTF-8/CBOR encoded, yet ``_int_key`` builds boundary strings from
# arbitrary base-_KEY_RADIX digits — a digit landing in that band would make
# ``chr(d)`` emit a lone surrogate, and the resulting boundary crashes
# ``build_probe_frame``'s wire encode with UnicodeEncodeError. ``_int_key`` skips
# the 2048-wide block by shifting any digit >= _SURROGATE_LO up past it, and
# ``_key_int`` undoes the shift. The map stays strictly increasing, so range
# tiling, the lexical bisect, and the exact ``_key_int(_int_key(v)) == v``
# round-trip are all preserved; only the (previously crash-producing) boundaries
# change — every encodable boundary keeps its exact bytes.
_SURROGATE_LO = 0xD800
_SURROGATE_HI = 0xE000  # exclusive: one past U+DFFF
_SURROGATE_WIDTH = _SURROGATE_HI - _SURROGATE_LO  # 0x800 = 2048


def _key_int(s: str) -> int:
    """Map a bound string to an integer key over its leading code points.

    Big-endian, base ``_KEY_RADIX``, over the first ``_KEY_CHARS`` code points
    (zero-padded). Monotonic in lexical order for the printable CID alphabet, so
    ``a < b`` lexically implies ``_key_int(a) <= _key_int(b)``; combined with the
    bisect slice this makes the keyspace split deterministic and integer-only.
    """
    if s == FULL_HI:
        # Sentinel upper bound: strictly above every printable key.
        return _KEY_RADIX ** _KEY_CHARS
    acc = 0
    for i in range(_KEY_CHARS):
        acc *= _KEY_RADIX
        if i < len(s):
            cp = ord(s[i])
            if cp >= _SURROGATE_HI:
                # Undo _int_key's surrogate-skip shift to recover the raw digit.
                cp -= _SURROGATE_WIDTH
            acc += cp if cp < _KEY_RADIX else _KEY_RADIX - 1
    return acc


def _int_key(value: int) -> str:
    """Inverse of :func:`_key_int` for a midpoint integer -> bound string.

    Produces the lexically-smallest string whose ``_key_int`` is ``value``,
    suitable as a half-open boundary. Trailing zero code points are dropped so
    the boundary stays a clean prefix; this never collides two distinct
    midpoints because the radix digits are recovered exactly.
    """
    if value >= _KEY_RADIX ** _KEY_CHARS:
        return FULL_HI
    digits: List[int] = []
    for _ in range(_KEY_CHARS):
        digits.append(value % _KEY_RADIX)
        value //= _KEY_RADIX
    digits.reverse()
    # Drop trailing zero code points so the boundary is a minimal prefix.
    while digits and digits[-1] == 0:
        digits.pop()
    # Skip the UTF-16 surrogate block so no boundary contains an unencodable
    # lone surrogate (see _SURROGATE_LO); _key_int reverses this exactly.
    return "".join(chr(d if d < _SURROGATE_LO else d + _SURROGATE_WIDTH) for d in digits)


# ---------------------------------------------------------------------------
# Frame codec
# ---------------------------------------------------------------------------

def _check_bounds(lo, hi) -> Tuple[str, str]:
    if not isinstance(lo, str) or not isinstance(hi, str):
        raise ReconcileError("range bounds must be str")
    if not (lo < hi):
        raise ReconcileError("range bounds must satisfy lo < hi")
    return lo, hi


def build_probe_frame(lo: str, hi: str, count: int, fingerprint: int, depth: int) -> bytes:
    """Build one length-prefixed ``reconcile-probe`` frame.

    Carries the range bounds, the integer ``(count, fingerprint)`` summary, and
    the integer recursion ``depth`` (so the responder enforces the same depth
    ceiling). Fixed, tiny size regardless of how many CIDs the range holds.
    """
    _check_bounds(lo, hi)
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ReconcileError("count must be a non-negative int")
    if not isinstance(fingerprint, int) or isinstance(fingerprint, bool) or fingerprint < 0:
        raise ReconcileError("fingerprint must be a non-negative int")
    if fingerprint >= (1 << (8 * FINGERPRINT_BYTES)):
        raise ReconcileError("fingerprint exceeds 256 bits")
    if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
        raise ReconcileError("depth must be a non-negative int")
    return wire.write_frame_bytes(
        {
            "kind": RECONCILE_PROBE,
            "lo": lo,
            "hi": hi,
            "count": count,
            "fp": fingerprint.to_bytes(FINGERPRINT_BYTES, "big"),
            "depth": depth,
        }
    )


def parse_probe_frame(frame: bytes) -> Tuple[str, str, int, int, int]:
    """Parse a ``reconcile-probe`` frame -> ``(lo, hi, count, fingerprint, depth)``."""
    return _probe_fields(wire.read_frame_bytes(frame))


def _probe_fields(msg: dict) -> Tuple[str, str, int, int, int]:
    """The fields of an already decoded ``reconcile-probe`` message (checked as the frame is)."""
    if msg.get("kind") != RECONCILE_PROBE:
        raise ReconcileError("not a reconcile-probe frame")
    lo, hi = _check_bounds(msg.get("lo"), msg.get("hi"))
    count = msg.get("count")
    fp_bytes = msg.get("fp")
    depth = msg.get("depth")
    for name, val in (("count", count), ("depth", depth)):
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise ReconcileError(f"{name} must be a non-negative int")
    if not isinstance(fp_bytes, bytes) or len(fp_bytes) != FINGERPRINT_BYTES:
        raise ReconcileError(f"fp must be {FINGERPRINT_BYTES} bytes")
    fp = int.from_bytes(fp_bytes, "big")
    return lo, hi, count, fp, depth


def _check_leaf_cids(cids: Iterable[str]) -> List[str]:
    out: List[str] = []
    for cid in cids:
        if not isinstance(cid, str):
            raise ReconcileError("cid must be str")
        if not cid:
            raise ReconcileError("cid must be non-empty")
        out.append(cid)
    if len(out) > MAX_LEAF_CIDS:
        raise ReconcileError(f"too many cids in one leaf: {len(out)} > {MAX_LEAF_CIDS}")
    return out


def build_leaf_frame(lo: str, hi: str, cids: Iterable[str]) -> bytes:
    """Build one length-prefixed ``reconcile-leaf`` frame.

    Carries the raw, lexically-sorted CID list for a small leaf range so the
    other peer can take the set difference directly. Only CIDs travel — never a
    record body — so byte-identity of any signed record is untouched.
    """
    _check_bounds(lo, hi)
    return wire.write_frame_bytes(
        {"kind": RECONCILE_LEAF, "lo": lo, "hi": hi, "cids": _check_leaf_cids(cids)}
    )


def parse_leaf_frame(frame: bytes) -> Tuple[str, str, List[str]]:
    """Parse a ``reconcile-leaf`` frame -> ``(lo, hi, cids)``."""
    return _leaf_fields(wire.read_frame_bytes(frame))


def _leaf_fields(msg: dict) -> Tuple[str, str, List[str]]:
    """The fields of an already decoded ``reconcile-leaf`` message (checked as the frame is)."""
    if msg.get("kind") != RECONCILE_LEAF:
        raise ReconcileError("not a reconcile-leaf frame")
    lo, hi = _check_bounds(msg.get("lo"), msg.get("hi"))
    cids = msg.get("cids")
    if not isinstance(cids, list):
        raise ReconcileError("leaf cids must be a list")
    return lo, hi, _check_leaf_cids(cids)


# ---------------------------------------------------------------------------
# Reconciler — the range-bisection state machine
# ---------------------------------------------------------------------------

@dataclass
class _RangeState:
    """Bookkeeping for one in-flight range probe (no clock, no randomness)."""

    lo: str
    hi: str
    depth: int


class Reconciler:
    """Drives recursive range-bisection reconciliation for one node.

    The reconciler holds the node's **own** sorted, de-duplicated CID set and a
    record of which range probes are in flight. It is symmetric: both peers run
    one. The protocol is initiator-driven for clarity — the *initiator* opens by
    probing the full keyspace; the *responder* answers each probe by either
    pruning (summaries match), bisecting (mismatch, range still large), or
    turning the range into a leaf exchange (mismatch, range small). Missing CIDs
    the responder learns about are surfaced via :attr:`missing` for handoff to
    the inventory ``getdata`` path.

    Socket-free: :meth:`open` returns the initial probe frame(s); every inbound
    frame goes to :meth:`on_frame`, which returns the reply frame(s). The loop
    ends when neither side produces a reply. Determinism is total: replaying the
    same two CID sets always yields the identical frame sequence and the
    identical learned difference.
    """

    def __init__(
        self,
        cids: Iterable[str],
        *,
        fanout: int = FANOUT,
        leaf_max: int = LEAF_MAX,
        max_depth: int = MAX_DEPTH,
    ) -> None:
        if fanout < 2:
            raise ReconcileError("fanout must be >= 2")
        if leaf_max < 1:
            raise ReconcileError("leaf_max must be >= 1")
        if max_depth < 1:
            raise ReconcileError("max_depth must be >= 1")
        # De-duplicate and lexically sort once; all range work bisects this.
        deduped = set()
        for c in cids:
            if not isinstance(c, str):
                raise ReconcileError("cid must be str")
            if not c:
                raise ReconcileError("cid must be non-empty")
            deduped.add(c)
        self._sorted: List[str] = sorted(deduped)
        self._have: set = deduped
        # Built on first use (see ``_summary``); a session that only answers leaf frames never
        # needs it.
        self._prefix: List[int] | None = None
        self._fanout = fanout
        self._leaf_max = leaf_max
        self._max_depth = max_depth
        # CIDs this node lacks but the peer holds — the reconciliation output.
        self.missing: set = set()
        # Ranges for which we have already emitted a leaf (opening or reply). A
        # leaf exchange is exactly one round-trip: a peer that has already sent a
        # leaf for a range must not answer again, or two peers each holding an
        # extra in the same leaf would ping-pong forever. Keyed on (lo, hi) bounds.
        self._answered_leaves: set = set()

    # -- summaries --------------------------------------------------------

    def _summary(self, lo: str, hi: str) -> Tuple[int, int]:
        """``(count, fingerprint)`` of ``[lo, hi)``, equal to ``range_summary`` on the sorted list.

        ``_prefix[i]`` is the fingerprint of ``_sorted[:i]``. XOR is its own inverse, so the
        fingerprint of a range is ``_prefix[right] ^ _prefix[left]``, found by two bisections:
        every CID is hashed once, when the table is built, and not again at every probe and
        every level of the bisection that covers it (about 70 bytes per CID while the
        reconciler lives).
        """
        prefix = self._prefix
        if prefix is None:
            prefix = [0]
            acc = 0
            for c in self._sorted:
                acc ^= int.from_bytes(hashlib.sha256(c.encode("utf-8")).digest(), "big")
                prefix.append(acc)
            self._prefix = prefix
        left = bisect.bisect_left(self._sorted, lo)
        right = max(left, bisect.bisect_left(self._sorted, hi))
        return right - left, prefix[right] ^ prefix[left]

    def _range_cids(self, lo: str, hi: str) -> List[str]:
        return _slice_range(self._sorted, lo, hi)

    # -- initiator open ---------------------------------------------------

    def open(self) -> List[bytes]:
        """Open reconciliation by probing the full CID keyspace.

        Returns a single ``reconcile-probe`` frame summarizing this node's whole
        inventory. The peer answers via :meth:`on_frame`.
        """
        count, fp = self._summary(FULL_LO, FULL_HI)
        return [build_probe_frame(FULL_LO, FULL_HI, count, fp, 0)]

    # -- inbound frame dispatch ------------------------------------------

    def on_frame(self, frame: bytes) -> List[bytes]:
        """Handle one inbound reconcile frame; return reply frame(s).

        Dispatches on frame kind. A probe whose summary matches ours prunes the
        range (no reply). A mismatch bisects (probe replies) or, once small
        enough or at the depth ceiling, turns into a leaf exchange. A leaf frame
        lets us learn exactly which CIDs we lack and reply with the CIDs the peer
        lacks. Returns ``[]`` when the range is fully reconciled — the loop's
        natural termination.
        """
        msg = wire.read_frame_bytes(frame)  # decoded once; the handlers read fields from it
        kind = msg.get("kind")
        if kind == RECONCILE_PROBE:
            return self._on_probe(msg)
        if kind == RECONCILE_LEAF:
            return self._on_leaf(msg)
        raise ReconcileError(f"unknown reconcile frame kind: {kind!r}")

    def _on_probe(self, msg: dict) -> List[bytes]:
        lo, hi, their_count, their_fp, depth = _probe_fields(msg)
        my_count, my_fp = self._summary(lo, hi)
        if my_count == their_count and my_fp == their_fp:
            # Identical range on both sides: prune, nothing to exchange.
            return []
        my_cids = self._range_cids(lo, hi)
        # Leaf when either side's population is small, or we hit the depth/keyspace
        # ceiling — bounds the CID count any single frame carries.
        children = self._children(lo, hi, my_cids)
        unsplittable = len(children) == 1 and children[0] == (lo, hi)
        forced = depth >= self._max_depth or unsplittable
        # The "small enough to stop bisecting" shortcut is keyed on LEAF_MAX, but a
        # leaf is a *two-sided* exchange: our leaf carries ``my_cids`` and provokes a
        # reply leaf carrying up to ``their_count`` of the peer's CIDs. Taking the
        # shortcut while EITHER side exceeds ``MAX_LEAF_CIDS`` would build (or force
        # the peer to build) a frame over the hard cap and raise ``ReconcileError``.
        # The common bootstrap case triggers it: a fresh peer (``their_count`` tiny)
        # meeting an established node holding a huge range — ``their_count <= leaf_max``
        # would leaf the full keyspace and the big side must then dump its whole
        # inventory in one frame. So only take the shortcut when both payloads fit;
        # otherwise keep bisecting until each leaf is bounded. (``forced`` ranges are
        # at the depth/keyspace floor where bisection can no longer shrink the count,
        # so they leaf regardless — unreachable for real CIDs, which never pack
        # MAX_LEAF_CIDS into one minimal sub-range.)
        small_enough = len(my_cids) <= self._leaf_max or their_count <= self._leaf_max
        both_fit = len(my_cids) <= MAX_LEAF_CIDS and their_count <= MAX_LEAF_CIDS
        if forced or (small_enough and both_fit):
            # Send our raw CIDs for this range; the peer diffs and replies with
            # what we lack as its own leaf. Its reply teaches us everything we
            # lack here, so we will not answer it (early exit, #71): without this
            # mark, a leaf with extras on both sides took a third, redundant frame.
            self._answered_leaves.add((lo, hi))
            return [build_leaf_frame(lo, hi, my_cids)]
        # Mismatch with room to bisect: probe each child sub-range.
        out: List[bytes] = []
        for clo, chi in children:
            ccount, cfp = self._summary(clo, chi)
            out.append(build_probe_frame(clo, chi, ccount, cfp, depth + 1))
        return out

    def _children(self, lo: str, hi: str, my_cids: List[str]) -> List[Tuple[str, str]]:
        """Child sub-ranges of a mismatched ``[lo, hi)``, cut at our own CIDs.

        Adaptive fanout (#71): ``k = ceil(len(my_cids) / leaf_max)`` children,
        clamped to ``[2, fanout]``, so a range a few leaves wide is not split
        into near-empty children. The cuts are our CIDs at the ``i/k``
        quantiles, so every child holds about ``len(my_cids) / k`` of ours and
        none is empty on our side; depth is ``~log_k(count / leaf_max)``
        whatever the CID alphabet or shared prefix. The bounds travel in each
        child probe, so the peer needs no agreement on how they were chosen.
        With fewer than two CIDs of ours to cut at, fall back to the keyspace
        :func:`split_range`. Pure function of the sorted list: deterministic.
        """
        m = len(my_cids)
        if m < 2:
            return split_range(lo, hi, self._fanout)
        k = max(2, min(self._fanout, -(-m // self._leaf_max)))
        # (m * i) // k is strictly increasing for 1 <= i < k because k <= m, and
        # >= 1, so lo <= my_cids[0] < cut_1 < ... < cut_{k-1} <= my_cids[-1] < hi.
        bounds = [lo] + [my_cids[(m * i) // k] for i in range(1, k)] + [hi]
        return [(bounds[i], bounds[i + 1]) for i in range(k)]

    def _on_leaf(self, msg: dict) -> List[bytes]:
        lo, hi, their_cids = _leaf_fields(msg)
        their_set = set(their_cids)
        # CIDs the peer has in this range that we lack -> we must getdata them.
        for cid in their_cids:
            if cid not in self._have:
                self.missing.add(cid)
        # CIDs we have in this range that the peer lacks -> reply so the peer can
        # learn its own missing set. The reply is sent at most once per range: a
        # leaf exchange is a single round-trip, so once we have answered a leaf
        # for this range we stay silent (otherwise two peers each holding an
        # extra in the same leaf would ping-pong forever). We also stay silent
        # when we have no extras the peer lacks — that already terminates.
        key = (lo, hi)
        if key in self._answered_leaves:
            return []
        my_cids = self._range_cids(lo, hi)
        peer_lacks = [c for c in my_cids if c not in their_set]
        if not peer_lacks:
            return []
        self._answered_leaves.add(key)
        return [build_leaf_frame(lo, hi, my_cids)]


# ---------------------------------------------------------------------------
# ReconcileSession — carrier-oriented session lifecycle around a Reconciler
# ---------------------------------------------------------------------------

class ReconcileSession:
    """A carrier-oriented session lifecycle wrapper around one :class:`Reconciler`.

    :class:`Reconciler` is the pure range-bisection state machine: feed it a
    frame, get back the reply frame(s). It is symmetric and has no notion of
    "session" — it does not know when the exchange is over. :class:`ReconcileSession`
    adds exactly that lifecycle so the bisection can ride a **one-request /
    one-response** carrier (the live :class:`~knitweb.fabric.node.FabricNode` dial
    model, a pure-push topology where the peer needs no route back to us): each
    carrier round trip carries one *batch* of reconcile frames each way.

      * The **initiator** calls :meth:`open` once to get the first probe batch,
        dials it, feeds the response batch to :meth:`advance` to get the next
        batch, and repeats until :meth:`advance` returns an empty batch — the
        session has converged. :attr:`missing` then holds exactly the CIDs the
        initiator lacks (handed to the inv-getdata path).
      * The **responder** is created fresh per session id, and calls
        :meth:`respond` on each inbound batch to produce its reply batch; its own
        :attr:`missing` accumulates what *it* lacks (which it reconciles back on
        its own next initiation, or via the anti-entropy backstop).

    The session never touches a socket, a clock, or randomness: it is the same
    deterministic state machine as :func:`reconcile_pair`, just sliced into
    carrier-sized batches. ``done`` flips ``True`` once a batch produces no reply,
    so a driver knows to stop dialing.
    """

    def __init__(
        self,
        cids: Iterable[str],
        *,
        fanout: int = FANOUT,
        leaf_max: int = LEAF_MAX,
        max_depth: int = MAX_DEPTH,
        max_rounds: int | None = None,
    ) -> None:
        self._recon = Reconciler(
            cids, fanout=fanout, leaf_max=leaf_max, max_depth=max_depth
        )
        # Defensive round ceiling, mirroring reconcile_pair's bound: the keyspace
        # partition depth times a safety factor. A driver that exceeds it raises
        # rather than dialing forever against a pathological/adversarial peer.
        self._max_rounds = (
            max_rounds
            if max_rounds is not None
            else (max_depth + 2) * (fanout + 2) * 64
        )
        self.rounds = 0
        self.done = False

    @property
    def missing(self) -> set:
        """CIDs this side learned it lacks (for handoff to inv-getdata)."""
        return self._recon.missing

    def open(self) -> List[bytes]:
        """Initiator: the opening probe batch (a full-keyspace probe)."""
        return self._recon.open()

    def advance(self, batch: Iterable[bytes]) -> List[bytes]:
        """Initiator: consume the responder's reply batch, return the next batch.

        Returns ``[]`` (and sets :attr:`done`) once the exchange has converged —
        i.e. the responder's last batch produced no further frames on our side.
        """
        return self._consume(batch)

    def respond(self, batch: Iterable[bytes]) -> List[bytes]:
        """Responder: consume one inbound batch, return our reply batch.

        Symmetric to :meth:`advance`; named separately only for call-site clarity
        on each end of the carrier.
        """
        return self._consume(batch)

    def _consume(self, batch: Iterable[bytes]) -> List[bytes]:
        self.rounds += 1
        if self.rounds > self._max_rounds:
            raise ReconcileError("reconcile session did not converge within bound")
        replies: List[bytes] = []
        for frame in batch:
            replies.extend(self._recon.on_frame(frame))
        if not replies:
            self.done = True
        return replies


# ---------------------------------------------------------------------------
# Test/adoption helper: drive a full reconciliation between two CID sets.
# ---------------------------------------------------------------------------

def reconcile_pair(
    a_cids: Iterable[str],
    b_cids: Iterable[str],
    *,
    fanout: int = FANOUT,
    leaf_max: int = LEAF_MAX,
    max_depth: int = MAX_DEPTH,
) -> Dict[str, object]:
    """Drive a complete socket-free reconciliation between two CID sets.

    ``a`` is the initiator. Returns a dict with:

      * ``a_missing`` / ``b_missing`` — the CID sets each side learned it lacks
        (and would now ``getdata``);
      * ``rounds`` — the integer number of message rounds (frame batches) the
        exchange took, the ~O(diff) cost metric;
      * ``frames`` — total integer frame count exchanged.

    This is the reusable driver a node (or a test) uses to confirm two peers
    converge on their exact symmetric difference. It is pure logic: no socket,
    no clock, no randomness, so it cannot stall and always terminates inside the
    bounded recursion depth.
    """
    a = Reconciler(a_cids, fanout=fanout, leaf_max=leaf_max, max_depth=max_depth)
    b = Reconciler(b_cids, fanout=fanout, leaf_max=leaf_max, max_depth=max_depth)

    # The initiator opens; frames ping-pong until both sides fall silent. We
    # alternate which reconciler receives the current batch.
    pending: List[bytes] = a.open()
    receiver, sender = b, a
    rounds = 0
    frames = 0
    # Bound on total rounds: the keyspace partition depth times a safety factor.
    # Guarantees termination even on a pathological input (defensive).
    max_rounds = (max_depth + 2) * (fanout + 2) * 64
    while pending:
        rounds += 1
        frames += len(pending)
        if rounds > max_rounds:
            raise ReconcileError("reconciliation did not converge within bound")
        replies: List[bytes] = []
        for frame in pending:
            replies.extend(receiver.on_frame(frame))
        pending = replies
        receiver, sender = sender, receiver

    return {
        "a_missing": a.missing,
        "b_missing": b.missing,
        "rounds": rounds,
        "frames": frames,
    }
