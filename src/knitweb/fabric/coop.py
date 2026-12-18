"""Cooperative verification: each node checks its share of records and relies on the others.

Without it every node runs the full check of every record (one ECDSA verify in
``FabricNode._ingest_signed``). Here a node fully checks only

* the records **assigned** to it: rendezvous hashing of the record's CID slot over the keys of
  the known live nodes picks ``r`` verifiers per record, the same on every node with the same
  view; and
* a **spot-check** sample of ``s`` of the other records, drawn with a secret per-node seed, so
  no one can predict which node checks which record.

It signs the assigned records it checked in one ``records-verified`` batch attestation. For the
rest it counts the batches of the record's assigned verifiers. Each record moves through states:

* ``received``: integrity only, the CID was recomputed;
* ``sampled``: ``k`` assigned verifiers attested it, or this node's own check passed. The
  status carries an estimated risk (:func:`undetected_risk`, ``docs/COOPERATIVE_VERIFICATION.md``);
* ``final``: sampled, and the record arrived before an epoch whose checkpoint is finalised;
* ``rejected``: a full check failed, or verified fraud evidence names the record.

A batch that attests a record failing the full check is slashable: it becomes a
``vote-slashing`` record with offence ``false-attestation``
(:func:`~.equivocation.prove_false_attestation`), handed to the finality gadget's evidence path
and its ``on_slash`` hook. Every value that decides anything is an integer; risks are exact
fractions rounded up to parts per million.
"""

from __future__ import annotations

import hashlib
import hmac
import heapq
import os
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from math import ceil, comb
from typing import Callable, Iterable, Optional

from ..core import canonical, crypto
from ..ledger.knit import MAINNET
from .attest import Attestation
from .equivocation import (
    FALSE_ATTESTATION,
    VoteSlashing,
    prove_false_attestation,
    verify_vote_slashing,
)

__all__ = [
    "RECORDS_VERIFIED_KIND",
    "RECEIVED",
    "SAMPLED",
    "FINAL",
    "REJECTED",
    "SLOTS",
    "MAX_BATCH",
    "CoopError",
    "CoopConfig",
    "RecordStatus",
    "UsePolicy",
    "CoopVerifier",
    "Assignment",
    "assignment",
    "slot_of",
    "envelope_id",
    "envelope_ok",
    "batch_entries",
    "undetected_risk",
    "to_ppm",
]

RECORDS_VERIFIED_KIND = "records-verified"
# The domain tag fabric authors sign records under (``fabric.node._RECORD_TAG``; a test pins it).
RECORD_TAG = b"knitweb/fabric-record/v1\x00"
SLOTS = 4096       # CID slots that rendezvous hashing assigns (one hash per record, not per node)
MAX_BATCH = 256    # envelope ids per batch attestation (bounds the size of fraud evidence)
BPS = 10_000
PPM = 1_000_000

RECEIVED, SAMPLED, FINAL, REJECTED = "received", "sampled", "final", "rejected"
_RANK = {REJECTED: 0, RECEIVED: 1, SAMPLED: 2, FINAL: 3}


class CoopError(ValueError):
    """A malformed record, batch or configuration."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# -- what is checked and attested -----------------------------------------------------------------


def envelope_id(cid: str, author: str, sig: str) -> str:
    """The id an attestation names: the record CID bound to its author key and exact signature.

    The record CID alone is not enough. A valid record with someone else's broken signature
    would then frame every honest verifier that attested the valid one.
    """
    return crypto.sha256_hex(f"knitweb-coop-envelope:v1|{cid}|{author}|{sig}".encode())


def envelope_ok(author, record, sig) -> bool:
    """The full check: ``author`` signed ``record``'s fabric bytes (as ``FabricNode`` checks)."""
    if not isinstance(author, str) or not isinstance(record, dict) or not isinstance(sig, str):
        return False
    try:
        message = RECORD_TAG + canonical.encode(record)
    except (canonical.CanonicalError, TypeError, ValueError):
        return False
    return crypto.verify(author, message, sig)


def batch_entries(record) -> Optional[list[str]]:
    """The envelope ids of a well-formed ``records-verified`` record, else None (structure only).

    A batch is ``{kind, network, witness, batch}``: ``batch`` holds 1 to :data:`MAX_BATCH`
    envelope ids, sorted and unique, so one set of ids has one record.
    """
    if not isinstance(record, dict) or record.get("kind") != RECORDS_VERIFIED_KIND:
        return None
    if set(record) != {"kind", "network", "witness", "batch"}:
        return None
    if not _is_int(record["network"]) or not isinstance(record["witness"], str):
        return None
    batch = record["batch"]
    if not isinstance(batch, list) or not 1 <= len(batch) <= MAX_BATCH:
        return None
    if not all(isinstance(e, str) for e in batch):
        return None
    if any(a >= b for a, b in zip(batch, batch[1:])):
        return None
    return batch


# -- who verifies what ----------------------------------------------------------------------------


def slot_of(cid: str) -> int:
    """The slot of a record CID: one SHA-256, uniform over :data:`SLOTS`."""
    digest = hashlib.sha256(b"knitweb-coop-slot:v1|" + cid.encode()).digest()
    return int.from_bytes(digest[:8], "big") % SLOTS


class Assignment:
    """Rendezvous hashing over CID slots: the ``r`` keys that score highest for a slot verify it.

    Every node with the same set of live keys computes the same verifiers, so anyone can check
    that an attester was assigned. Ranking all keys per record would cost one hash per key; per
    slot it is done once per change of the live set and cached. A key that joins or leaves moves
    only the slots it enters or leaves.
    """

    def __init__(self, peers: Iterable[str], r: int) -> None:
        self.peers = frozenset(peers)
        self.r = min(r, len(self.peers))
        self._slots: dict[int, frozenset[str]] = {}

    def of_slot(self, slot: int) -> frozenset[str]:
        got = self._slots.get(slot)
        if got is None:
            tag = b"knitweb-coop-assign:v1|%d|" % slot
            got = frozenset(heapq.nlargest(
                self.r, self.peers, key=lambda key: hashlib.sha256(tag + key.encode()).digest()
            ))
            self._slots[slot] = got
        return got

    def __call__(self, cid: str) -> frozenset[str]:
        """The keys assigned to verify the record with this CID."""
        return self.of_slot(slot_of(cid))

    def without(self, keys: Iterable[str]) -> "Assignment":
        """The assignment over the live set minus ``keys``, keeping every cached slot none of
        them was assigned to (those slots cannot change)."""
        gone = frozenset(keys)
        out = Assignment(self.peers - gone, self.r)
        out._slots = {slot: got for slot, got in self._slots.items() if not got & gone}
        return out


@lru_cache(maxsize=16)
def assignment(peers: frozenset, r: int) -> Assignment:
    """A shared :class:`Assignment` per (live set, r), so nodes in one process share the cache."""
    return Assignment(peers, r)


# -- risk -----------------------------------------------------------------------------------------


def to_ppm(p: Fraction) -> int:
    """A probability in parts per million, rounded up (never understates a risk)."""
    return min(PPM, ceil(p * PPM))


def undetected_risk(
    n: int, byzantine_bps: int, r: int, spot_bps: int, *, grinding: bool = False
) -> Fraction:
    """Probability that a bad record is still undetected when its fraud window closes.

    ``n`` live nodes, ``B = ⌊n·f⌋`` of them byzantine, ``H = n − B`` honest. Honest nodes never
    attest a bad record and spot-check each record they are not assigned with probability ``s``.
    A bad record is missed only if all ``r`` assigned verifiers are byzantine and no honest node
    spot-checks it:

    * records placed at random: ``C(B, r) / C(n, r) · (1 − s)^H``;
    * an author who grinds the record until its slot lands on byzantine verifiers only:
      ``(1 − s)^H`` (zero when ``B < r``: some assigned verifier is always honest).
    """
    if not all(_is_int(v) for v in (n, byzantine_bps, r, spot_bps)) or n < 1 or r < 1:
        raise CoopError("n, r, f and s must be integers, n and r at least 1")
    b, r = n * byzantine_bps // BPS, min(r, n)
    miss = (1 - Fraction(spot_bps, BPS)) ** (n - b)
    if grinding:
        return miss if b >= r else Fraction(0)
    return Fraction(comb(b, r), comb(n, r)) * miss


# -- configuration, status, policy ----------------------------------------------------------------


@dataclass(frozen=True)
class CoopConfig:
    """``replication`` (r) assigned verifiers per record, ``quorum`` (k) of whose attestations make
    a record ``sampled``; ``spot_bps`` (s) the spot-check rate in basis points;
    ``byzantine_bps`` (f) the byzantine fraction the risk estimate assumes."""

    replication: int = 3
    quorum: int = 2
    spot_bps: int = 500
    byzantine_bps: int = 3000
    batch_max: int = MAX_BATCH
    network: int = MAINNET

    def __post_init__(self) -> None:
        for name in ("replication", "quorum", "spot_bps", "byzantine_bps", "batch_max", "network"):
            if not _is_int(getattr(self, name)):
                raise CoopError(f"{name} must be an integer")
        if not 1 <= self.quorum <= self.replication:
            raise CoopError("quorum must be in 1..replication")
        if not 0 <= self.spot_bps <= BPS or not 0 <= self.byzantine_bps < BPS:
            raise CoopError("spot_bps must be in 0..10000 and byzantine_bps in 0..9999")
        if not 1 <= self.batch_max <= MAX_BATCH:
            raise CoopError(f"batch_max must be in 1..{MAX_BATCH}")


@dataclass(frozen=True)
class RecordStatus:
    """``state``, the estimated ``risk_ppm`` that the record is bad and undetected, the number of
    assigned verifiers counted, and whether this node ran the full check itself."""

    state: str
    risk_ppm: int
    attesters: int
    checked: bool

    def to_record(self) -> dict:
        return {"state": self.state, "risk_ppm": self.risk_ppm, "attesters": self.attesters,
                "checked": self.checked}


@dataclass(frozen=True)
class UsePolicy:
    """Opt-in rule for acting on a record before it is final.

    ``final`` is always usable. ``sampled`` is usable for amounts up to ``sampled_limit`` when the
    risk is at most ``max_risk_ppm``. The default accepts nothing before ``final``.
    """

    sampled_limit: int = 0
    max_risk_ppm: int = 0

    def allows(self, status: Optional[RecordStatus], amount: int) -> bool:
        if status is None:
            return False
        if status.state == FINAL:
            return True
        return (status.state == SAMPLED and amount <= self.sampled_limit
                and status.risk_ppm <= self.max_risk_ppm)


# -- the verifier ---------------------------------------------------------------------------------


class _Record:
    __slots__ = ("cid", "slot", "epoch", "checked", "attesters", "envelope")

    def __init__(self, cid: str, epoch: int, envelope: tuple[str, dict, str]) -> None:
        self.cid = cid
        self.slot = slot_of(cid)
        self.epoch = epoch
        self.checked: Optional[bool] = None   # None: not checked here; else the check's verdict
        self.attesters: set[str] = set()      # assigned verifiers whose valid batch names it
        self.envelope: Optional[tuple[str, dict, str]] = envelope   # kept until checked or final


class _Batch:
    __slots__ = ("att", "ok")

    def __init__(self, att: Attestation) -> None:
        self.att = att
        self.ok: Optional[bool] = None        # signature checked lazily, at most once


class CoopVerifier:
    """One node's share of record verification, its record states and its fraud evidence.

    ``peers`` are the keys of the known live nodes (this node's key is added). ``seed`` is the
    secret spot-check seed (default: 32 random bytes; never derive it from public data).
    Evidence goes to ``gadget.add_evidence`` when a finality gadget is given (its ``on_slash``
    hook fires once per key), else to ``on_slash``. ``epoch`` is the current epoch; the caller
    advances it. ``stats`` counts the work: ``cids`` recomputed, ``record_checks`` (full checks),
    ``batch_checks`` (batch signatures), ``evidence_checks`` (two signatures each) and ``signs``.
    """

    def __init__(
        self,
        priv: str,
        peers: Iterable[str],
        config: CoopConfig = CoopConfig(),
        *,
        seed: Optional[bytes] = None,
        gadget=None,
        on_slash: Optional[Callable[[VoteSlashing], None]] = None,
    ) -> None:
        self.priv = priv
        self.pub = crypto.public_from_private(priv)
        self.address = crypto.address(self.pub)
        self.config = config
        self.seed = os.urandom(32) if seed is None else seed
        self.gadget = gadget
        self.on_slash = on_slash
        self.epoch = 0
        self.final_epoch = 0
        self.records: dict[str, _Record] = {}           # envelope id -> its state here
        self.by_cid: dict[str, list[str]] = {}          # record CID -> envelope ids seen
        self.bad: dict[str, tuple[str, dict, str]] = {}  # envelope id -> (author, record, sig)
        self.rejected: set[str] = set()
        self.evidence: dict[str, VoteSlashing] = {}     # offending key -> first evidence
        self.outbox: list[VoteSlashing] = []            # evidence built here, to gossip
        self.stats: Counter = Counter()
        self._pending: list[str] = []                   # checked here, not yet in a batch
        self._claims: dict[str, list[_Batch]] = {}      # envelope id -> batches naming it
        self._seen: set[tuple] = set()                  # batches already taken
        self._by_slot: dict[int, list[str]] = {}        # slot -> envelope ids received in it
        self.set_peers(peers)

    def set_peers(self, peers: Iterable[str]) -> None:
        """Replace the live set (for example when a node goes offline) and reassign."""
        self.peers = frozenset(peers) | {self.pub}
        self._reassign()

    def _reassign(self) -> None:
        """Assign over the live keys without evidence against them. A record that is not sampled
        yet and now falls to this node is checked here, so slashed or departed verifiers leave
        no record behind; rendezvous hashing moves only the slots of the keys that changed."""
        live = self.peers - frozenset(self.evidence)
        old = getattr(self, "assign", None)
        if old is not None and live < old.peers:
            gone = old.peers - live
            self.assign = old.without(gone)
            slots = [slot for slot, got in old._slots.items() if got & gone]
        else:
            self.assign = assignment(live, self.config.replication)
            slots = list(self._by_slot)
        for eid in [eid for slot in slots for eid in self._by_slot.get(slot, ())]:
            rec = self.records[eid]
            if rec.checked is not None or eid in self.rejected:
                continue
            if self._live(rec) >= self.config.quorum:
                continue
            if self.pub in self.assign.of_slot(rec.slot) and rec.envelope is not None:
                self._check(eid, rec, *rec.envelope)
            else:
                self._absorb(eid, rec)

    # -- records ----------------------------------------------------------------------------

    def receive(self, author: str, record: dict, sig: str, *, cid: Optional[str] = None,
                force: bool = False) -> RecordStatus:
        """Take one record envelope: recompute its CID, and check it fully if it is this node's
        share (assigned or spot-checked) or ``force`` is set. Raises :class:`CoopError` when the
        record does not encode or does not hash to ``cid``."""
        try:
            computed = canonical.cid(record)
        except (canonical.CanonicalError, TypeError, ValueError) as exc:
            raise CoopError(f"record does not encode: {exc}") from None
        self.stats["cids"] += 1
        if cid is not None and cid != computed:
            raise CoopError("record does not hash to its CID")
        eid = envelope_id(computed, author, sig)
        rec = self.records.get(eid)
        if rec is None:
            rec = self.records[eid] = _Record(computed, self.epoch, (author, record, sig))
            self.by_cid.setdefault(computed, []).append(eid)
            self._by_slot.setdefault(rec.slot, []).append(eid)
            force = force or self.pub in self.assign.of_slot(rec.slot) or self._spot(eid)
        if force and rec.checked is None:
            self._check(eid, rec, author, record, sig)
        elif rec.checked is None:
            self._absorb(eid, rec)
        return self._status(eid)

    def _spot(self, eid: str) -> bool:
        if self.config.spot_bps == 0:
            return False
        digest = hmac.new(self.seed, eid.encode(), hashlib.sha256).digest()
        return int.from_bytes(digest[:8], "big") % BPS < self.config.spot_bps

    def _check(self, eid: str, rec: _Record, author: str, record: dict, sig: str) -> None:
        self.stats["record_checks"] += 1
        rec.checked = envelope_ok(author, record, sig)
        rec.envelope = None
        if rec.checked:
            # Only assigned checks are attested: nobody counts a spot check, so publishing it
            # would only make every node check more batch signatures.
            if self.pub in self.assign.of_slot(rec.slot):
                self._pending.append(eid)
            return
        self.rejected.add(eid)
        self.bad[eid] = (author, record, sig)
        self._convict(eid)

    def flush(self) -> list[Attestation]:
        """Sign the assigned records checked here since the last flush, ``batch_max`` per batch."""
        entries = sorted(set(self._pending))
        self._pending = []
        out = []
        for i in range(0, len(entries), self.config.batch_max):
            record = {
                "kind": RECORDS_VERIFIED_KIND,
                "network": self.config.network,
                "witness": self.address,
                "batch": entries[i:i + self.config.batch_max],
            }
            self.stats["signs"] += 1
            out.append(Attestation(record, self.pub, crypto.sign(self.priv, canonical.encode(record))))
        return out

    # -- attestations -----------------------------------------------------------------------

    def add_attestation(self, att: Attestation) -> str:
        """Keep a peer's batch. Returns ``"kept"``, ``"duplicate"``, ``"own"`` or ``"slashable"``
        (it names a record this node found bad; the evidence is in :attr:`evidence`).

        The batch signature is checked only when the batch is needed: to count an assigned
        verifier for a record that is not yet sampled here, or to build evidence.
        Raises :class:`CoopError` for a malformed batch, another web or an unknown key.
        """
        entries = batch_entries(att.record)
        if entries is None:
            raise CoopError("not a records-verified batch")
        if att.record["network"] != self.config.network:
            raise CoopError("batch is for another web")
        if att.author_pub == self.pub:
            return "own"
        if att.author_pub not in self.peers:
            raise CoopError("batch is not from a known live node")
        key = (att.author_pub, att.sig, att.record["witness"], tuple(entries))
        if key in self._seen:
            return "duplicate"
        self._seen.add(key)
        batch = _Batch(att)
        status = "kept"
        for eid in entries:
            self._claims.setdefault(eid, []).append(batch)
            if eid in self.bad:
                if self._convict(eid):
                    status = "slashable"
            else:
                rec = self.records.get(eid)
                if rec is not None and rec.checked is None:
                    self._absorb(eid, rec)
        return status

    def _valid(self, batch: _Batch) -> bool:
        if batch.ok is None:
            self.stats["batch_checks"] += 1
            batch.ok = batch.att.verify(author_field="witness")
        return batch.ok

    def _live(self, rec: _Record) -> int:
        if not self.evidence:
            return len(rec.attesters)
        return sum(1 for key in rec.attesters if key not in self.evidence)

    def _absorb(self, eid: str, rec: _Record) -> None:
        """Count assigned verifiers' batches for ``eid`` until ``quorum`` of them are valid."""
        if eid in self.rejected or self._live(rec) >= self.config.quorum:
            return
        assigned = self.assign.of_slot(rec.slot)
        for batch in self._claims.get(eid, ()):
            key = batch.att.author_pub
            if key in rec.attesters or key in self.evidence or key not in assigned:
                continue
            if self._valid(batch):
                rec.attesters.add(key)
                if self._live(rec) >= self.config.quorum:
                    return

    # -- fraud evidence ---------------------------------------------------------------------

    def _convict(self, eid: str) -> bool:
        """Build evidence against every batch naming the bad envelope ``eid``. True if any."""
        author, record, sig = self.bad[eid]
        found = False
        for batch in self._claims.get(eid, ()):
            if batch.att.author_pub in self.evidence:
                continue
            self.stats["evidence_checks"] += 1
            evidence = prove_false_attestation(batch.att, author, record, sig, self.address)
            if evidence is not None:
                self._slash(evidence, gossip=True)
                found = True
        return found

    def add_evidence(self, evidence: VoteSlashing) -> bool:
        """Accept gossiped ``false-attestation`` evidence: reject its record and slash its key.

        True iff it verifies from its own bytes, for this web and a known live key.
        """
        if evidence.offence != FALSE_ATTESTATION or evidence.author_pub not in self.peers:
            return False
        body, sig = evidence.vote_b.get("record"), evidence.vote_b.get("sig")
        try:
            eid = envelope_id(canonical.cid(body["record"]), body["author"], sig)
        except (canonical.CanonicalError, KeyError, TypeError, ValueError):
            return False
        if eid in self.rejected and evidence.author_pub in self.evidence:
            return True    # nothing new: the record is rejected and the key slashed here
        self.stats["evidence_checks"] += 1
        if not verify_vote_slashing(evidence) or evidence.network != self.config.network:
            return False
        self.rejected.add(eid)
        self._slash(evidence, gossip=False)
        return True

    def _slash(self, evidence: VoteSlashing, *, gossip: bool) -> None:
        key = evidence.author_pub
        if key in self.evidence:
            return
        self.evidence[key] = evidence
        if gossip:
            self.outbox.append(evidence)
        if self.gadget is not None:
            self.gadget.add_evidence(evidence, verifiers=self.peers)
        elif self.on_slash is not None:
            self.on_slash(evidence)
        self._reassign()   # the key no longer counts and no longer verifies

    # -- states -----------------------------------------------------------------------------

    def finalise(self, epoch: int) -> None:
        """A checkpoint at ``epoch`` is finalised: sampled records from earlier epochs are final.

        A record from an earlier epoch that is still not sampled (its verifiers were silent or
        slashed) is checked here now, so it ends ``final`` or ``rejected``: the node does the work
        itself only where the others did not. Batches naming records this node never received
        are dropped (bounded memory).
        """
        self.final_epoch = max(self.final_epoch, epoch)
        for eid in [e for e in self._claims if e not in self.records]:
            del self._claims[eid]
        for eid, rec in self.records.items():
            if rec.envelope is None or rec.epoch >= self._final_epoch():
                continue
            if rec.checked is None and eid not in self.rejected and self._live(rec) < self.config.quorum:
                self._check(eid, rec, *rec.envelope)
            rec.envelope = None

    def _final_epoch(self) -> int:
        if self.gadget is not None:
            return max(self.final_epoch, self.gadget.last_finalised.epoch)
        return self.final_epoch

    def _status(self, eid: str) -> RecordStatus:
        rec = self.records[eid]
        checked = rec.checked is not None
        if eid in self.rejected:
            return RecordStatus(REJECTED, PPM, 0, checked)
        cfg = self.config
        if rec.checked:
            attesters, sampled, risk = 0, True, 0
        else:
            attesters = self._live(rec)
            sampled = attesters >= cfg.quorum
            risk = to_ppm(Fraction(cfg.byzantine_bps, BPS) ** attesters) if attesters else PPM
        if not sampled:
            return RecordStatus(RECEIVED, risk, attesters, checked)
        if rec.epoch < self._final_epoch():
            if not rec.checked:
                risk = to_ppm(undetected_risk(len(self.peers), cfg.byzantine_bps,
                                              cfg.replication, cfg.spot_bps))
            return RecordStatus(FINAL, risk, attesters, checked)
        return RecordStatus(SAMPLED, risk, attesters, checked)

    def status(self, cid: str) -> Optional[RecordStatus]:
        """The best status of the record with this CID over the envelopes received for it, or
        None if it was never received here (a forged copy cannot hide a valid one)."""
        found = [self._status(eid) for eid in self.by_cid.get(cid, ())]
        return max(found, key=lambda st: (_RANK[st.state], -st.risk_ppm), default=None)

    def envelope_status(self, cid: str, author: str, sig: str) -> Optional[RecordStatus]:
        """The status of one envelope of the record (a caller that stores or serves the
        envelope needs this one, not the best over all envelopes), or None if not received."""
        eid = envelope_id(cid, author, sig)
        return self._status(eid) if eid in self.records else None
