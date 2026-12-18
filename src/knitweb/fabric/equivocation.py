"""Equivocation fraud proofs — turn the core P2P attack into an objective, slashable record.

``fabric/feed.py`` calls equivocation — an author signing two *different* histories at the same
position — "the core P2P attack", and can *detect* it (:func:`feed.check_conflict`): two
validly-signed heads from the same feed at the same ``(length, fork)`` but different ``root``.
What was missing is a way to **package that detection as portable evidence**: a canonical,
content-addressed record that *anyone* who observed the two heads can publish, and that *any*
third party can verify from the record alone — without trusting the reporter.

That is what this module adds, mirroring proof-of-stake slashing (Ethereum's double-sign /
surround-vote evidence): an :class:`EquivocationReport` embeds both offending signed heads; its
verification re-checks, from the bytes, that the two heads are genuinely a conflict by the same
key. A valid report names the offending ``feed`` key as **objectively slashable** — the bridge
between feed safety and the staking economics (collateral sizing, ``pouw/collateral.py``):
equivocation now has a provable, third-party-submittable consequence.

Honest authorship is untouched: a legitimate truncate-and-rewrite **bumps the fork counter**
(``feed.Feed.truncate``), so it is *not* a conflict and cannot be reported as equivocation. The
two embedded heads are stored in a canonical order (by root) so the same equivocation yields one
content-addressed report regardless of which head was seen first. No floats, integer/​hex only;
introduces a new ``equivocation-report`` record kind (additive — no existing record changes).

**Checkpoint votes** (:mod:`knitweb.fabric.checkpoint`) get the same treatment. A witness that
signs two ``checkpoint-vote`` records breaking one of the two FFG rules is objectively slashable:

* **double vote** — two different votes for the same target epoch;
* **surround vote** — one vote's source/target span strictly contains the other's
  (``s1 < s2`` and ``t2 < t1``).

A :class:`VoteSlashing` record embeds both signed votes and is verified from its own bytes, like
an :class:`EquivocationReport`. The conditions are Ethereum's ``is_slashable_attestation_data``.

The same record carries a third offence, **double debit**: two ``knit-debit`` attestations
(:mod:`knitweb.ledger.finality`) by one witness for the same ``(from, network, from_nonce)`` that
name different Knits. An honest ``DebitWitness`` attests at most one Knit per sender nonce.

A fourth offence, **false work** (#412), is proven by one signed record and a re-execution: a
``pls-work-attestation`` with verdict ``useful`` (author field ``attester``) whose job, given in
full as ``vote_b["record"]`` (unsigned, ``sig`` empty) with the CID the attestation names,
compiles to a digest other than the attested ``job_digest``. Re-execution lives above this layer,
so :func:`verify_vote_slashing` takes it as ``work_check(job_record, job_digest)``; without one,
false-work evidence does not verify.

A fifth offence, **false attestation**, comes from cooperative verification
(:mod:`knitweb.fabric.coop`): a signed ``records-verified`` batch that names a record envelope
whose author signature does not verify. ``vote_a`` is the batch, ``vote_b`` the envelope
``{record: {author, record}, sig}``; the batch binds the envelope's exact signature, so an honest
verifier cannot be framed with a broken copy of a valid record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from ..core import canonical
from .attest import Attestation
from .feed import FeedHead, check_conflict

__all__ = [
    "EquivocationReport",
    "prove_equivocation",
    "verify_equivocation_report",
    "VOTE_KIND",
    "DOUBLE_VOTE",
    "SURROUND_VOTE",
    "DOUBLE_DEBIT",
    "FALSE_WORK",
    "FALSE_ATTESTATION",
    "debit_slot",
    "prove_false_work",
    "prove_false_units",
    "VoteSlashing",
    "vote_epochs",
    "slashable_offence",
    "prove_vote_slashing",
    "prove_false_attestation",
    "verify_vote_slashing",
]

_HEAD_FIELDS = ("root", "length", "fork", "sig")


def _head_fields(head: FeedHead) -> dict:
    return {"root": head.root, "length": head.length, "fork": head.fork, "sig": head.sig}


def _head_from_fields(feed: str, d: dict) -> FeedHead:
    return FeedHead(feed=feed, root=d["root"], length=d["length"], fork=d["fork"], sig=d["sig"])


@dataclass(frozen=True)
class EquivocationReport:
    """Portable evidence that ``feed`` signed two conflicting histories at one position."""

    feed: str          # the offending author's feed key (compressed secp256k1 pubkey hex)
    head_a: dict       # one signed head's fields {root, length, fork, sig}
    head_b: dict       # the other; head_a/head_b are stored sorted by root (canonical)
    reporter: str      # address that submitted the evidence (may earn a bounty on slash)

    def to_record(self) -> dict:
        record = {
            "kind": "equivocation-report",
            "feed": self.feed,
            "head_a": {k: self.head_a[k] for k in _HEAD_FIELDS},
            "head_b": {k: self.head_b[k] for k in _HEAD_FIELDS},
            "reporter": self.reporter,
        }
        canonical.encode(record)  # fail fast on any non-canonical content
        return record

    @property
    def cid(self) -> str:
        return canonical.cid(self.to_record())

    @property
    def offender(self) -> str:
        """The feed key whose stake is slashable for this equivocation."""
        return self.feed


def prove_equivocation(
    head_a: FeedHead, head_b: FeedHead, reporter: str
) -> Optional[EquivocationReport]:
    """Build a report iff ``(head_a, head_b)`` genuinely prove ``head_a.feed`` equivocated.

    Returns ``None`` when the pair is *not* a conflict — different feeds, an unsigned/forged
    head, a legitimate fork-bumped rewrite, or simply two non-conflicting heads — so an honest
    author can never be reported. The two heads are stored sorted by root for a canonical report.
    """
    if not check_conflict(head_a, head_b):
        return None
    fa, fb = _head_fields(head_a), _head_fields(head_b)
    if fb["root"] < fa["root"]:                 # canonical order: smaller root first
        fa, fb = fb, fa
    return EquivocationReport(feed=head_a.feed, head_a=fa, head_b=fb, reporter=reporter)


def verify_equivocation_report(report: EquivocationReport) -> bool:
    """True iff the report's embedded heads, on their own, prove equivocation by ``report.feed``.

    Trustless: it reconstructs both heads from the record and re-runs :func:`feed.check_conflict`
    (which re-verifies *both signatures* against ``feed``), so a forged or tampered report fails.
    """
    try:
        a = _head_from_fields(report.feed, report.head_a)
        b = _head_from_fields(report.feed, report.head_b)
    except (KeyError, TypeError):
        return False
    return check_conflict(a, b)


# -- checkpoint votes ---------------------------------------------------------------------------

VOTE_KIND = "checkpoint-vote"
DEBIT_KIND = "knit-debit"   # as knitweb.ledger.finality.DEBIT_KIND
DOUBLE_VOTE = "double-vote"
SURROUND_VOTE = "surround-vote"
DOUBLE_DEBIT = "double-debit"
FALSE_WORK = "false-work"   # one signed work attestation that re-execution contradicts (#412)
WORK_KIND = "pls-work-attestation"   # as knitweb.token.mint.WORK_ATTESTATION_KIND
FALSE_ATTESTATION = "false-attestation"   # a record batch vouching for a bad envelope (#423)
_OFFENCES = (DOUBLE_VOTE, SURROUND_VOTE, DOUBLE_DEBIT, FALSE_WORK, FALSE_ATTESTATION)
WorkCheck = Callable[[dict, str], bool]   # (job record, attested digest) -> contradicted
_DEBIT_FIELDS = {"kind", "knit", "from", "network", "from_nonce", "witness"}


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _endpoint(record: dict, key: str) -> Optional[tuple[int, str]]:
    end = record.get(key)
    if not isinstance(end, dict) or set(end) != {"epoch", "cid"}:
        return None
    epoch, cid = end["epoch"], end["cid"]
    if not _is_int(epoch) or epoch < 0 or not isinstance(cid, str) or not cid:
        return None
    return epoch, cid


def vote_epochs(record) -> Optional[tuple[int, int]]:
    """``(source_epoch, target_epoch)`` of a well-formed ``checkpoint-vote`` record, else None.

    Structural only: the signature is checked separately. A vote record is
    ``{kind, network, source: {epoch, cid}, target: {epoch, cid}, witness}``.
    """
    if not isinstance(record, dict) or record.get("kind") != VOTE_KIND:
        return None
    if set(record) != {"kind", "network", "source", "target", "witness"}:
        return None
    if not _is_int(record["network"]) or not isinstance(record["witness"], str):
        return None
    source, target = _endpoint(record, "source"), _endpoint(record, "target")
    if source is None or target is None:
        return None
    return source[0], target[0]


def debit_slot(record) -> Optional[tuple[str, int, int]]:
    """``(from, network, from_nonce)`` of a well-formed ``knit-debit`` record, else None."""
    if not isinstance(record, dict) or record.get("kind") != DEBIT_KIND:
        return None
    if set(record) != _DEBIT_FIELDS:
        return None
    sender, network, nonce = record["from"], record["network"], record["from_nonce"]
    if not isinstance(sender, str) or not _is_int(network) or not _is_int(nonce) or nonce < 0:
        return None
    if not isinstance(record["knit"], str) or not isinstance(record["witness"], str):
        return None
    return sender, network, nonce


def slashable_offence(a: dict, b: dict) -> Optional[str]:
    """The offence two signed witness records prove, or None.

    For two well-formed votes by the same ``witness`` on the same ``network`` that differ in
    content, a shared target epoch is a :data:`DOUBLE_VOTE`, and a span that strictly contains
    the other is a :data:`SURROUND_VOTE`. Two ``knit-debit`` records by the same ``witness`` for
    the same ``(from, network, from_nonce)`` naming different Knits are a :data:`DOUBLE_DEBIT`.
    A vote paired with a debit is never an offence. Content is compared through the canonical
    bytes, never through signatures (a re-signed identical record is not an offence).
    """
    sa, sb = debit_slot(a), debit_slot(b)
    if sa is not None and sb is not None:
        same_slot = sa == sb and a["witness"] == b["witness"]
        return DOUBLE_DEBIT if same_slot and a["knit"] != b["knit"] else None
    ea, eb = vote_epochs(a), vote_epochs(b)
    if ea is None or eb is None:
        return None
    if a["witness"] != b["witness"] or a["network"] != b["network"]:
        return None
    if canonical.encode(a) == canonical.encode(b):
        return None
    (sa, ta), (sb, tb) = ea, eb
    if ta == tb:
        return DOUBLE_VOTE
    if (sa < sb and tb < ta) or (sb < sa and ta < tb):
        return SURROUND_VOTE
    return None


@dataclass(frozen=True)
class VoteSlashing:
    """Portable evidence that the witness ``author_pub`` signed two slashable records.

    The records are two checkpoint votes, or two ``knit-debit`` attestations; ``offence`` says
    which rule they break.
    """

    author_pub: str    # the offending witness key (compressed secp256k1 pubkey hex)
    offence: str       # DOUBLE_VOTE, SURROUND_VOTE, DOUBLE_DEBIT, FALSE_WORK or FALSE_ATTESTATION
    vote_a: dict       # {"record", "sig"}; vote_a/vote_b are sorted by record CID (canonical)
    vote_b: dict
    reporter: str      # who submitted the evidence

    def to_record(self) -> dict:
        record = {
            "kind": "vote-slashing",
            "offence": self.offence,
            "author_pub": self.author_pub,
            "vote_a": {"record": self.vote_a["record"], "sig": self.vote_a["sig"]},
            "vote_b": {"record": self.vote_b["record"], "sig": self.vote_b["sig"]},
            "reporter": self.reporter,
        }
        canonical.encode(record)  # fail fast on any non-canonical content
        return record

    @property
    def cid(self) -> str:
        return canonical.cid(self.to_record())

    @property
    def offender(self) -> str:
        """The witness key that is slashable for these two votes."""
        return self.author_pub

    @property
    def network(self) -> Optional[int]:
        """The web the records belong to; ``None`` for false work (not bound to one web)."""
        return self.vote_a["record"].get("network")


def prove_vote_slashing(
    vote_a: Attestation, vote_b: Attestation, reporter: str
) -> Optional[VoteSlashing]:
    """Build evidence iff the two signed records prove a double/surround vote or a double debit.

    Returns ``None`` for records by different keys, an unsigned or forged record, identical
    content, or a pair that breaks no rule, so a witness that follows the rules can never be
    reported. The votes are stored sorted by record CID, so one pair yields one record.
    """
    if vote_a.author_pub != vote_b.author_pub:
        return None
    # Any envelope with record/author_pub/sig (a ledger DebitAttestation too) is checked the
    # same way, with author field ``witness``.
    vote_a = Attestation(vote_a.record, vote_a.author_pub, vote_a.sig)
    vote_b = Attestation(vote_b.record, vote_b.author_pub, vote_b.sig)
    offence = slashable_offence(vote_a.record, vote_b.record)   # cheap check first
    if offence is None:
        return None
    if not (vote_a.verify(author_field="witness") and vote_b.verify(author_field="witness")):
        return None
    a = {"record": vote_a.record, "sig": vote_a.sig}
    b = {"record": vote_b.record, "sig": vote_b.sig}
    if canonical.cid(b["record"]) < canonical.cid(a["record"]):
        a, b = b, a
    return VoteSlashing(vote_a.author_pub, offence, a, b, reporter)


def _false_work_attestation(record, job_record) -> bool:
    """The attestation shape a false-work offence needs, naming ``job_record`` by CID."""
    return (isinstance(record, dict) and record.get("kind") == WORK_KIND
            and record.get("verdict") == "useful" and isinstance(record.get("job_digest"), str)
            and isinstance(job_record, dict) and record.get("job") == canonical.cid(job_record))


def prove_false_work(
    attestation: Attestation, job_record: dict, reporter: str, *, work_check: WorkCheck
) -> Optional[VoteSlashing]:
    """Build false-work evidence iff ``attestation`` is a signed ``useful`` work attestation for
    ``job_record`` (by CID) and ``work_check`` shows that re-execution contradicts its digest.

    An honest attester, which only attests work that reproduces, can never be reported.
    """
    attestation = Attestation(attestation.record, attestation.author_pub, attestation.sig)
    record = attestation.record
    if not _false_work_attestation(record, job_record):
        return None
    if not attestation.verify(author_field="attester"):
        return None
    if not work_check(job_record, record["job_digest"]):
        return None
    return VoteSlashing(attestation.author_pub, FALSE_WORK,
                        {"record": record, "sig": attestation.sig},
                        {"record": job_record, "sig": ""}, reporter)


def _false_unit(record, unit, author_pub: str, work_check: WorkCheck, beacon) -> bool:
    """True iff ``unit`` (a ``work-unit`` record) proves the work attestation ``record`` false.

    The unit must open the attestation's ``units_root`` and lie in the attester's own sample
    (from the beacon seed of the attestation's epoch; an attestation without a ``sample``
    vouched for every unit). It then proves the attestation false when the root's total is not
    the signed ``units``, or when re-executing that one unit contradicts the leaf (#448).
    """
    from ..pouw.units import UNIT_KIND, open_unit, unit_sample   # deferred: pouw is above fabric

    if not (isinstance(record, dict) and record.get("kind") == WORK_KIND
            and record.get("verdict") == "useful" and isinstance(record.get("units_root"), str)
            and isinstance(unit, dict) and unit.get("kind") == UNIT_KIND):
        return False
    try:
        if record.get("job") != canonical.cid(unit["job"]):
            return False
        n, index = unit["blocks"], unit["index"]
        opened = open_unit(n, index, unit["weight"], unit["digest"], unit["path"])
        if opened is None or opened[0] != record["units_root"]:
            return False
        sample = record.get("sample")
        if sample is not None:
            epoch, size = sample["epoch"], sample["size"]
            seed = beacon(epoch) if beacon is not None else None
            if seed is None or seed.hex() != unit["seed"] or sample.get("blocks") != n:
                return False
            if index not in unit_sample(seed, record["job"], author_pub, record["units_root"],
                                        n, size):
                return False
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    return opened[1] != record.get("units") or bool(work_check(unit, unit["digest"]))


def prove_false_units(
    attestation: Attestation, unit: dict, reporter: str, *, work_check: WorkCheck, beacon=None
) -> Optional[VoteSlashing]:
    """Build ``false-work`` evidence over one unit of a sampled attestation (#448), or None.

    ``unit`` is a :func:`knitweb.pouw.units.unit_record`; ``beacon`` gives the seed of an epoch.
    """
    attestation = Attestation(attestation.record, attestation.author_pub, attestation.sig)
    if not _false_unit(attestation.record, unit, attestation.author_pub, work_check, beacon):
        return None
    if not attestation.verify(author_field="attester"):
        return None
    return VoteSlashing(attestation.author_pub, FALSE_WORK,
                        {"record": attestation.record, "sig": attestation.sig},
                        {"record": unit, "sig": ""}, reporter)


def _attests_bad_envelope(batch_record, envelope) -> bool:
    """True iff the ``records-verified`` batch names ``envelope`` and its signature fails."""
    from .coop import batch_entries, envelope_id, envelope_ok  # deferred: coop imports this module

    entries = batch_entries(batch_record)
    body = envelope.get("record") if isinstance(envelope, dict) else None
    if entries is None or not isinstance(body, dict) or set(body) != {"author", "record"}:
        return False
    author, record, sig = body["author"], body["record"], envelope.get("sig")
    if not isinstance(author, str) or not isinstance(sig, str):
        return False
    try:
        eid = envelope_id(canonical.cid(record), author, sig)
    except (canonical.CanonicalError, TypeError, ValueError):
        return False
    return eid in entries and not envelope_ok(author, record, sig)


def prove_false_attestation(
    batch: Attestation, author: str, record: dict, sig: str, reporter: str
) -> Optional[VoteSlashing]:
    """Evidence iff the signed ``records-verified`` ``batch`` names the envelope
    ``(author, record, sig)`` and that envelope fails the full check; else None."""
    envelope = {"record": {"author": author, "record": record}, "sig": sig}
    batch = Attestation(batch.record, batch.author_pub, batch.sig)
    if not _attests_bad_envelope(batch.record, envelope):
        return None
    if not batch.verify(author_field="witness"):
        return None
    return VoteSlashing(batch.author_pub, FALSE_ATTESTATION,
                        {"record": batch.record, "sig": batch.sig}, envelope, reporter)


def verify_vote_slashing(
    evidence: VoteSlashing, *, work_check: Optional[WorkCheck] = None, beacon=None
) -> bool:
    """True iff the evidence, on its own, proves ``evidence.offence`` by ``evidence.author_pub``.

    Trustless: both signatures are re-checked against the embedded key and the offence is
    recomputed from the two records, so a forged, tampered or mislabelled record fails. False
    work has one signed record; it verifies only with a ``work_check`` that re-executes the
    embedded job. For a false attestation only ``vote_a`` is signed by the key; ``vote_b`` is the
    envelope it vouched for, whose signature must fail. False work over one sampled unit (#448)
    also needs ``beacon`` (``seed(epoch) -> bytes | None``) for a sampled attestation.
    """
    if getattr(evidence, "offence", None) == FALSE_WORK:
        try:
            att = Attestation(evidence.vote_a["record"], evidence.author_pub,
                              evidence.vote_a["sig"])
            job_record = evidence.vote_b["record"]
        except (KeyError, TypeError):
            return False
        if isinstance(job_record, dict) and job_record.get("kind") == "work-unit":
            return (work_check is not None
                    and _false_unit(att.record, job_record, att.author_pub, work_check, beacon)
                    and att.verify(author_field="attester"))
        return (work_check is not None and _false_work_attestation(att.record, job_record)
                and att.verify(author_field="attester")
                and bool(work_check(job_record, att.record["job_digest"])))
    try:
        if evidence.offence not in _OFFENCES:
            return False
        if evidence.offence == FALSE_ATTESTATION:
            a = Attestation(evidence.vote_a["record"], evidence.author_pub, evidence.vote_a["sig"])
            return (_attests_bad_envelope(a.record, evidence.vote_b)
                    and a.verify(author_field="witness"))
        a = Attestation(evidence.vote_a["record"], evidence.author_pub, evidence.vote_a["sig"])
        b = Attestation(evidence.vote_b["record"], evidence.author_pub, evidence.vote_b["sig"])
    except (KeyError, TypeError):
        return False
    if not (a.verify(author_field="witness") and b.verify(author_field="witness")):
        return False
    return slashable_offence(a.record, b.record) == evidence.offence
