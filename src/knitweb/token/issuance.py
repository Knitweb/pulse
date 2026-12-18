"""Release claims — the record that lets a PLS web's witnesses check an issuance (#410, R2).

A reward released by :meth:`~knitweb.token.mint.Treasury.release` exists only in the worker's own
treasury until something outside that node checks it. A **release claim** is the worker-signed
record that carries everything the check needs:

* the issuance record (``Issuance.to_record``, unchanged, so its CID is unchanged);
* the job CID, the consumer's address and the consumer's settlement Knit (the escrow);
* the counted ``pls-work-attestation`` records, each with the metered ``units`` of the job;
* the owner records (``node-profile``, ``node-delegation`` and, in personhood mode, the anchor)
  of the consumer, the worker and the attesters;
* the minter: ``"metered"``, the R1 rule.

A witness checks a claim with :func:`verify_claim`. It re-executes nothing: the k attesters did
that, and a false ``useful`` attestation is ``false-work`` evidence (#426). The witness checks:

1. the worker's signature, and that the claim is for this PLS web;
2. the mint rule: ``amount <= rate * min(escrow, units * unit_price)``
   (:meth:`~knitweb.token.mint.EmissionPolicy.reward` with the web's policy), where ``units`` is
   the value every counted attestation signed;
3. the settlement Knit: the consumer paid ``escrow`` to the worker, signed by both;
4. the owners: each record resolves now, as on the release path;
5. at least ``attestations_required`` distinct owners other than the consumer's and the worker's
   attested ``useful`` (:func:`~knitweb.token.mint.counted_attestations`);
6. with bonds on (``ClaimCheck.bonds``, #439): each of those attesting keys holds a live attester
   bond. The claim carries the bond proofs (``bonds``): each is the signed lock with a quorum of
   the witnesses' debits, so a witness that missed the lock can still check it.

A witness that accepts the claim debits the settlement in its view and credits the mint
(:meth:`~knitweb.ledger.finality.DebitWitness.credit_issuance`), at most once per issuance and
once per job digest across the PLS web. The configured witnesses are the trusted mint
authorities: there is no other minter, and no mint without attested work.

A drawn committee (#411) is not checked here: the pool it is drawn from is the worker's own view.

**A witness that missed a claim** (#447) does not need the claim: the web already credited it.
It fetches the issuance record and the settlement Knit from its peers, with each peer's own
``issuance-credit`` and ``knit-debit`` attestations, and :func:`credit_witnessed` credits it only
when a witness quorum signed both. A quorum holds at least one honest witness that ran the full
check above when the claim was fresh, so the late witness does not repeat checks that depend on
the time (owner records that resolve *now*, bonds that run past the *current* epoch).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from dataclasses import field
from typing import Callable, Collection, Optional

from ..core import crypto
from ..fabric.attest import Attestation, attest
from ..ledger import knitweb as kw
from ..ledger.finality import FinalityPolicy, count_confirmations, count_issuance_confirmations
from ..ledger.knit import Knit
from ..ledger.lock import BondView
from ..p2p.owner import resolve_owner, resolve_person
from ..p2p.wire import (
    WireError,
    attestation_from_record,
    attestation_to_record,
    knit_from_record,
    knit_to_record,
)
from .mint import NATIVE, EmissionPolicy, Issuance, counted_attestations

__all__ = [
    "CLAIM_KIND",
    "METERED",
    "ClaimCheck",
    "ClaimError",
    "VerifiedClaim",
    "claim_record",
    "claim_source",
    "credit_witnessed",
    "sign_claim",
    "verify_claim",
    "witness_claim",
]

CLAIM_KIND = "pls-release-claim"
METERED = "metered"   # the R1 rule: the mint follows the metered units of the job
_FIELDS = {"kind", "network", "minter", "issuance", "worker", "worker_pub", "job", "consumer",
           "units", "settlement", "attestations", "owners"}
_OPTIONAL = {"bonds"}   # bond proofs of the attesters (#439)


def _no_epoch() -> int:
    return 0


class ClaimError(ValueError):
    """A release claim that a witness must not credit."""


@dataclass(frozen=True)
class ClaimCheck:
    """The rules of one PLS web that a witness checks a release claim against.

    They mirror the daemon settings every node of the web shares: ``network``, ``k``
    (``--attestations-required``), ``policy`` (``EmissionPolicy(unit_price=--mint-unit-price)``)
    and, in personhood mode, the scope and the trusted verifiers (#411).

    With ``bonds`` (#439) only attesters with a live bond count toward k. The bond proofs a
    claim carries are checked against ``witnesses`` (the web's witness set) and kept in
    ``bonds``; ``epoch()`` gives the last finalised epoch, after which a bond must run.
    """

    network: int
    attestations_required: int = 1
    policy: EmissionPolicy = EmissionPolicy(unit_price=1)
    personhood_scope: Optional[str] = None
    personhood_verifiers: Collection[str] = ()
    bonds: Optional[BondView] = None
    witnesses: Optional[FinalityPolicy] = None
    epoch: Callable[[], int] = field(default=_no_epoch)

    def __post_init__(self) -> None:
        if self.bonds is not None and self.witnesses is None:
            raise ValueError("checking bonds needs the web's witness set")

    def resolve(self, records, now_ms: int):
        """``(address, owner)`` for one owner record tuple, or ``None``."""
        if not isinstance(records, list) or len(records) not in (2, 3):
            return None
        profile, delegation, *rest = records
        if not isinstance(profile, dict) or not isinstance(delegation, dict):
            return None
        if self.personhood_scope is None:
            return resolve_owner(profile, delegation, now_ms)
        return resolve_person(profile, delegation, rest[0] if rest else None, now_ms,
                              scope=self.personhood_scope, verifiers=self.personhood_verifiers)


@dataclass(frozen=True)
class VerifiedClaim:
    """What a witness credits for a claim that passed :func:`verify_claim`."""

    issuance: str          # issuance CID
    job_digest: str
    worker_pub: str
    amount: int
    settlement: Optional[Knit]
    source: Optional[dict] = None   # kept with the credit, served to peers that missed it


def claim_source(issuance_record: dict, settlement_record: Optional[dict]) -> dict:
    """What a witness keeps with a credit so it can serve it later (#447)."""
    return {"issuance": issuance_record, "settlement": settlement_record}


def claim_record(
    issuance: Issuance,
    *,
    worker_pub: str,
    job_cid: str,
    consumer: str,
    units: int,
    network: int,
    settlement: Optional[Knit],
    attestations,
    owners,
    bonds=None,
) -> dict:
    """The unsigned release claim for ``issuance`` (sign it with :func:`sign_claim`).

    ``bonds`` are the bond proofs of the attesters (:func:`knitweb.ledger.lock.bond_proof`).
    """
    record = {
        "kind": CLAIM_KIND,
        "network": network,
        "minter": METERED,
        "issuance": issuance.to_record(),
        "worker": issuance.worker,
        "worker_pub": worker_pub,
        "job": job_cid,
        "consumer": consumer,
        "units": units,
        "settlement": knit_to_record(settlement) if settlement is not None else None,
        "attestations": [attestation_to_record(a) for a in attestations],
        "owners": [list(r) for r in owners],
    }
    if bonds is not None:
        record["bonds"] = list(bonds)
    return record


def sign_claim(record: dict, worker_priv: str) -> Attestation:
    """Sign a release claim with the worker's key (author field ``worker``)."""
    return attest(record, worker_priv, author_field="worker")


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_claim(claim: Attestation, check: ClaimCheck, now_ms: Optional[int] = None) -> VerifiedClaim:
    """Check a signed release claim against the web's rules; raise :class:`ClaimError` if bad.

    Any malformed input a peer can send raises :class:`ClaimError`, never another error.
    """
    now_ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    try:
        return _verify_claim(claim, check, now_ms)
    except ClaimError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ClaimError(f"malformed claim: {exc}") from None


def _verify_claim(claim: Attestation, check: ClaimCheck, now_ms: int) -> VerifiedClaim:
    rec = claim.record
    if not isinstance(rec, dict) or rec.get("kind") != CLAIM_KIND or not (
            _FIELDS <= set(rec) <= _FIELDS | _OPTIONAL):
        raise ClaimError("not a release claim")
    if rec["network"] != check.network:
        raise ClaimError("the claim is for another PLS web")
    worker_pub = rec["worker_pub"]
    if claim.author_pub != worker_pub or not claim.verify(author_field="worker"):
        raise ClaimError("the claim is not signed by its worker")
    try:
        r = rec["issuance"]
        issuance = Issuance(worker=r["worker"], amount=r["amount"], escrow=r["escrow"],
                            job_digest=r["job_digest"], timestamp=r["timestamp"])
        if issuance.to_record() != r:
            raise ClaimError("malformed issuance record")
        cid = issuance.cid
    except (KeyError, TypeError, ValueError) as exc:
        raise ClaimError(f"malformed issuance record: {exc}") from None
    if issuance.worker != rec["worker"] or crypto.address(worker_pub) != issuance.worker:
        raise ClaimError("the issuance is not for the signing worker")
    if rec["minter"] != METERED:
        raise ClaimError("unknown minter: only the metered rule mints")
    units, amount, escrow = rec["units"], issuance.amount, issuance.escrow
    if not (_int(units) and units >= 0 and _int(amount) and amount > 0 and _int(escrow)):
        raise ClaimError("units, amount and escrow must be integers, amount positive")
    if amount > check.policy.reward(escrow, 0, work_units=units):
        raise ClaimError("the amount exceeds the mint rule for these units and this escrow")

    settlement = _settlement(rec, issuance, worker_pub, check.network)

    owner_of: dict[str, str] = {}
    if not isinstance(rec["owners"], list):
        raise ClaimError("owners must be a list")
    for records in rec["owners"]:
        resolved = check.resolve(records, now_ms)
        if resolved is not None:
            owner_of[resolved[0]] = resolved[1]
    parties = {owner_of.get(rec["consumer"]), owner_of.get(issuance.worker)}
    if not all(parties):
        raise ClaimError("the consumer's or the worker's owner does not resolve")
    if not isinstance(rec["attestations"], list):
        raise ClaimError("attestations must be a list")
    try:
        atts = [attestation_from_record(a) for a in rec["attestations"]]
    except WireError as exc:
        raise ClaimError(f"malformed attestation: {exc}") from None
    bonded, which = None, ""
    if check.bonds is not None:
        proofs = rec.get("bonds") or []
        if not isinstance(proofs, list):
            raise ClaimError("bonds must be a list")
        for proof in proofs:
            check.bonds.add(proof, check.witnesses)   # an invalid proof is ignored
        epoch, bonds = check.epoch(), check.bonds
        bonded, which = (lambda pub: bonds.bonded(pub, epoch)), "bonded "
    owners = counted_attestations(atts, issuance_cid=cid, job_cid=rec["job"],
                                  job_digest=issuance.job_digest, owner_of=owner_of,
                                  excluded=parties, units=units, bonded=bonded)
    if len(owners) < check.attestations_required:
        raise ClaimError(f"{len(owners)} of {check.attestations_required} independent {which}"
                         "owners attested this work with these units")
    return VerifiedClaim(cid, issuance.job_digest, worker_pub, amount, settlement,
                         claim_source(r, rec["settlement"]))


def _settlement(rec: dict, issuance: Issuance, worker_pub: str, network: int) -> Optional[Knit]:
    """The consumer's settlement Knit, checked against the issuance's escrow."""
    if rec["settlement"] is None:
        if issuance.escrow != 0:
            raise ClaimError("an escrowed job needs its settlement knit")
        return None
    try:
        knit = knit_from_record(rec["settlement"])
    except WireError as exc:
        raise ClaimError(f"malformed settlement knit: {exc}") from None
    ok, reason = kw.validate_knit(knit, network)
    if not ok:
        raise ClaimError(f"invalid settlement knit: {reason}")
    if (knit.to_pub != worker_pub or knit.amount != issuance.escrow or knit.symbol != NATIVE
            or crypto.address(knit.from_pub) != rec["consumer"]):
        raise ClaimError("the settlement knit does not pay this escrow from the consumer")
    return knit


def witness_claim(witness, claim: Attestation, check: ClaimCheck, now_ms: Optional[int] = None):
    """Check ``claim`` and credit it in ``witness``'s view; return the ``issuance-credit``.

    ``witness`` is a :class:`~knitweb.ledger.finality.DebitWitness`. Raises :class:`ClaimError`
    for a claim that fails :func:`verify_claim`, and
    :class:`~knitweb.ledger.finality.FinalityError` when the view refuses it (the settlement
    is not covered, or the work was already issued). Persist the view before the returned
    attestation leaves the witness.
    """
    v = verify_claim(claim, check, now_ms)
    return witness.credit_issuance(v.issuance, v.job_digest, v.worker_pub, v.amount,
                                   settlement=v.settlement, source=v.source)


def credit_witnessed(witness, source: dict, credits, debits, policy: FinalityPolicy):
    """Credit an issuance the web already credited, in a witness's view that missed it (#447).

    ``source`` is what a peer kept with its credit (:func:`claim_source`). ``credits`` are the
    peers' ``issuance-credit`` attestations and ``debits`` their ``knit-debit`` attestations of
    the settlement. Both need a quorum of ``policy`` (the witness set in force), and the
    settlement Knit must carry valid signatures and pay the escrow to the issuance's worker.
    Raises :class:`ClaimError` otherwise, and
    :class:`~knitweb.ledger.finality.FinalityError` when the view refuses the settlement (for
    example an earlier nonce of the consumer is missing too). Returns this witness's credit.
    """
    if not isinstance(source, dict) or set(source) != {"issuance", "settlement"}:
        raise ClaimError("not a credit source")
    r = source["issuance"]
    try:
        issuance = Issuance(worker=r["worker"], amount=r["amount"], escrow=r["escrow"],
                            job_digest=r["job_digest"], timestamp=r["timestamp"])
        if issuance.to_record() != r:
            raise ClaimError("malformed issuance record")
        cid = issuance.cid
    except (KeyError, TypeError, ValueError) as exc:
        raise ClaimError(f"malformed issuance record: {exc}") from None
    if not (_int(issuance.amount) and issuance.amount > 0 and _int(issuance.escrow)):
        raise ClaimError("amount and escrow must be integers, amount positive")
    settlement = None
    if source["settlement"] is None:
        if issuance.escrow != 0:
            raise ClaimError("an escrowed job needs its settlement knit")
        to_pub = next((getattr(c, "record", {}).get("to") for c in credits), None)
    else:
        try:
            settlement = knit_from_record(source["settlement"])
        except WireError as exc:
            raise ClaimError(f"malformed settlement knit: {exc}") from None
        ok, reason = kw.validate_knit(settlement, witness.network)
        if not ok:
            raise ClaimError(f"invalid settlement knit: {reason}")
        if settlement.amount != issuance.escrow or settlement.symbol != NATIVE:
            raise ClaimError("the settlement knit does not pay this escrow")
        if count_confirmations(settlement, debits, policy) < policy.required:
            raise ClaimError("no witness quorum attested this settlement")
        to_pub = settlement.to_pub
    if not isinstance(to_pub, str) or crypto.address(to_pub) != issuance.worker:
        raise ClaimError("the credit is not for the issuance's worker")
    if count_issuance_confirmations(cid, to_pub, issuance.amount, witness.network, credits,
                                    policy) < policy.required:
        raise ClaimError("no witness quorum credited this issuance")
    return witness.credit_issuance(cid, issuance.job_digest, to_pub, issuance.amount,
                                   settlement=settlement, source=source)

