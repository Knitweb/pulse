"""Lock and burn — PLS that no single party can spend (#410 R2, the bond of #412 R4).

A **lock** moves PLS out of its owner's spendable balance into a state that nobody owns:

* The owner signs a ``pls-lock`` record ``{owner, amount, purpose, until, from_nonce, network,
  timestamp}``. It consumes the owner's next sender nonce, like a Knit, and the owner's braid
  debits the amount at once (:func:`lock_funds`).
* Each witness of the PLS web debits it in its view (:meth:`LockBook.lock`) and signs the same
  ``knit-debit`` record a Knit gets, with the lock's CID in the ``knit`` field. A lock and a Knit
  signed for one nonce are therefore a double debit, with the evidence that already exists.
* From then on the amount sits in the witnesses' lock books. It is not in anyone's balance, and
  no key can move it.

A lock leaves that state by a rule only:

* **Release.** Once a checkpoint at or after epoch ``until`` is finalised and the owner's key
  has no slashing evidence and is not exposed, a witness credits the amount back in its view
  and signs a ``lock-release`` record (:meth:`LockBook.release`). The owner's braid credits it
  back at a quorum of those (:func:`confirm_release`).
* **Burn on a slash.** :meth:`LockBook.on_slash` is a ``FinalityGadget`` ``on_slash`` hook: the
  offender's locks are burned. For an attester bond the offence is ``false-work`` (#426).
* **Burn on exposure.** Anyone who shows a key's private scalar (``d·G == pub``,
  :func:`exposure_record`) has shown that the key is no longer its owner's alone. The key's locks
  are burned, the witness freezes it (no debit from it is attested any more), and what the view
  holds for it counts as burned (:meth:`LockBook.expose`).

Burned PLS is never credited again. :meth:`LockBook.supply` shows the view's supply: what
entered it (genesis and funded credits), what circulates, what is locked and what is burned.
Every operation here keeps ``genesis + funded = circulating + locked + burned``.

The lock book lives at every witness, and release needs a quorum of them, so the amount is held
by the web's witness set, not by the owner, the worker or any one witness.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Collection, Iterable, Optional

from ..core import canonical, crypto
from . import blob
from .fiber import Fiber
from .finality import DEBIT_KIND, DebitAttestation, DebitWitness, FinalityError
from .knit import MAINNET
from .node import AccountNode

__all__ = [
    "LOCK_KIND",
    "RELEASE_KIND",
    "EXPOSURE_KIND",
    "ATTESTER_BOND",
    "Lock",
    "LockBook",
    "Supply",
    "lock_funds",
    "release_id",
    "release_record",
    "count_release_confirmations",
    "confirm_release",
    "exposure_record",
    "verify_exposure",
    "BOND_PROOF_KIND",
    "BondView",
    "bond_proof",
    "count_lock_confirmations",
    "verify_bond_proof",
]

LOCK_KIND = "pls-lock"
RELEASE_KIND = "lock-release"
EXPOSURE_KIND = "key-exposure"
ATTESTER_BOND = "attester-bond"   # the purpose of an attester's bond (#412)
NATIVE = "PLS"


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Lock:
    """A signed lock of ``amount`` PLS-wei of ``owner``, releasable from epoch ``until``."""

    owner: str          # the owner's public key
    amount: int
    purpose: str
    until: int          # the checkpoint epoch from which the lock may be released
    from_nonce: int
    timestamp: int
    network: int = MAINNET
    sig: Optional[str] = None

    def to_record(self) -> dict:
        return {
            "kind": LOCK_KIND,
            "owner": self.owner,
            "amount": self.amount,
            "purpose": self.purpose,
            "until": self.until,
            "from_nonce": self.from_nonce,
            "network": self.network,
            "timestamp": self.timestamp,
        }

    @property
    def cid(self) -> str:
        return canonical.cid(self.to_record())

    def verify(self) -> bool:
        """True iff the lock is well formed and signed by its owner."""
        try:
            if not (_int(self.amount) and self.amount > 0 and _int(self.until)
                    and self.until >= 0 and _int(self.from_nonce) and self.from_nonce >= 0
                    and _int(self.timestamp) and _int(self.network)):
                return False
            if not isinstance(self.purpose, str) or not self.purpose:
                return False
            return crypto.verify(self.owner, canonical.encode(self.to_record()), self.sig)
        except (TypeError, ValueError, canonical.CanonicalError):
            return False

    def to_wire(self) -> dict:
        return {**self.to_record(), "sig": self.sig}

    @classmethod
    def from_wire(cls, record: dict) -> "Lock":
        """Parse :meth:`to_wire` output. Structural only: call :meth:`verify`."""
        if not isinstance(record, dict) or record.get("kind") != LOCK_KIND:
            raise ValueError("not a lock record")
        fields = {"owner", "amount", "purpose", "until", "from_nonce", "network", "timestamp"}
        if set(record) != fields | {"kind", "sig"}:
            raise ValueError("unknown or missing lock field")
        return cls(**{k: record[k] for k in fields}, sig=record["sig"])


# -- the owner's side --------------------------------------------------------------------------


def lock_funds(
    account: AccountNode, amount: int, *, purpose: str, until: int, timestamp: int
) -> Lock:
    """Sign a lock of ``amount`` and debit it from ``account``'s braid at once.

    The lock uses the account's next nonce. Raises ``ValueError`` when the confirmed balance
    does not cover it. Send the returned lock to the web's witnesses (:meth:`LockBook.lock`).
    """
    if not _int(amount) or amount <= 0:
        raise ValueError("a lock amount must be a positive int")
    head = account.braid.head
    if head.balance(NATIVE) < amount:
        raise ValueError("balance is below the lock amount")
    unsigned = Lock(account.pub, amount, purpose, until, head.nonce, timestamp, account.network)
    lock = Lock(**{**unsigned.__dict__,
                   "sig": crypto.sign(account.priv, canonical.encode(unsigned.to_record()))})
    account.braid.weave(Fiber(
        owner=account.pub, seq=head.seq + 1,
        balances=blob.debit(head.balances, NATIVE, amount),
        nonce=head.nonce + 1, prev=head.cid, knit=lock.cid,
    ))
    return lock


def release_id(lock_cid: str) -> str:
    """The id the owner's braid credits a released lock under (one credit per lock)."""
    return canonical.cid({"kind": RELEASE_KIND, "lock": lock_cid})


def release_record(lock: Lock, witness_address: str) -> dict:
    """The record a witness signs once it released ``lock`` back to its owner."""
    return {"kind": RELEASE_KIND, "lock": lock.cid, "owner": lock.owner, "amount": lock.amount,
            "network": lock.network, "witness": witness_address}


def count_release_confirmations(lock: Lock, attestations: Iterable, policy) -> int:
    """Distinct trusted witnesses whose valid ``lock-release`` names ``lock``."""
    expected = release_record(lock, "")
    confirmed: set[str] = set()
    for att in attestations:
        pub, record = getattr(att, "author_pub", None), getattr(att, "record", None)
        if not isinstance(pub, str) or pub not in policy.witnesses or not isinstance(record, dict):
            continue
        if set(record) != set(expected) or any(
                record.get(k) != v for k, v in expected.items() if k != "witness"):
            continue
        if DebitAttestation(record, pub, getattr(att, "sig", None)).verify():
            confirmed.add(pub)
    return len(confirmed)


def confirm_release(account: AccountNode, lock: Lock, attestations: Iterable) -> None:
    """Credit a released lock back to its owner's braid at a witness quorum.

    Needs ``account.finality``. Raises :class:`~knitweb.ledger.finality.FinalityError` without
    a quorum, and the braid refuses a second credit for one lock.
    """
    if lock.owner != account.pub:
        raise FinalityError("the lock belongs to another key")
    if account.finality is None:
        raise FinalityError("no witness set configured: a lock cannot be released")
    confirmed = count_release_confirmations(lock, attestations, account.finality)
    if confirmed < account.finality.required:
        raise FinalityError(f"{confirmed} of {account.finality.required} witness releases")
    head = account.braid.head
    account.braid.weave(Fiber(
        owner=account.pub, seq=head.seq + 1,
        balances=blob.credit(head.balances, NATIVE, lock.amount),
        nonce=head.nonce, prev=head.cid, knit=release_id(lock.cid),
    ))


# -- exposure ----------------------------------------------------------------------------------


def exposure_record(priv: str, reporter: str = "") -> dict:
    """A record that shows a key is exposed: its private scalar, with the public key it gives.

    Publishing it is the point: whoever holds a key's private scalar can spend for it, so the
    key is no longer its owner's alone (burn on exposure, docs/PLS_ECONOMICS.md §6).
    """
    return {"kind": EXPOSURE_KIND, "pub": crypto.public_from_private(priv), "priv": priv,
            "reporter": reporter}


def verify_exposure(record) -> Optional[str]:
    """The exposed public key iff ``record`` holds a private scalar ``d`` with ``d·G == pub``."""
    try:
        if not isinstance(record, dict) or record.get("kind") != EXPOSURE_KIND:
            return None
        pub = record.get("pub")
        if crypto.public_from_private(record.get("priv")) != pub:
            return None
        return pub
    except (TypeError, ValueError, AttributeError):
        return None


# -- the witnesses' side -----------------------------------------------------------------------


@dataclass(frozen=True)
class Supply:
    """One witness view's PLS supply, in PLS-wei.

    ``genesis + minted + funded == circulating + locked + burned`` after every operation. In a
    daemon nothing else funds a view, so there ``genesis + minted == circulating + locked +
    burned``.
    """

    genesis: int        # the view's genesis balances (development only)
    minted: int         # issuance the view credited (``DebitWitness.credit_issuance``, #410)
    funded: int         # other credits the view accepted (``DebitWitness.fund``)
    circulating: int    # balances of keys that are not frozen
    locked: int         # locks not yet released or burned
    burned: int         # burned locks, plus what frozen (exposed) keys hold

    @property
    def conserved(self) -> bool:
        return (self.genesis + self.minted + self.funded
                == self.circulating + self.locked + self.burned)


class LockBook:
    """A witness's locks: lock, release by rule, burn on a slash or an exposure.

    ``witness`` is the :class:`~knitweb.ledger.finality.DebitWitness` whose view the locks
    debit and credit. Its key signs the lock debits and the releases.
    """

    def __init__(self, witness: DebitWitness) -> None:
        self.witness = witness
        self.genesis = sum(blob.balance_of(bal, NATIVE)
                           for bal in (witness.genesis or {}).values())
        self.locks: dict[str, Lock] = {}       # every lock this view debited, by CID
        self.state: dict[str, str] = {}        # lock CID -> "locked", "released" or "burned"
        self._by_owner: dict[str, list[str]] = {}   # owner key -> its lock CIDs
        self.locked = 0                        # PLS-wei in locks not yet released or burned
        self._releases: dict[str, DebitAttestation] = {}
        self.burned_locks = 0
        self.exposures: dict[str, dict] = {}   # exposed key -> its exposure record

    # views

    def bond(self, pub: str, *, epoch: int = 0, purpose: str = ATTESTER_BOND) -> int:
        """PLS-wei ``pub`` holds locked for ``purpose`` and releasable only after ``epoch``."""
        return sum(self.locks[c].amount for c in self._by_owner.get(pub, ())
                   if self.state[c] == "locked" and self.locks[c].purpose == purpose
                   and self.locks[c].until > epoch)

    def supply(self) -> Supply:
        w = self.witness
        frozen = w.total(NATIVE, frozen=True)
        return Supply(genesis=self.genesis, minted=w.minted, funded=w.funded - w.minted,
                      circulating=w.total(NATIVE, frozen=False), locked=self.locked,
                      burned=self.burned_locks + frozen)

    # operations

    def lock(self, lock: Lock) -> DebitAttestation:
        """Debit a signed lock in the view and return the ``knit-debit`` attestation.

        Idempotent for the same lock; refused for a bad signature, another web, a frozen key,
        a nonce that is not the owner's next, or a balance that does not cover it.
        """
        if lock.network != self.witness.network or not lock.verify():
            raise FinalityError("not a valid lock for this web")
        att = self.witness.debit(lock.owner, lock.network, lock.from_nonce, lock.cid, NATIVE,
                                 lock.amount)
        if lock.cid not in self.locks:
            self.locks[lock.cid] = lock
            self.state[lock.cid] = "locked"
            self._by_owner.setdefault(lock.owner, []).append(lock.cid)
            self.locked += lock.amount
        return att

    def release(
        self, lock_cid: str, *, finalised_epoch: int, slashed: Collection[str] = ()
    ) -> DebitAttestation:
        """Release a lock back to its owner by rule, and sign the ``lock-release``.

        The rule: a checkpoint at or after the lock's ``until`` epoch is finalised
        (``finalised_epoch``, for example ``gadget.last_finalised.epoch``), and the owner's key
        has no slashing evidence (``slashed``, for example ``gadget.evidence``) and is not
        exposed. Releasing again returns the same attestation. Raises otherwise.
        """
        lock, st = self.locks.get(lock_cid), self.state.get(lock_cid)
        if lock is None:
            raise FinalityError("no such lock in this view")
        if st == "released":
            return self._releases[lock_cid]
        if st != "locked":
            raise FinalityError("the lock was burned")
        if lock.owner in slashed or lock.owner in self.witness.frozen:
            self._burn(lock_cid)
            raise FinalityError("the owner's key was slashed or exposed: the lock is burned")
        if finalised_epoch < lock.until:
            raise FinalityError(f"the lock runs until epoch {lock.until}")
        self.witness.unlock(lock.owner, NATIVE, lock.amount)
        self.state[lock_cid] = "released"
        self.locked -= lock.amount
        record = release_record(lock, self.witness.address)
        att = DebitAttestation(record, self.witness.pub,
                               crypto.sign(self.witness.priv, canonical.encode(record)))
        self._releases[lock_cid] = att
        return att

    def burn_key(self, pub: str) -> int:
        """Burn every lock of ``pub`` that is still locked; return the PLS-wei burned."""
        return sum(self._burn(cid) for cid in self._by_owner.get(pub, ())
                   if self.state[cid] == "locked")

    def on_slash(self, evidence) -> None:
        """``FinalityGadget`` hook: burn the offender's locks (``evidence.author_pub``).

        For a registered attester the offence is ``false-work`` (#426), and its bond burns.
        """
        self.burn_key(evidence.author_pub)

    def register_attester(self, gadget, pub: str) -> int:
        """Register ``pub`` as a bonded attester in ``gadget`` (#412) and return its bond.

        The bond is what ``pub`` holds locked as :data:`ATTESTER_BOND` past the gadget's last
        finalised epoch, so a bond about to be released does not count. The gadget refuses a
        bond below its ``min_attester_bond``. Build the gadget with ``on_slash=self.on_slash``
        so that ``false-work`` evidence against ``pub`` burns the bond.
        """
        bond = self.bond(pub, epoch=gadget.last_finalised.epoch)
        gadget.register_attester(pub, bond=bond)
        return bond

    def expose(self, record) -> int:
        """Burn on exposure: verify ``d·G == pub``, burn the key's locks and freeze the key.

        A frozen key gets no debit attested any more, and what the view holds for it counts as
        burned. Returns the PLS-wei that left circulation. An invalid record raises.
        """
        pub = verify_exposure(record)
        if pub is None:
            raise FinalityError("not a valid exposure record")
        if pub in self.witness.frozen:
            return 0
        before = self.witness.total(NATIVE, frozen=False) + self.locked
        self.exposures[pub] = record
        self.witness.frozen.add(pub)
        self.burn_key(pub)
        return before - self.witness.total(NATIVE, frozen=False) - self.locked

    def _burn(self, cid: str) -> int:
        self.state[cid] = "burned"
        amount = self.locks[cid].amount
        self.burned_locks += amount
        self.locked -= amount
        return amount

    # persistence

    def to_record(self) -> dict:
        """The book as a canonical record; it is saved with the witness view, before a reply."""
        return {
            "kind": "lock-book",
            "witness": self.witness.pub,
            "locks": [[lock.to_wire(), self.state[cid]] for cid, lock in sorted(self.locks.items())],
            "releases": [[cid, att.record, att.sig] for cid, att in sorted(self._releases.items())],
            "burned": self.burned_locks,
            "exposures": [rec for _, rec in sorted(self.exposures.items())],
        }

    @classmethod
    def from_record(cls, witness: DebitWitness, record: dict) -> "LockBook":
        """Restore a book saved with :meth:`to_record` onto ``witness``, its restored view."""
        if not isinstance(record, dict) or record.get("kind") != "lock-book":
            raise ValueError("not a lock book record")
        if record.get("witness") != witness.pub:
            raise ValueError("the lock book belongs to another witness")
        book = cls(witness)
        for wire, st in record.get("locks") or []:
            lock = Lock.from_wire(wire)
            if not lock.verify() or st not in ("locked", "released", "burned"):
                raise ValueError("a saved lock does not verify")
            book.locks[lock.cid], book.state[lock.cid] = lock, st
            book._by_owner.setdefault(lock.owner, []).append(lock.cid)
            if st == "locked":
                book.locked += lock.amount
        for cid, rec, sig in record.get("releases") or []:
            att = DebitAttestation(rec, witness.pub, sig)
            if book.state.get(cid) != "released" or rec.get("lock") != cid or not att.verify():
                raise ValueError("a saved release does not verify")
            book._releases[cid] = att
        burned = record.get("burned", 0)
        if not _int(burned) or burned < 0:
            raise ValueError("burned must be a non-negative int")
        book.burned_locks = burned
        for rec in record.get("exposures") or []:
            pub = verify_exposure(rec)
            if pub is None:
                raise ValueError("a saved exposure does not verify")
            book.exposures[pub] = rec
        return book


# -- bonds known outside the witnesses ---------------------------------------------------------


BOND_PROOF_KIND = "attester-bond-proof"


def count_lock_confirmations(lock: Lock, attestations: Iterable, policy) -> int:
    """Distinct trusted witnesses whose valid ``knit-debit`` attestation debited ``lock``."""
    expected = {"kind": DEBIT_KIND, "knit": lock.cid, "from": lock.owner,
                "network": lock.network, "from_nonce": lock.from_nonce}
    confirmed: set[str] = set()
    for att in attestations:
        pub, record = getattr(att, "author_pub", None), getattr(att, "record", None)
        if not isinstance(pub, str) or pub not in policy.witnesses or not isinstance(record, dict):
            continue
        if set(record) != set(expected) | {"witness"} or any(
                record.get(k) != v for k, v in expected.items()):
            continue
        if record.get("witness") == crypto.address(pub) and \
                DebitAttestation(record, pub, getattr(att, "sig", None)).verify():
            confirmed.add(pub)
    return len(confirmed)


def bond_proof(lock: Lock, debits: Iterable[DebitAttestation]) -> dict:
    """A portable proof of a bond: the signed lock and the witnesses' debits of it."""
    return {"kind": BOND_PROOF_KIND, "lock": lock.to_wire(),
            "debits": [[a.record, a.author_pub, a.sig]
                       for a in sorted(debits, key=lambda a: a.author_pub)]}


def verify_bond_proof(record, policy, network: int) -> Optional[Lock]:
    """The bond's lock iff ``record`` is a signed ``attester-bond`` lock of this web that a
    quorum of ``policy``'s witnesses debited; else ``None``. Never raises."""
    try:
        if not isinstance(record, dict) or record.get("kind") != BOND_PROOF_KIND:
            return None
        lock = Lock.from_wire(record.get("lock"))
        if lock.purpose != ATTESTER_BOND or lock.network != network or not lock.verify():
            return None
        debits = [DebitAttestation(rec, pub, sig) for rec, pub, sig in record.get("debits")]
        if count_lock_confirmations(lock, debits, policy) < policy.required:
            return None
        return lock
    except (TypeError, ValueError, AttributeError, canonical.CanonicalError):
        return None


class BondView:
    """The attester bonds a node knows from bond proofs, and the keys barred from bonding.

    Any node can hold one: a proof carries its own quorum of witness debits, so the node needs
    no lock book (#439). A bond counts while its ``until`` is after the finalised epoch, since
    no witness releases it before then. A key counts as unbonded once it is :meth:`bar`-red:
    slashed (its bond burns at every witness) or exposed.
    """

    def __init__(self, network: int, *, min_bond: int = 1) -> None:
        if not _int(min_bond) or min_bond < 1:
            raise ValueError("min_bond must be an int >= 1")
        self.network = network
        self.min_bond = min_bond
        self.proofs: dict[str, dict] = {}            # lock CID -> its bond proof
        self._locks: dict[str, list[Lock]] = {}      # owner key -> its proven bond locks
        self.barred: set[str] = set()                # slashed or exposed keys

    def add(self, record, policy) -> Optional[Lock]:
        """Keep a valid bond proof (checked against ``policy``); return its lock, else ``None``."""
        lock = verify_bond_proof(record, policy, self.network)
        if lock is not None and lock.cid not in self.proofs:
            self.proofs[lock.cid] = record
            self._locks.setdefault(lock.owner, []).append(lock)
        return lock

    def bar(self, pub: str) -> None:
        self.barred.add(pub)

    def bond(self, pub: str, epoch: int) -> int:
        """PLS-wei ``pub`` holds as attester bonds past ``epoch`` (0 when barred)."""
        if pub in self.barred:
            return 0
        return sum(lock.amount for lock in self._locks.get(pub, ()) if lock.until > epoch)

    def bonded(self, pub: str, epoch: int) -> bool:
        return self.bond(pub, epoch) >= self.min_bond

    def proofs_of(self, pub: str, epoch: int) -> list[dict]:
        """The proofs of ``pub``'s bonds that still count past ``epoch``."""
        return [self.proofs[lock.cid] for lock in self._locks.get(pub, ()) if lock.until > epoch]

    def to_record(self) -> dict:
        return {"kind": "bond-view", "proofs": [p for _, p in sorted(self.proofs.items())],
                "barred": sorted(self.barred)}

    def restore(self, record, policy) -> None:
        """Load a :meth:`to_record` snapshot; proofs are checked again against ``policy``."""
        if not isinstance(record, dict) or record.get("kind") != "bond-view":
            raise ValueError("not a bond view record")
        for proof in record.get("proofs") or []:
            self.add(proof, policy)
        self.barred |= {pub for pub in record.get("barred") or [] if isinstance(pub, str)}
