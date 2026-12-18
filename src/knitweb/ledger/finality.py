"""Finality — a received Knit is provisional until a witness quorum confirms the debit.

A receiver can check a Knit's two signatures, but not that the sender actually holds the
funds, nor that the sender did not sign another Knit with the same nonce. So a Knit that
arrives from a remote sender is credited as **pending**
(:meth:`~knitweb.ledger.node.AccountNode.apply_received`). It becomes spendable only after
:meth:`~knitweb.ledger.node.AccountNode.confirm_received` sees a quorum of **witness
attestations** of the sender's debit.

* A :class:`DebitWitness` keeps its own view of account balances and nonces. It attests a
  debit only if the Knit is validly signed, the nonce is the sender's next nonce, and the
  sender's balance covers the amount. It attests at most **one** Knit per
  ``(from, network, from_nonce)``.
* A :class:`FinalityPolicy` names the trusted witness keys and the quorum. The default quorum is
  the BFT supermajority ``⌊2n/3⌋ + 1`` (:func:`knitweb.pouw.quorum.default_threshold`). Any two
  quorums then share an honest witness, so two conflicting Knits for one nonce cannot both
  reach finality.

The attestation is a signed ``knit-debit`` record in the same envelope shape as
:class:`knitweb.fabric.attest.Attestation` (``record``, ``author_pub``, ``sig``; author field
``"witness"``), built from L0 primitives only so the ledger layer stays below the fabric. A
transfer between two local nodes needs no witnesses: the receiver sees the sender's debit
Fiber directly (``apply_received(knit, sender=...)``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from ..core import canonical, crypto
from . import blob
from . import knitweb as kw
from .knit import MAINNET, Knit

__all__ = [
    "DEBIT_KIND",
    "DebitAttestation",
    "FinalityError",
    "FinalityPolicy",
    "DebitWitness",
    "debit_record",
    "count_confirmations",
]

DEBIT_KIND = "knit-debit"


class FinalityError(ValueError):
    """A received Knit cannot (yet) be confirmed, or a witness refuses to attest it."""


def debit_record(knit: Knit, witness_address: str) -> dict:
    """The record a witness signs to confirm ``knit``'s debit."""
    return {
        "kind": DEBIT_KIND,
        "knit": knit.id,
        "from": knit.from_pub,
        "network": knit.network,
        "from_nonce": knit.from_nonce,
        "witness": witness_address,
    }


@dataclass(frozen=True)
class DebitAttestation:
    """A witness's signature over a ``knit-debit`` record (fabric ``Attestation`` shape)."""

    record: dict
    author_pub: str
    sig: str

    def verify(self) -> bool:
        """True iff the record's ``witness`` is ``author_pub``'s address and the sig checks."""
        try:
            if self.record.get("witness") != crypto.address(self.author_pub):
                return False
            return crypto.verify(self.author_pub, canonical.encode(self.record), self.sig)
        except (AttributeError, TypeError, ValueError):
            return False


@dataclass(frozen=True)
class FinalityPolicy:
    """Trusted witness public keys and the quorum needed to confirm a received Knit.

    ``quorum=None`` uses the BFT supermajority ``⌊2n/3⌋ + 1`` of the ``n`` witnesses.
    """

    witnesses: frozenset[str]
    quorum: int | None = None

    def __post_init__(self) -> None:
        keys = frozenset(self.witnesses)
        if not keys:
            raise ValueError("a finality policy needs at least one witness")
        if self.quorum is not None:
            if not isinstance(self.quorum, int) or isinstance(self.quorum, bool):
                raise TypeError("quorum must be int")
            if not 1 <= self.quorum <= len(keys):
                raise ValueError(f"quorum must be in 1..{len(keys)}")
        object.__setattr__(self, "witnesses", keys)

    @property
    def required(self) -> int:
        """The configured quorum, else ``⌊2n/3⌋ + 1`` (as ``pouw.quorum.default_threshold``)."""
        if self.quorum is not None:
            return self.quorum
        return (2 * len(self.witnesses)) // 3 + 1


def count_confirmations(knit: Knit, attestations: Iterable, policy: FinalityPolicy) -> int:
    """Number of distinct trusted witnesses whose valid attestation confirms ``knit``.

    Accepts :class:`DebitAttestation` or any object with the same ``record`` / ``author_pub`` /
    ``sig`` fields (such as a fabric ``Attestation``).
    """
    expected = debit_record(knit, "")
    confirmed: set[str] = set()
    for att in attestations:
        pub = getattr(att, "author_pub", None)
        record = getattr(att, "record", None)
        if not isinstance(pub, str) or pub not in policy.witnesses or not isinstance(record, dict):
            continue  # malformed or untrusted entries are skipped, never fatal
        if any(record.get(k) != v for k, v in expected.items() if k != "witness"):
            continue
        if DebitAttestation(record, pub, getattr(att, "sig", None)).verify():
            confirmed.add(pub)
    return len(confirmed)


@dataclass
class DebitWitness:
    """A witness: tracks balances and nonces, and attests each sender nonce at most once.

    ``genesis`` seeds known balances ``{pub: {symbol: amount}}``; :meth:`fund` adds others the
    witness accepts (for example verified issuance). A Knit it attests also credits the receiver
    in its view, so received funds can be spent onward.
    """

    priv: str
    genesis: dict[str, dict[str, int]] | None = None
    network: int = MAINNET
    pub: str = field(init=False)
    address: str = field(init=False)
    # Keys whose PLS is burned on exposure (:mod:`knitweb.ledger.lock`): no debit from them is
    # attested, and what they hold counts as burned, not circulating.
    frozen: set = field(init=False, default_factory=set)
    funded: int = field(init=False, default=0)   # PLS-wei credited by :meth:`fund`

    def __post_init__(self) -> None:
        self.pub = crypto.public_from_private(self.priv)
        self.address = crypto.address(self.pub)
        self._balances: dict[str, dict[str, int]] = {
            owner: blob.normalize(bal) for owner, bal in (self.genesis or {}).items()
        }
        self._nonces: dict[str, int] = {}
        self._attested: dict[tuple, DebitAttestation] = {}

    def fund(self, pub: str, symbol: str, amount: int) -> None:
        """Credit ``pub`` in this witness's view (an allocation it accepts from elsewhere)."""
        self._balances[pub] = blob.credit(self._balances.get(pub, {}), symbol, amount)
        self.funded += amount

    def balance(self, pub: str, symbol: str = "PLS") -> int:
        return blob.balance_of(self._balances.get(pub, {}), symbol)

    def attest_debit(self, knit: Knit) -> DebitAttestation:
        """Check ``knit`` against this witness's view and sign its debit. Raises on refusal.

        Re-attesting the same Knit returns the same attestation; a different Knit for an
        already attested ``(from, network, from_nonce)`` is refused.
        """
        ok, reason = kw.validate_knit(knit, self.network)
        if not ok:
            raise FinalityError(f"invalid knit: {reason}")
        return self.debit(knit.from_pub, knit.network, knit.from_nonce, knit.id, knit.symbol,
                          knit.amount, to_pub=knit.to_pub)

    def debit(
        self,
        from_pub: str,
        network: int,
        from_nonce: int,
        subject: str,
        symbol: str,
        amount: int,
        *,
        to_pub: str | None = None,
    ) -> DebitAttestation:
        """Debit one sender nonce in this view and sign the ``knit-debit`` record for ``subject``.

        ``subject`` is the CID of what consumes the nonce: a Knit (credited to ``to_pub``) or a
        lock (``to_pub=None``: the amount leaves the balances, :mod:`knitweb.ledger.lock`). One
        record shape for both, so a Knit and a lock signed for the same nonce are a double debit.
        The caller checks the signatures. Re-attesting the same subject returns the same
        attestation; another subject for an attested nonce, a nonce that is not the sender's
        next one, a frozen sender or a balance that does not cover the amount is refused.
        """
        if from_pub in self.frozen:
            raise FinalityError("the sender's key is exposed: its PLS is burned")
        slot = (from_pub, network, from_nonce)
        previous = self._attested.get(slot)
        if previous is not None:
            if previous.record["knit"] == subject:
                return previous
            raise FinalityError("another knit was already attested for this sender nonce")
        if from_nonce != self._nonces.get(from_pub, 0):
            raise FinalityError("knit nonce is not the sender's next nonce")
        try:
            sender_after = blob.debit(self._balances.get(from_pub, {}), symbol, amount)
        except ValueError as exc:
            raise FinalityError(str(exc)) from None
        self._balances[from_pub] = sender_after
        if to_pub is not None:
            self._balances[to_pub] = blob.credit(self._balances.get(to_pub, {}), symbol, amount)
        self._nonces[from_pub] = from_nonce + 1
        record = {"kind": DEBIT_KIND, "knit": subject, "from": from_pub, "network": network,
                  "from_nonce": from_nonce, "witness": self.address}
        att = DebitAttestation(record, self.pub, crypto.sign(self.priv, canonical.encode(record)))
        self._attested[slot] = att
        return att

    def unlock(self, pub: str, symbol: str, amount: int) -> None:
        """Credit PLS that leaves a lock back to its owner (:mod:`knitweb.ledger.lock`).

        Unlike :meth:`fund` this is not new supply: the amount was debited by the lock.
        """
        self._balances[pub] = blob.credit(self._balances.get(pub, {}), symbol, amount)

    def total(self, symbol: str = "PLS", *, frozen: bool | None = None) -> int:
        """Sum of the balances in this view: all, or only of frozen (``True``) or other keys."""
        return sum(blob.balance_of(bal, symbol) for pub, bal in self._balances.items()
                   if frozen is None or (pub in self.frozen) == frozen)
