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
        slot = (knit.from_pub, knit.network, knit.from_nonce)
        previous = self._attested.get(slot)
        if previous is not None:
            if previous.record["knit"] == knit.id:
                return previous
            raise FinalityError("another knit was already attested for this sender nonce")
        if knit.from_nonce != self._nonces.get(knit.from_pub, 0):
            raise FinalityError("knit nonce is not the sender's next nonce")
        try:
            sender_after = blob.debit(self._balances.get(knit.from_pub, {}), knit.symbol, knit.amount)
        except ValueError as exc:
            raise FinalityError(str(exc)) from None
        self._balances[knit.from_pub] = sender_after
        self._balances[knit.to_pub] = blob.credit(
            self._balances.get(knit.to_pub, {}), knit.symbol, knit.amount
        )
        self._nonces[knit.from_pub] = knit.from_nonce + 1
        record = debit_record(knit, self.address)
        att = DebitAttestation(record, self.pub, crypto.sign(self.priv, canonical.encode(record)))
        self._attested[slot] = att
        return att
