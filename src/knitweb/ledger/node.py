"""AccountNode — a single account that owns a keypair, a Blob, and a Braid.

This ties the ledger primitives together for local (offline) settlement. A node
proposes and signs Knits as a sender, accepts and signs them as a receiver, and
applies them to its own Braid. There is no peer-to-peer wiring here — that arrives
in the P2P layer (L2); the value of this layer is that the economic rules are
provable in isolation.

**Finality.** Only confirmed balance is spendable. A received Knit is credited at once
only when the sender's debit is directly observable (a local sender, as in
:meth:`AccountNode.transfer_to`). Otherwise it waits in :attr:`AccountNode.pending` until
:meth:`AccountNode.confirm_received` sees a witness quorum (:mod:`knitweb.ledger.finality`).
"""

from __future__ import annotations

from ..core import crypto
from . import knitweb as kw
from .braid import Braid, BraidError
from .fiber import genesis_fiber
from .finality import FinalityError, FinalityPolicy, count_confirmations
from .knit import MAINNET, Knit, build, sign_from, sign_to

__all__ = ["AccountNode"]


class AccountNode:
    def __init__(
        self,
        priv: str | None = None,
        pub: str | None = None,
        genesis_balances: dict[str, int] | None = None,
        network: int = MAINNET,
        bound_subject: str | None = None,
        finality: FinalityPolicy | None = None,
    ) -> None:
        if priv is None or pub is None:
            priv, pub = crypto.generate_keypair()
        self.priv = priv
        self.pub = pub
        # The parsed private key, derived on the first signature and kept here (see ``_signer``).
        # Not parsed in the constructor: ``pub`` is given, so nothing has needed the key yet.
        self._signing: tuple[str, crypto.Signer] | None = None
        self.network = network
        self.address = crypto.address(pub)
        self.braid = Braid(genesis_fiber(pub, genesis_balances))
        # Witness set + quorum that confirms remotely received Knits (None: none can confirm).
        self.finality = finality
        # Received Knits whose sender debit is not yet confirmed: knit id -> Knit.
        self.pending: dict[str, Knit] = {}
        # Sender nonce slots ``(from_pub, network, from_nonce)`` of every Knit this account
        # received, pending or applied. Persisted with the wallet, so a receiver can refuse
        # a second Knit for a slot it already took, also after a restart.
        self.received_nonces: set[tuple[str, int, int]] = set()
        self.bound_subject: str | None = None
        if bound_subject is not None:
            self.bind_subject(bound_subject)

    def bind_subject(self, subject: str) -> None:
        """Link this wallet to a personhood attestation's subject digest.

        ``subject`` is opaque here — a content-addressed digest from a registry such as
        vank's ``WorldRegistry`` (e.g. ``Registration.subject``), never raw PII. This
        module takes no dependency on vank; it only stores the digest so callers (e.g.
        ``pouw.committee.select_committee``'s ``subject_of`` mapping) can gate on it.
        Rebinding is allowed (e.g. re-registering after a proof refresh). This method
        never clears a binding back to "no identity" — callers who need that should not
        rely on this as a hard invariant, since ``bound_subject`` is a plain public
        attribute and can still be set directly by anything with a reference to this
        node; it is a convention this method upholds, not an enforced guarantee.
        """
        if not isinstance(subject, str) or not subject:
            raise ValueError("subject must be a non-empty str digest")
        self.bound_subject = subject

    @classmethod
    def from_seed(
        cls,
        seed: str,
        genesis_balances: dict[str, int] | None = None,
        network: int = MAINNET,
    ) -> "AccountNode":
        """A **deterministic** account derived from an arbitrary external seed/id.

        The same ``seed`` always yields the same account (key + address), so an app can
        bridge an external identity (a wallet id, a username, a device id) to a stable
        knitweb account across sessions and machines — without storing a key. The seed is
        domain-separated and SHA-256'd into a secp256k1 private scalar.

        ``genesis_balances`` is dev/test seeding only (the native PLS layer has no premine).

        SECURITY: because the derivation is deterministic, **the seed *is* the private key** —
        anyone who knows the seed can derive the key and spend the account. This is exactly what
        you want for app/bridge/dev identities (a stable wallet with nothing to store), but it
        means seeds must be kept secret and ``from_seed`` accounts must not be used for
        high-value custody. (Use a randomly generated keypair, i.e. ``AccountNode()``, for that.)
        """
        import hashlib

        priv = hashlib.sha256(f"knitweb:account:seed:{seed}".encode()).hexdigest()
        return cls(priv=priv, pub=crypto.public_from_private(priv),
                   genesis_balances=genesis_balances, network=network)

    # -- views -------------------------------------------------------------

    @property
    def nonce(self) -> int:
        return self.braid.head.nonce

    def balance(self, symbol: str = "PLS") -> int:
        """Confirmed (spendable) balance."""
        return self.braid.head.balance(symbol)

    def pending_balance(self, symbol: str = "PLS") -> int:
        """Received but not yet confirmed; not spendable."""
        return sum(k.amount for k in self.pending.values() if k.symbol == symbol)

    def _signer(self) -> crypto.Signer:
        """The parsed key for :attr:`priv`: derived once, again only if ``priv`` is reassigned."""
        cached = self._signing
        if cached is None or cached[0] != self.priv:
            cached = self._signing = (self.priv, crypto.Signer(self.priv))
        return cached[1]

    # -- the two-party transfer handshake ---------------------------------

    def propose(self, to_pub: str, symbol: str, amount: int, timestamp: int) -> Knit:
        """Build and sender-sign a Knit using this node's current nonce + network."""
        knit = build(self.pub, to_pub, symbol, amount, self.nonce, timestamp,
                     network=self.network)
        return sign_from(knit, self._signer())

    def accept(self, knit: Knit) -> Knit:
        """Receiver-sign a proposed Knit (must be addressed to this node)."""
        if knit.to_pub != self.pub:
            raise ValueError("knit is not addressed to this node")
        return sign_to(knit, self._signer())

    # -- applying a fully-signed Knit -------------------------------------

    def apply_sent(self, knit: Knit) -> None:
        """Apply an outgoing Knit to this (sender) node's Braid."""
        next_fiber = kw.apply_to_sender(self.braid.head, knit, self.network)
        self.braid.weave(next_fiber)

    def apply_received(self, knit: Knit, *, sender: "AccountNode | None" = None) -> None:
        """Receive an incoming, fully-signed Knit.

        If ``sender`` is a local node whose Braid shows the matching debit, the credit is
        confirmed at once. Otherwise the Knit is held in :attr:`pending` (counted by
        :meth:`pending_balance`, not spendable) until :meth:`confirm_received`.
        """
        next_fiber = kw.apply_to_receiver(self.braid.head, knit, self.network)  # validates
        if self.braid.contains_knit(knit.id) or knit.id in self.pending:
            raise BraidError(f"knit already applied (double-spend): {knit.id}")
        if sender is not None and _debit_observed(sender, knit):
            self.braid.weave(next_fiber)
        else:
            self.pending[knit.id] = knit
        self.received_nonces.add((knit.from_pub, knit.network, knit.from_nonce))

    def confirm_received(self, knit_id: str, attestations) -> None:
        """Confirm a pending Knit with witness attestations of the sender's debit.

        Needs :attr:`finality` and at least its quorum of distinct trusted witnesses
        (:func:`knitweb.ledger.finality.count_confirmations`). Raises
        :class:`~knitweb.ledger.finality.FinalityError` otherwise; the Knit stays pending.
        """
        knit = self.pending.get(knit_id)
        if knit is None:
            raise FinalityError("no pending knit with this id")
        if self.finality is None:
            raise FinalityError("no witness set configured: received credit stays pending")
        confirmed = count_confirmations(knit, attestations, self.finality)
        if confirmed < self.finality.required:
            raise FinalityError(
                f"{confirmed} of {self.finality.required} witness confirmations"
            )
        self.braid.weave(kw.apply_to_receiver(self.braid.head, knit, self.network))
        del self.pending[knit_id]

    # -- convenience: full transfer between two local nodes ---------------

    def transfer_to(
        self, receiver: "AccountNode", symbol: str, amount: int, timestamp: int
    ) -> Knit:
        """Complete a transfer to ``receiver`` (both nodes local). Returns the Knit."""
        if receiver.network != self.network:
            raise ValueError(
                f"network mismatch: sender {self.network} != receiver {receiver.network}"
            )
        proposed = self.propose(receiver.pub, symbol, amount, timestamp)
        signed = receiver.accept(proposed)
        ok, reason = kw.validate_knit(signed, self.network)
        if not ok:
            raise ValueError(f"refusing to apply invalid knit: {reason}")
        self.apply_sent(signed)
        receiver.apply_received(signed, sender=self)
        return signed


def _debit_observed(sender: AccountNode, knit: Knit) -> bool:
    """True iff ``sender``'s Braid holds the Fiber that debited ``knit``."""
    if sender.pub != knit.from_pub or sender.network != knit.network:
        return False
    fibers = sender.braid.fibers
    for i in range(len(fibers) - 1, 0, -1):
        after, before = fibers[i], fibers[i - 1]
        if after.knit != knit.id:
            continue
        return (
            after.prev == before.cid
            and before.nonce == knit.from_nonce
            and after.nonce == knit.from_nonce + 1
            and before.balance(knit.symbol) - after.balance(knit.symbol) == knit.amount
        )
    return False
