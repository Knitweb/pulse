"""AccountNode — a single account that owns a keypair, a Blob, and a Braid.

This ties the ledger primitives together for local (offline) settlement. A node
proposes and signs Knits as a sender, accepts and signs them as a receiver, and
applies them to its own Braid. There is no peer-to-peer wiring here — that arrives
in the P2P layer (L2); the value of this layer is that the economic rules are
provable in isolation.
"""

from __future__ import annotations

from ..core import crypto
from . import knitweb as kw
from .braid import Braid
from .fiber import genesis_fiber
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
    ) -> None:
        if priv is None or pub is None:
            priv, pub = crypto.generate_keypair()
        self.priv = priv
        self.pub = pub
        self.network = network
        self.address = crypto.address(pub)
        self.braid = Braid(genesis_fiber(pub, genesis_balances))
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
        return self.braid.head.balance(symbol)

    # -- the two-party transfer handshake ---------------------------------

    def propose(self, to_pub: str, symbol: str, amount: int, timestamp: int) -> Knit:
        """Build and sender-sign a Knit using this node's current nonce + network."""
        knit = build(self.pub, to_pub, symbol, amount, self.nonce, timestamp,
                     network=self.network)
        return sign_from(knit, self.priv)

    def accept(self, knit: Knit) -> Knit:
        """Receiver-sign a proposed Knit (must be addressed to this node)."""
        if knit.to_pub != self.pub:
            raise ValueError("knit is not addressed to this node")
        return sign_to(knit, self.priv)

    # -- applying a fully-signed Knit -------------------------------------

    def apply_sent(self, knit: Knit) -> None:
        """Apply an outgoing Knit to this (sender) node's Braid."""
        next_fiber = kw.apply_to_sender(self.braid.head, knit, self.network)
        self.braid.weave(next_fiber)

    def apply_received(self, knit: Knit) -> None:
        """Apply an incoming Knit to this (receiver) node's Braid."""
        next_fiber = kw.apply_to_receiver(self.braid.head, knit, self.network)
        self.braid.weave(next_fiber)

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
        receiver.apply_received(signed)
        return signed
