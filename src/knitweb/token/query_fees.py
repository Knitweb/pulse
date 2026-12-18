"""Query fees: signed cumulative receipts, settled once per checkpoint (opt-in, #453).

A query such as "give me the latest data" can carry a PLS fee. A Knit per query would cost more
than the query, so payment is cumulative. The design is in ``docs/PLS_ECONOMICS.md``, "Query fees".

* **Receipt.** For each (client, server) pair the client signs a ``query-receipt``:
  ``{network, client, server, nonce, epoch, units, amount, queries}``.
  - ``units`` is the number of answers covered so far, and ``amount`` the PLS-wei owed so far.
    Both only grow, and ``nonce`` grows by one per receipt.
  - ``queries`` is a running hash over the CIDs of the queries answered. The client therefore
    signs for exactly the answers the server served.
  - Author field ``client``, the fabric :class:`~knitweb.fabric.attest.Attestation` envelope.
* **Received, sampled, final.** The server checks each receipt's structure and continuity against
  the answers it served: received. It verifies the signature on a secret sample, and whenever the
  unchecked credit would pass a limit: sampled. Once per checkpoint it settles the latest receipt,
  fully verified, as **one** Knit from the client's escrow: final once that Knit is.
* **Pricing** (:class:`QueryPricing`; owner decision of 2026-12-18). The freshness tier is the
  primary unit. A final answer, one that carries a finality proof, is charged. Provisional,
  cached and older answers are free by default. Bytes served are only a ceiling on an answer's
  fee. Records scanned are not charged.
* **Split** (:class:`FeeSplit`). The settled amount is split between the server, the origin or
  curator of the data, and the attesters. The attester share reuses R4a
  (:func:`~knitweb.token.mint.attester_fee`). An optional burn share defaults to 0 and is an open
  owner decision.

**Query fees never mint PLS.** A fee is a transfer from the requester's escrow. Nothing here
creates an issuance, a coinbase or a work attestation. A receipt is not a
``pls-work-attestation``, so it never counts toward R1's metered work
(:func:`~knitweb.token.mint.counted_attestations` skips it). Self-generated query volume, where
one owner pays itself, therefore moves PLS between that owner's own wallets and creates none.
``tests/property/test_query_fees.py`` and the ``tools/pls_sim.py`` query scenario check this.

Opt-in: nothing in ``pulse node`` uses this module yet.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Optional, Sequence

from ..core import canonical, crypto
from ..fabric.attest import Attestation, attest
from ..ledger.knit import MAINNET, Knit
from .mint import FEE_BPS, NATIVE, attester_fee

__all__ = [
    "RECEIPT_KIND",
    "FINAL",
    "PROVISIONAL",
    "CACHED",
    "OLDER",
    "TIERS",
    "QueryMeter",
    "QueryPricing",
    "FeeSplit",
    "Shares",
    "QueryClient",
    "ReceiptBook",
    "ReceiptError",
    "Settlement",
    "chain_queries",
    "settle_local",
    "distribute_local",
]

RECEIPT_KIND = "query-receipt"
RECEIPT_FIELDS = frozenset({"kind", "network", "client", "server", "nonce", "epoch", "units",
                            "amount", "queries"})
QUERIES_DOMAIN = "knitweb-query-receipt:v1"
QUERIES_START = "00" * 32   # the running hash before the first query

# Freshness tiers. ``final``: fresh, with a finality proof at the epoch the client asked for.
# ``provisional``: fresh, not final yet. ``cached``: served from a cache. ``older``: an older read.
FINAL, PROVISIONAL, CACHED, OLDER = "final", "provisional", "cached", "older"
TIERS = (FINAL, PROVISIONAL, CACHED, OLDER)

# Defaults. The structure is the owner decision of 2026-12-18. The magnitudes are not decided:
# they are settings, not prices.
DEFAULT_FINAL_FEE = 1_000   # PLS-wei per final answer
DEFAULT_BYTE_CAP = 1        # PLS-wei per byte served: an answer's fee is at most its size times this
DEFAULT_SAMPLE_BPS = 500    # share of receipts whose signature the server checks on arrival
DEFAULT_CREDIT = 100 * DEFAULT_FINAL_FEE   # unchecked PLS-wei after which the next receipt is checked


class ReceiptError(ValueError):
    """A receipt the server refuses. ``reason`` is a short code."""

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(f"{reason}: {message}" if message else reason)
        self.reason = reason


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nonneg(value, what: str) -> None:
    if not _int(value) or value < 0:
        raise ValueError(f"{what} must be a non-negative int")


@dataclass(frozen=True)
class QueryMeter:
    """One answered query, as both sides meter it."""

    cid: str               # CID of the query (what was asked)
    tier: str              # freshness tier of the answer
    bytes_served: int
    records_scanned: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.cid, str) or not self.cid:
            raise ValueError("a query needs a CID")
        if self.tier not in TIERS:
            raise ValueError(f"tier must be one of {TIERS}")
        _nonneg(self.bytes_served, "bytes_served")
        _nonneg(self.records_scanned, "records_scanned")


def _default_tier_fees() -> Mapping[str, int]:
    return MappingProxyType({FINAL: DEFAULT_FINAL_FEE, PROVISIONAL: 0, CACHED: 0, OLDER: 0})


@dataclass(frozen=True)
class QueryPricing:
    """The fee of one answer: ``min(tier_fee[tier] + records * record_fee, bytes * byte_cap)``.

    The defaults are the owner decision of 2026-12-18:

    * the freshness tier is the primary unit: only a final answer is charged;
    * provisional and cached answers are free (set a small fee to make them near-free), and
      older reads are free;
    * bytes served are a ceiling only: they never raise a fee, they cap it (``byte_cap=None``
      removes the cap);
    * records scanned are not charged (``record_fee=0``).

    Client and server must use the same pricing; the server advertises it.
    """

    tier_fee: Mapping[str, int] = field(default_factory=_default_tier_fees)
    byte_cap: Optional[int] = DEFAULT_BYTE_CAP
    record_fee: int = 0

    def __post_init__(self) -> None:
        fees = dict(self.tier_fee)
        if set(fees) != set(TIERS):
            raise ValueError(f"tier_fee needs exactly the tiers {TIERS}")
        for tier, fee in fees.items():
            _nonneg(fee, f"tier_fee[{tier}]")
        if self.byte_cap is not None:
            _nonneg(self.byte_cap, "byte_cap")
        _nonneg(self.record_fee, "record_fee")
        object.__setattr__(self, "tier_fee", MappingProxyType(fees))

    def fee(self, meter: QueryMeter) -> int:
        base = self.tier_fee[meter.tier] + meter.records_scanned * self.record_fee
        if self.byte_cap is None:
            return base
        return min(base, meter.bytes_served * self.byte_cap)

    def to_record(self) -> dict:
        """The pricing a server advertises (canonical, so a client can pin its CID)."""
        return {"kind": "query-pricing", "tier_fee": dict(self.tier_fee),
                "byte_cap": self.byte_cap, "record_fee": self.record_fee}


@dataclass(frozen=True)
class Shares:
    """How one settled amount is split. ``server + origin + per_attester * attesters + burn``
    equals the amount exactly; the server keeps the rounding."""

    server: int
    origin: int
    per_attester: int
    attesters: int
    burn: int


@dataclass(frozen=True)
class FeeSplit:
    """Shares of a settled amount, in basis points of it.

    * ``origin_bps``: the origin or curator of the data served. Default 0.
    * ``attester_bps``: the attesters of the data, ``k`` of them, each owed
      :func:`~knitweb.token.mint.attester_fee` ``(amount, attester_bps, k)`` as in R4a. Default
      1,000, R4a's default.
    * ``burn_bps``: an optional burn share. **Default 0, an open owner decision.** There is no
      burn sink for query fees yet: :func:`distribute_local` refuses a non-zero burn share.
    * The server keeps the rest.
    """

    origin_bps: int = 0
    attester_bps: int = 1_000
    burn_bps: int = 0

    def __post_init__(self) -> None:
        for name in ("origin_bps", "attester_bps", "burn_bps"):
            _nonneg(getattr(self, name), name)
        if self.origin_bps + self.attester_bps + self.burn_bps > FEE_BPS:
            raise ValueError("the shares exceed the amount")

    def split(self, amount: int, attesters: int = 0) -> Shares:
        _nonneg(amount, "amount")
        _nonneg(attesters, "attesters")
        origin = amount * self.origin_bps // FEE_BPS
        each = attester_fee(amount, self.attester_bps, attesters) if attesters else 0
        burn = amount * self.burn_bps // FEE_BPS
        return Shares(amount - origin - each * attesters - burn, origin, each, attesters, burn)


def chain_queries(previous: str, cids: Iterable[str]) -> str:
    """The running hash after ``cids``: ``h = sha256(canonical([domain, h, cid]))`` per query."""
    h = previous
    for cid in cids:
        h = crypto.sha256(canonical.encode([QUERIES_DOMAIN, h, cid])).hex()
    return h


def _start(network: int, client: str, server: str) -> dict:
    return {"kind": RECEIPT_KIND, "network": network, "client": client, "server": server,
            "nonce": 0, "epoch": 0, "units": 0, "amount": 0, "queries": QUERIES_START}


def _advance(record: dict, meters: Sequence[QueryMeter], pricing: QueryPricing, epoch: int) -> dict:
    return dict(record, nonce=record["nonce"] + 1, epoch=epoch,
                units=record["units"] + len(meters),
                amount=record["amount"] + sum(pricing.fee(m) for m in meters),
                queries=chain_queries(record["queries"], [m.cid for m in meters]))


class QueryClient:
    """The client side of one (client, server) pair: signs a cumulative receipt per answer batch.

    A client signs a ``final`` answer only after it checked the answer's finality proof at the
    epoch it asked for (the light-client proof of #453). It signs a lower tier otherwise.
    """

    def __init__(self, priv: str, server_pub: str, *, network: int = MAINNET,
                 pricing: QueryPricing = QueryPricing()) -> None:
        self.priv = priv
        self.pub = crypto.public_from_private(priv)
        self.server_pub = server_pub
        self.pricing = pricing
        self.network = network
        self.last = _start(network, crypto.address(self.pub), crypto.address(server_pub))

    def pay(self, meters: Sequence[QueryMeter], *, epoch: int) -> Attestation:
        """Sign the receipt that adds ``meters`` (one or more answers) to the running totals."""
        if not meters:
            raise ValueError("a receipt covers at least one answer")
        _nonneg(epoch, "epoch")
        if epoch < self.last["epoch"]:
            raise ValueError("the epoch of a receipt never goes back")
        record = _advance(self.last, meters, self.pricing, epoch)
        envelope = attest(record, self.priv, author_field="client")
        self.last = record
        return envelope


@dataclass
class _Channel:
    client_pub: str
    last: dict                                   # the latest accepted receipt record
    last_env: Optional[Attestation] = None
    checked: Optional[Attestation] = None        # the latest receipt whose signature verified
    settled_amount: int = 0
    settled_epoch: int = -1
    refused: bool = False                        # a receipt signature failed: stop serving
    received: int = 0
    sampled: int = 0


@dataclass(frozen=True)
class Settlement:
    """One checkpoint's settlement of one client: the receipt, the Knit and the split."""

    client_pub: str
    epoch: int
    receipt: dict
    amount: int        # the Knit's amount: receipt.amount minus what was settled before
    knit: Knit
    shares: Shares


def _envelope_id(env: Attestation) -> bytes:
    return crypto.sha256(f"{canonical.cid(env.record)}|{env.author_pub}|{env.sig}".encode())


class ReceiptBook:
    """The server side: accepts receipts, samples their signatures, settles once per checkpoint.

    ``seed`` is a secret of this server (32 bytes or more). The sample is
    ``HMAC(seed, envelope id) < sample_bps``, so a client cannot predict which receipts are
    checked. ``credit`` bounds what the server risks: when the unchecked amount of a client would
    pass it, the next receipt is checked whatever the sample says. A receipt whose signature fails
    refuses the client, and settlement falls back to its last checked receipt.
    """

    def __init__(self, server_pub: str, *, seed: bytes, network: int = MAINNET,
                 pricing: QueryPricing = QueryPricing(), split: FeeSplit = FeeSplit(),
                 sample_bps: int = DEFAULT_SAMPLE_BPS, credit: int = DEFAULT_CREDIT) -> None:
        if not isinstance(seed, bytes) or len(seed) < 32:
            raise ValueError("seed must be a secret of at least 32 bytes")
        if not _int(sample_bps) or not 0 <= sample_bps <= FEE_BPS:
            raise ValueError("sample_bps must be in 0..10000")
        _nonneg(credit, "credit")
        self.server_pub = server_pub
        self.server = crypto.address(server_pub)
        self.network = network
        self.pricing = pricing
        self.split = split
        self.sample_bps = sample_bps
        self.credit = credit
        self._seed = seed
        self.channels: dict[str, _Channel] = {}

    def _sampled(self, env: Attestation) -> bool:
        draw = hmac.new(self._seed, _envelope_id(env), "sha256").digest()
        return int.from_bytes(draw[:8], "big") % FEE_BPS < self.sample_bps

    def receive(self, env: Attestation, served: Sequence[QueryMeter]) -> str:
        """Accept the receipt for the answers ``served`` since the last one.

        Returns ``"received"`` (structure and continuity hold) or ``"sampled"`` (its signature
        was also verified). Raises :class:`ReceiptError` when the receipt is malformed, does not
        continue the last one exactly, or, when checked, is not signed by the client.
        """
        record = env.record if isinstance(env, Attestation) else None
        if not isinstance(record, dict) or set(record) != RECEIPT_FIELDS \
                or record.get("kind") != RECEIPT_KIND:
            raise ReceiptError("malformed")
        if record["network"] != self.network:
            raise ReceiptError("wrong-network")
        if record["server"] != self.server:
            raise ReceiptError("not-for-this-server")
        try:
            client = crypto.address(env.author_pub)
        except (TypeError, ValueError):
            raise ReceiptError("malformed", "bad client key") from None
        if record["client"] != client:
            raise ReceiptError("malformed", "client is not the signing key")
        ch = self.channels.get(env.author_pub)
        if ch is None:
            ch = _Channel(env.author_pub, _start(self.network, client, self.server))
        if ch.refused:
            raise ReceiptError("refused", "an earlier receipt of this client did not verify")
        if not served:
            raise ReceiptError("malformed", "a receipt covers at least one answer")
        epoch = record["epoch"]
        if not _int(epoch) or epoch < ch.last["epoch"]:
            raise ReceiptError("not-continuous", "the epoch went back")
        if record != _advance(ch.last, served, self.pricing, epoch):
            raise ReceiptError("not-continuous", "nonce, units, amount or queries do not follow")

        must_check = record["amount"] - (ch.checked.record["amount"] if ch.checked else 0) > self.credit
        status = "received"
        if must_check or self._sampled(env):
            if not env.verify(author_field="client"):
                ch.refused = True
                self.channels[env.author_pub] = ch
                raise ReceiptError("bad-signature")
            ch.checked = env
            ch.sampled += 1
            status = "sampled"
        ch.last, ch.last_env = record, env
        ch.received += 1
        self.channels[env.author_pub] = ch
        return status

    def due(self, client_pub: str) -> int:
        """PLS-wei the latest receipt of ``client_pub`` adds to what was settled."""
        ch = self.channels.get(client_pub)
        return 0 if ch is None else ch.last["amount"] - ch.settled_amount

    def settle(self, client_pub: str, *, epoch: int, pay: Callable[[int], Knit],
               attesters: int = 0) -> Optional[Settlement]:
        """Settle ``client_pub``'s latest receipt at checkpoint ``epoch``, at most once per epoch.

        The receipt is verified in full first. If its signature fails, the client is refused and
        the last checked receipt is settled instead. ``pay(amount)`` must make the one Knit of
        ``amount`` from the client to this server and return it, fully signed. Returns ``None``
        when nothing is due or this epoch was settled already.
        """
        ch = self.channels.get(client_pub)
        if ch is None or epoch <= ch.settled_epoch:
            return None
        env = ch.last_env
        if env is not None and env is not ch.checked:
            if env.verify(author_field="client"):
                ch.checked = env
            else:
                ch.refused = True
                env = ch.checked
        if env is None:
            return None
        amount = env.record["amount"] - ch.settled_amount
        if amount <= 0:
            ch.settled_epoch = epoch
            return None
        knit = pay(amount)   # an unfunded escrow raises here, and nothing is settled
        if not (isinstance(knit, Knit) and knit.from_pub == client_pub
                and knit.to_pub == self.server_pub and knit.symbol == NATIVE
                and knit.amount == amount and knit.network == self.network
                and knit.from_sig and knit.to_sig):
            raise ReceiptError("bad-settlement", "pay() did not return the Knit of the amount due")
        ch.settled_amount = env.record["amount"]
        ch.settled_epoch = epoch
        return Settlement(client_pub, epoch, env.record, amount, knit,
                          self.split.split(amount, attesters))


def settle_local(book: ReceiptBook, client, server, *, epoch: int, timestamp: int,
                 attesters: int = 0) -> Optional[Settlement]:
    """Settle with two local :class:`~knitweb.ledger.node.AccountNode` s: the client's escrow
    account pays the server one Knit (``AccountNode.transfer_to``)."""
    return book.settle(client.pub, epoch=epoch, attesters=attesters,
                       pay=lambda amount: client.transfer_to(server, NATIVE, amount, timestamp))


def distribute_local(settlement: Settlement, server, *, origin=None, attesters: Sequence = (),
                     timestamp: int) -> list[Knit]:
    """Pay the origin's and the attesters' shares from the server's account, one Knit each.

    A non-zero burn share is refused before any Knit is made. A burn needs a sink that no key can
    spend, held by the web's witnesses as locks are, and whether to burn is an open owner
    decision. The default share is 0.
    """
    shares = settlement.shares
    if shares.burn:
        raise ValueError("a burn share has no sink yet (open owner decision); the default is 0")
    if shares.attesters != len(attesters):
        raise ValueError("pass one account per counted attester")
    if shares.origin and origin is None:
        raise ValueError("the split has an origin share: pass the origin's account")
    knits = []
    if shares.origin:
        knits.append(server.transfer_to(origin, NATIVE, shares.origin, timestamp))
    for account in attesters:
        if shares.per_attester:
            knits.append(server.transfer_to(account, NATIVE, shares.per_attester, timestamp))
    return knits
