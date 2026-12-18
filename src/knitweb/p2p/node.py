"""Stdlib asyncio P2P node for Phase 3 feed sync and Knit handshakes.

The full roadmap still leaves room for a py-libp2p backend once it is installable
in a sanctioned environment. This module is the proofable MVP available today:
static peers, canonical-CBOR frames, signed feed replication, conflict quarantine,
and a two-party Knit exchange over localhost.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, replace
from typing import Callable

from ..core import crypto
from ..core.activation import PROTOCOL_V2, Activation, low_s_required
from .anti_entropy import SyncRound
from .base_node import BaseNode
from ..fabric.checkpoint import (
    VOTE_KIND,
    Checkpoint,
    CheckpointError,
    CheckpointWitness,
    FinalityGadget,
)
from ..fabric.coop import BEACON_KIND, RECORDS_VERIFIED_KIND, CoopError, CoopVerifier
from ..fabric.state_snapshot import ATTESTATION_KIND as SNAPSHOT_ATTESTATION_KIND
from ..fabric.equivocation import (
    FALSE_ATTESTATION,
    FALSE_WORK,
    EquivocationReport,
    VoteSlashing,
    prove_equivocation,
    verify_equivocation_report,
)
from ..fabric.feed import (
    Feed,
    FeedHead,
    check_conflict,
    check_prefix_conflict,
    verify_entries,
)
from ..fabric.attest import Attestation
from ..fabric.feed_multiproof import prove_range, verify_range_multiproof
from ..ledger import knitweb as kw
from ..ledger.finality import (
    DEBIT_KIND,
    ISSUANCE_CREDIT_KIND,
    FinalityError,
    count_confirmations,
    count_issuance_confirmations,
)
from ..ledger.knit import Knit
from ..ledger.lock import (
    ATTESTER_BOND,
    RELEASE_KIND,
    Lock,
    bond_proof,
    confirm_release,
    count_lock_confirmations,
    count_release_confirmations,
    lock_funds,
    release_id,
    verify_exposure,
)
from ..ledger.node import AccountNode
from .addrbook import AddrBook
from .discovery import (
    MAX_PEX_INBOUND,
    PEER_EXCHANGE_KIND,
    addrbook_share_message,
    directory_from_peerbook,
    handle_peer_exchange,
    learn_peers,
    peers_from_records,
)
from .owner import resolve_owner, resolve_person
from .policing import police_equivocation_report
from .reputation import Offense
from .transport import PeerAddress, Transport, parse_peer_uri
from .wire import (
    WireError,
    attestation_from_record,
    attestation_to_record,
    equivocation_report_from_record,
    equivocation_report_to_record,
    feed_head_from_record,
    feed_head_to_record,
    knit_from_record,
    knit_to_record,
    multiproof_from_record,
    multiproof_to_record,
    vote_slashing_from_record,
)

__all__ = [
    "PeerAddress",
    "StaticPeerBook",
    "FeedReplica",
    "FeedSlice",
    "P2PError",
    "FeedConflictError",
    "AsyncioP2PNode",
]


class P2PError(RuntimeError):
    """Raised when the peer protocol refuses or cannot complete a request."""


class FeedConflictError(P2PError):
    """Raised when two signed feed histories prove equivocation."""


class StaticPeerBook:
    """Tiny static-peer registry; a real DHT can replace it behind this shape."""

    def __init__(self) -> None:
        self._peers: dict[str, PeerAddress] = {}

    def add(self, name: str, peer: PeerAddress) -> None:
        self._peers[name] = peer

    def get(self, name: str) -> PeerAddress:
        return self._peers[name]

    def all(self) -> dict[str, PeerAddress]:
        return dict(self._peers)


@dataclass(frozen=True)
class FeedReplica:
    """A verified remote feed state."""

    head: FeedHead
    entries: list[dict]


@dataclass(frozen=True)
class FeedSlice:
    """A verified contiguous slice ``[start, start+len(entries))`` of a signed feed.

    The slice is authenticated against the feed's *full* signed ``head`` by a range
    multiproof, so a peer trusts the entries exactly as much as the feed author
    without holding (or transferring) the whole log.
    """

    head: FeedHead
    start: int
    entries: list[dict]


class AsyncioP2PNode(BaseNode):
    """One Knitweb peer speaking the Phase 3 asyncio wire protocol."""

    # The asyncio _dispatch catches the P2P error family (plus wire/value);
    # FabricNode catches its own. Banned-branch frames_out: this node increments.
    _dispatch_errors = (P2PError, WireError, ValueError)
    _count_frames_out_on_banned = True

    def __init__(
        self,
        *,
        account: AccountNode | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        transport: Transport | None = None,
        extra_transports: list[Transport] | None = None,
        treasury=None,
        gadget: FinalityGadget | None = None,
        coop: CoopVerifier | None = None,
    ) -> None:
        super().__init__(
            host=host,
            port=port,
            transport=transport,
            extra_transports=extra_transports,
        )
        self.account = account
        # A ``token.mint.Treasury`` whose escrowed rewards this node releases on work
        # attestations (None: this node holds no escrow).
        self.treasury = treasury
        # A ``fabric.checkpoint.FinalityGadget`` fed by ``checkpoint-vote`` attestations (None:
        # this node tracks no checkpoints). With one, the account's witness set follows it.
        self.gadget = gadget
        # A ``fabric.coop.CoopVerifier`` fed by ``records-verified`` batches and answering
        # ``record-state`` (None: this node verifies every record itself, as before).
        self.coop = coop
        # Daemons that receive this node's checkpoint votes and slashing evidence.
        self.checkpoint_peers: list[PeerAddress] = []
        # A ``p2p.fastsync.SnapshotKeeper`` (``--snapshot-every``, #460): the state snapshots this
        # node cut and may serve (None: it writes and serves none; off by default).
        self.snapshots = None
        # This node's signed ``node-profile`` and its owner's ``node-delegation``
        # (:mod:`knitweb.p2p.owner`), sent along with the attestations it pushes.
        self.profile: dict | None = None
        self.delegation: dict | None = None
        # Owner = person (#411): with a scope, owners resolve only through a personhood anchor
        # signed by one of ``personhood_verifiers`` (``owner.resolve_person``). ``anchor`` is
        # this node's own anchor (wire map), sent along like the profile and delegation.
        self.personhood_scope: str | None = None
        self.personhood_verifiers: frozenset[str] = frozenset()
        self.anchor: dict | None = None
        # Attester PLS address -> owner id (owner DID, or ``person:<nullifier>``).
        self.owner_of: dict[str, str] = {}
        # PLS address -> the (profile, delegation[, anchor]) it was resolved from (persistence).
        self.owner_records: dict[str, tuple] = {}
        # Attester public key -> where to pay its fees (``pay_to`` of its attestations, #412).
        self.fee_routes: dict[str, PeerAddress] = {}
        self._fee_task: "asyncio.Task | None" = None
        # Witnessed issuance (#410). ``witness_peers`` are the daemons of the web's witness set
        # that this node asks to credit its released rewards and to attest the debits of Knits
        # it received. ``debit_witness`` (a ``ledger.finality.DebitWitness``) and
        # ``claim_check`` (a ``token.issuance.ClaimCheck``) make this node one of them.
        self.witness_peers: list[PeerAddress] = []
        self.debit_witness = None
        self.claim_check = None
        # The bootstrap allowance of a witness (a ``token.bootstrap.AllowanceCheck``): None, or
        # closed, and no allowance is credited here (G9).
        self.allowance_check = None
        self._claims: dict[str, Attestation] = {}        # issuance CID -> signed release claim
        self._answered: dict[str, set[str]] = {}         # subject -> witness peers that answered
        self._chase_task: "asyncio.Task | None" = None
        self._send_lock = asyncio.Lock()   # one outgoing Knit at a time (nonce order)
        # Catch-up (#447): the highest source epoch peers voted from, which tells the epoch
        # loop this node is behind, and the credit fetches of a witness that missed claims.
        self.sync_hint = 0
        self._credit_tasks: dict[str, asyncio.Task] = {}
        self._credit_asked: dict[str, float] = {}   # pub -> loop time of the last fetch
        # Locks and attester bonds (#439). ``bonds`` (a ``BondView``) holds the bond proofs this
        # node knows; ``lock_book`` the locks of a witness daemon; ``own_locks`` this node's own
        # locks (CID -> _OwnLock). With ``bond_amount`` the node keeps that much locked as its
        # attester bond, for ``bond_epochs`` checkpoint epochs at a time.
        self.bonds = None
        self.lock_book = None
        self.own_locks: dict[str, _OwnLock] = {}
        self.bond_amount = 0
        self.bond_epochs = 100
        # Protocol v2 (KIP-0002): the activation table of this web. From its epoch on, a new
        # signature that a message introduces must be low-s (``_high_s_refusal``). None: nothing
        # is refused, as before.
        self.activation: Activation | None = None
        # The dynamic bond of KIP-0004 (None: off, the static ``--attester-bond`` rules).
        # ``bond_schedule`` is a ``token.bond_policy.BondSchedule`` folded from ``bond_stats`` as
        # epochs finalise; ``epoch_of_ms(ms)`` maps a time to an epoch (None: no latency samples).
        self.bond_schedule = None
        self.bond_stats = None
        self.epoch_of_ms: Callable[[int], int] | None = None
        # Valid attestations per pending subject (Knit id or issuance CID), one per attester key.
        self.attestations: dict[str, dict[str, Attestation]] = {}
        self.feeds: dict[str, Feed] = {}
        self.replicas: dict[str, FeedReplica] = {}
        self.frozen_feeds: dict[str, str] = {}
        # Equivocation reports this node has built or ingested, keyed by feed,
        # so they can be re-gossiped as the additive ``equivocation-report`` kind.
        self.equivocation_reports: dict[str, EquivocationReport] = {}
        # Durably saves this node's state (the daemon sets it to its wallet + escrow
        # snapshot). :meth:`save_state` runs it before any acknowledgement that hands a
        # peer a claim on that state, so a crash never loses an acknowledged credit.
        self.persist: Callable[[], None] | None = None
        self.peerbook = StaticPeerBook()
        # The growing peer set: a PEX directory seeded from the hand-configured
        # StaticPeerBook. Peers learned over ``peer-exchange`` are merged here so the
        # node discovers endpoints beyond the ones typed in. Seeded from whatever the
        # peerbook holds at construction; ``bootstrap_peers`` re-seeds before dialing
        # so peers added after __init__ are included.
        self.peers = directory_from_peerbook(self.peerbook)
        # Eclipse-resistant peer selection (#63 -> live). The flat ``self.peers``
        # above stays the dedup/membership truth; ``self.addrbook`` is the bucketed
        # mirror the node SAMPLES from for dialing and PEX replies, so a PEX flood of
        # one source group cannot crowd an honest minority out of the dial set. It is
        # seeded with the same peerbook addresses (locally minted -> source=None) and
        # grows via ``learn_peers`` on every PEX merge. Construct it with a per-node
        # secret derived from this node's identity: deterministic (same node -> same
        # buckets, reproducible in tests) yet entirely LOCAL — it salts in-memory
        # bucket placement only and never enters a canonical record, a Knit, a
        # signature, or a CID.
        self.addrbook = AddrBook(self._addrbook_secret())
        for peer in self.peers.known():
            self.addrbook.add_new(peer, source=None)
        self._sync_witness_policy()

    def _addrbook_secret(self) -> bytes:
        """Per-node, off-record salt for AddrBook bucket placement.

        Derived from the node identity (the account pubkey when keyed, else the
        carrier host:port) via SHA-256 under a fixed local domain tag. This is a
        *local* value: it perturbs which in-memory bucket a learned address lands in
        so an attacker who does not know it cannot pre-compute collisions into one
        victim bucket. It is never hashed into a signed/canonical record — canonical
        bytes and every Knit CID are untouched.
        """
        identity = self._reporter_id  # account pubkey when keyed, else host:port
        return crypto.sha256(b"knitweb-addrbook-secret:v1|" + identity.encode("utf-8"))

    # -- server lifecycle -------------------------------------------------

    def start_anti_entropy(
        self,
        peers: "list[PeerAddress] | None" = None,
        *,
        feeds: "list[str] | None" = None,
        interval: int = 1,
        ceiling: int = 64,
        sleep=None,
    ) -> "asyncio.Task":
        """Launch the self-healing anti-entropy loop as a background task (#44).

        Opt-in: nothing runs until this is called, so a plain ``start()`` keeps
        its existing behaviour. The loop periodically re-bootstraps the peer
        directory and re-pulls every named feed, so a peer that fell out of the
        Web after a disconnect climbs back in and re-converges on reconnect.

        ``peers`` are dialed as PEX seeds each cycle (``None`` uses the configured
        peerbook); ``feeds`` are the feed ids to re-sync from those peers. The
        injected clock defaults to :func:`asyncio.sleep` (the prod clock); a test
        passes a virtual-clock ``sleep`` so convergence is deterministic with no
        real time. The schedule is the integer backoff from #43. The driver
        swallows a failed round, so a refusing/dropped peer never crashes the
        loop. Returns the background task.
        """
        return self._spawn_anti_entropy(
            self._anti_entropy_rounds(peers, feeds),
            interval=interval,
            ceiling=ceiling,
            sleep=sleep,
        )

    def _anti_entropy_rounds(
        self,
        peers: "list[PeerAddress] | None",
        feeds: "list[str] | None",
    ) -> "list[SyncRound]":
        seeds = peers  # None → bootstrap_peers falls back to the peerbook

        async def bootstrap_round() -> int:
            return await self.bootstrap_peers(seeds)

        rounds: list[SyncRound] = [bootstrap_round]
        for feed_id in feeds or []:
            rounds.append(self._make_feed_round(feed_id, seeds))
        return rounds

    def _make_feed_round(
        self, feed_id: str, seeds: "list[PeerAddress] | None"
    ) -> "SyncRound":
        async def feed_round() -> int:
            targets = seeds if seeds is not None else list(self.peerbook.all().values())
            pulled = 0
            for peer in targets:
                before = self._feed_length(feed_id)
                # A refusing/unreachable peer raises here; the driver treats a
                # cycle where *every* round raised as a failure and backs off,
                # but a single bad peer among several never sinks the round.
                try:
                    await self.sync_feed(peer, feed_id)
                except (P2PError, WireError, OSError):
                    continue
                pulled += max(0, self._feed_length(feed_id) - before)
            return pulled

        return feed_round

    def _feed_length(self, feed_id: str) -> int:
        replica = self._owned_or_replicated(feed_id)
        return replica.head.length if replica is not None else 0

    # -- local state ------------------------------------------------------

    def add_feed(self, feed: Feed) -> None:
        """Publish a local feed for peers to replicate."""
        self.feeds[feed.feed] = feed

    def _owned_or_replicated(self, feed_id: str) -> FeedReplica | None:
        if feed_id in self.feeds:
            feed = self.feeds[feed_id]
            return FeedReplica(head=feed.head(), entries=feed.entries)
        return self.replicas.get(feed_id)

    # -- feed sync --------------------------------------------------------

    async def sync_feed(self, peer: PeerAddress, feed_id: str) -> FeedReplica:
        """Fetch and verify a whole feed from ``peer``.

        Requests every entry (``count = null``). The full entry set is checked
        against the signed head via :func:`verify_entries`; ``merkle_nodes`` is
        empty because no slicing is needed when the reader holds the whole log.
        """
        msg = await self._roundtrip(peer, {
            "kind": "feed-request",
            "feed": feed_id,
            "start": 0,
            "count": None,
        })
        if msg.get("kind") == "error":
            raise P2PError(f"{msg.get('code')}: {msg.get('message')}")
        if msg.get("kind") != "feed-data":
            raise P2PError(f"unexpected response kind: {msg.get('kind')!r}")
        try:
            replica = self._replica_from_message(msg)
        except P2PError:
            # The peer served entries that don't match the signed head, or an
            # unsupported/forged proof: a stale-or-forged-proof offense.
            self.reputation.penalize(
                f"{peer.host}:{peer.port}", Offense.STALE_OR_FORGED_PROOF
            )
            raise
        before = self._feed_length(replica.head.feed)
        merged = self._merge_replica(replica)
        # sync_pulls counts entries newly woven into the local Web by a catch-up
        # pull — the post-merge length minus what was held before (0 when the
        # pull was a no-op or the replica lost a fork/length tie-break).
        added = merged.head.length - before
        if added > 0:
            self.metrics.incr("sync_pulls", added)
        return merged

    async def sync_feed_range(
        self, peer: PeerAddress, feed_id: str, start: int, count: int
    ) -> FeedSlice:
        """Fetch and verify a contiguous slice ``[start, start+count)`` from ``peer``.

        Transfers ``count`` entries plus an O(count + log n) range multiproof
        instead of the whole log, then verifies the slice against the feed's signed
        head with :func:`verify_range_multiproof`. This is partial replication for
        large feeds: a peer can authenticate any window without the full history.
        """
        if not isinstance(start, int) or isinstance(start, bool):
            raise P2PError("start must be int")
        if not isinstance(count, int) or isinstance(count, bool):
            raise P2PError("count must be int")
        if start < 0:
            raise P2PError("start must be non-negative")
        if count <= 0:
            raise P2PError("count must be positive")
        msg = await self._roundtrip(peer, {
            "kind": "feed-request",
            "feed": feed_id,
            "start": start,
            "count": count,
        })
        if msg.get("kind") == "error":
            raise P2PError(f"{msg.get('code')}: {msg.get('message')}")
        if msg.get("kind") != "feed-data":
            raise P2PError(f"unexpected response kind: {msg.get('kind')!r}")
        return self._slice_from_message(msg, start, count)

    def _replica_from_message(self, msg: dict) -> FeedReplica:
        head = feed_head_from_record(msg.get("head"))
        entries = msg.get("entries")
        if not isinstance(entries, list):
            raise P2PError("feed-data entries must be a list")
        if msg.get("merkle_nodes") != []:
            raise P2PError("full feed-data must not carry a partial proof")
        if not verify_entries(head, entries):
            raise P2PError("feed entries do not match signed head")
        return FeedReplica(head=head, entries=entries)

    def _slice_from_message(self, msg: dict, start: int, count: int) -> FeedSlice:
        head = feed_head_from_record(msg.get("head"))
        entries = msg.get("entries")
        if not isinstance(entries, list):
            raise P2PError("feed-data entries must be a list")
        if len(entries) != count:
            raise P2PError("peer returned a different number of entries than requested")
        proof = multiproof_from_record(msg.get("merkle_nodes"))
        if proof.start != start or proof.count != count:
            raise P2PError("multiproof does not cover the requested range")
        # The multiproof reconstructs the *signed* root from the slice + carried
        # siblings, so a verified slice is trusted as much as the feed author —
        # without ever holding the full log (O(count + log n), not O(length)).
        if not verify_range_multiproof(head, entries, proof):
            raise P2PError("feed slice does not match signed head")
        return FeedSlice(head=head, start=start, entries=entries)

    def _merge_replica(self, incoming: FeedReplica) -> FeedReplica:
        feed_id = incoming.head.feed
        if feed_id in self.frozen_feeds:
            raise FeedConflictError(self.frozen_feeds[feed_id])

        current = self._owned_or_replicated(feed_id)
        if current is not None:
            reason = self._conflict_reason(current, incoming)
            if reason is not None:
                self._consequence_on_conflict(current.head, incoming.head, reason)
                self.frozen_feeds[feed_id] = reason
                raise FeedConflictError(reason)
            if feed_id in self.feeds:
                return current
            if incoming.head.fork < current.head.fork:
                return current
            if (
                incoming.head.fork == current.head.fork
                and incoming.head.length < current.head.length
            ):
                return current

        self.replicas[feed_id] = incoming
        return incoming

    def _consequence_on_conflict(
        self, head_a: FeedHead, head_b: FeedHead, reason: str
    ) -> None:
        """Close the detect→prove→consequence loop for a detected feed conflict.

        If the two heads are a *check_conflict*-style equivocation (same
        ``(length, fork)``, different root), build a portable
        :class:`EquivocationReport`, file it for gossip, and feed it through
        :func:`police_equivocation_report` so the offending feed key is banned in
        this node's reputation ledger. A prefix conflict (a rewrite of an already
        signed prefix) is not a one-position double-sign, so it carries the graded
        ``FEED_CONFLICT`` penalty directly. The offending identity is the feed key.
        """
        report = prove_equivocation(head_a, head_b, reporter=self._reporter_id)
        if report is not None:
            self.equivocation_reports[report.feed] = report
            police_equivocation_report(self.reputation, report)
            return
        # Prefix conflict: provably bad, but not a single-position equivocation.
        self.reputation.penalize(head_a.feed, Offense.FEED_CONFLICT)

    @property
    def _reporter_id(self) -> str:
        """Identity this node stamps onto equivocation reports it authors."""
        if self.account is not None:
            return self.account.pub
        return f"{self.host}:{self.port}"

    @staticmethod
    def _conflict_reason(a: FeedReplica, b: FeedReplica) -> str | None:
        if check_conflict(a.head, b.head):
            return "same feed signed two roots at the same length/fork"
        if a.head.length <= b.head.length:
            if check_prefix_conflict(a.head, b.head, b.entries):
                return "longer feed rewrote an already-signed prefix"
        else:
            if check_prefix_conflict(b.head, a.head, a.entries):
                return "shorter feed conflicts with the stored prefix"
        return None

    # -- peer discovery (PEX) ---------------------------------------------

    @staticmethod
    def _pex_source(source_id: "str | None") -> "PeerAddress | None":
        """The addrbook *source* for addresses advertised by reputation key ``source_id``.

        A ``tcp:<ip>`` sender keys on its remote IP (so its advertisements bucket by its
        own /16 group); a ``relay:<mailbox>`` sender keys per mailbox; a PROVEN
        ``node:<pubkey>`` keys on a stable per-identity group so a relay sender that
        rotates its self-asserted reply-to mailbox cannot mint unlimited distinct source
        groups and spray every new-table bucket (#100/#161) — all of one identity's
        rotated mailboxes collapse to the ONE ``name:node:;id=<pubkey>`` group. Absent /
        unidentified stays ``None`` = locally-heard. This is what makes the source-group
        eclipse defence actually engage on the inbound path (#94/#100).
        """
        if not isinstance(source_id, str):
            return None
        if source_id.startswith("tcp:"):
            host = source_id[4:]
            return PeerAddress(host, 0) if host else None
        if source_id.startswith("relay:"):
            mailbox = source_id[6:]
            return PeerAddress(transport="relay", params={"mailbox": mailbox}) if mailbox else None
        if source_id.startswith("node:"):
            pubkey = source_id[5:]
            return PeerAddress(transport="node", params={"id": pubkey}) if pubkey else None
        return None

    def _handle_peer_exchange(self, msg: dict, source_id: "str | None" = None) -> dict:
        """Inbound ``peer-exchange``: merge the sender's peers, reply with ours.

        Carrier-agnostic — this is reached from :meth:`_dispatch` whether the request
        arrived over a TCP stream or a relay mailbox, and the reply frame bytes are
        identical either way. The freshly-advertised peers are mirrored into the bucketed
        :attr:`addrbook` **keyed on the advertiser's source group** (``source_id``), which
        is the heart of the eclipse defence: an attacker who floods addresses over one
        connection shares one source group, so its addresses compete for a bounded set of
        buckets and cannot crowd an honest minority out of :meth:`AddrBook.sample`. The
        reply share is likewise drawn from :func:`addrbook_share_message` (source-group
        diverse, tried-biased). Fixes #94 — previously these were learned as locally-heard
        (``source=None``), collapsing every advertiser into one group and neutering the
        new-table defence.
        """
        try:
            handle_peer_exchange(self.peers, msg)  # validate + merge into the flat truth
        except (ValueError, WireError) as exc:
            return self._error("bad-peer-exchange", str(exc))
        # Mirror into the bucketed book with first-source-wins (the `not in` guard keeps a
        # peer's bucket keyed on its FIRST-heard source — re-adding under a different source
        # would double-place it across buckets and dilute the defence):
        #  1. peers advertised in THIS message → keyed on the advertiser's source group (#94),
        #     added first so their source-group placement wins;
        #  2. any remaining directory peers (e.g. hand-added via `peers.add`) → locally-heard.
        source = self._pex_source(source_id)
        for peer in peers_from_records((msg.get("peers") or [])[:MAX_PEX_INBOUND]):
            if peer not in self.addrbook:
                self.addrbook.add_new(peer, source=source)
        for peer in self.peers.known():
            if peer not in self.addrbook:
                self.addrbook.add_new(peer, source=None)
        return addrbook_share_message(self.addrbook)

    async def bootstrap_peers(
        self, seeds: "list[PeerAddress] | None" = None, *, reached: "list[PeerAddress] | None" = None
    ) -> int:
        """Dial seed peers, exchange known peers, and grow the directory.

        Re-seeds the directory from the current ``StaticPeerBook`` (so peers added
        after construction are included), then runs one PEX round against each seed
        (the peerbook's peers by default): send our share, merge the reply. Returns
        the total number of *newly* learned peers across all seeds.

        Routes through the shared :class:`Dialer`, so a ``tcp://`` seed and a
        ``relay://`` seed are dialed over their own carriers with identical frame
        bytes — discovery is carrier-independent. A seed that errors or returns a
        non-PEX reply is skipped without aborting the whole round — including a seed
        whose transport tag has no carrier registered here (e.g. a ``relay://`` seed
        on a node started without ``--relay``): :class:`Dialer` raises ``ValueError``
        for that, caught alongside the carrier-level errors, exactly as
        :meth:`knitweb.p2p.checkpoint_duty.CheckpointDuty._send` already does for the
        same reason.

        ``reached``, if given, has every seed that actually answered the round trip
        appended to it, in dial order — regardless of whether it returned a usable PEX
        reply. A caller that needs to tell an operator which of several configured
        bootstrap peers were up (``pulse node --bootstrap-peers``) reads this instead of
        the ``int`` return, which conflates "no new peer" with "unreachable".
        """
        # Re-seed BOTH the flat directory and the bucketed book from the peerbook
        # (locally-minted addresses -> source=None) so peers typed in after
        # construction are dialable and bucketed.
        learn_peers(self.peers, self.addrbook, list(self.peerbook.all().values()), source=None)
        targets = seeds if seeds is not None else list(self.peerbook.all().values())
        learned = 0
        for seed in targets:
            # Advertise a diversity-spread sample (not the flat first-k) so a flooded
            # group cannot dominate what we push to seeds either.
            request = addrbook_share_message(self.addrbook)
            try:
                reply = await self._roundtrip(seed, request)
            except (P2PError, WireError, OSError, ValueError):
                # An unreachable or misbehaving seed — or one this node simply cannot
                # dial (no carrier registered for its transport) — must not sink the
                # bootstrap for every other seed.
                continue
            # The roundtrip succeeded: this seed is a peer we actually reached, so
            # promote it into the *tried* table (Bitcoin-addrman test-before-evict).
            self.addrbook.mark_tried(seed)
            if reached is not None:
                reached.append(seed)
            if reply.get("kind") != PEER_EXCHANGE_KIND:
                continue
            try:
                # Ingest the reply's peers into BOTH layers, keyed on the advertising
                # ``seed`` as the PEX source. THIS is the eclipse defence on the live
                # path: every address a flooding seed pushes shares that seed's source
                # group, so they compete for a bounded set of new-table buckets and
                # cannot crowd an honest minority out of the dial sample.
                #
                # Cap the reply BEFORE parsing — mirroring bootstrap_round (#95) and
                # handle_peer_exchange — so a single malicious bootstrap reply cannot
                # contribute more than MAX_PEX_INBOUND learned entries (#98). The
                # dir-size/static-floor eviction below stays as the second line of
                # defence; this is the per-reply bound the live path was missing.
                truncated = (reply.get("peers") or [])[:MAX_PEX_INBOUND]
                peers = peers_from_records(truncated)
            except (ValueError, WireError):
                continue
            learned += learn_peers(self.peers, self.addrbook, peers, source=seed)
        return learned

    # -- equivocation gossip ----------------------------------------------

    async def gossip_equivocation_report(
        self, peer: PeerAddress, report: EquivocationReport
    ) -> bool:
        """Send a proven equivocation report to ``peer``; return its accept ack.

        The receiver re-verifies the report from its own bytes before acting, so a
        forged or tampered report is rejected with no consequence on its end.
        """
        msg = await self._roundtrip(
            peer,
            {
                "kind": "equivocation-report",
                "report": equivocation_report_to_record(report),
            },
        )
        if msg.get("kind") == "error":
            raise P2PError(f"{msg.get('code')}: {msg.get('message')}")
        return msg.get("kind") == "equivocation-ack"

    def _handle_equivocation_report(self, msg: dict) -> dict:
        """Ingest a gossiped equivocation report: verify, ban, and freeze locally."""
        try:
            report = equivocation_report_from_record(msg.get("report"))
        except WireError as exc:
            return self._error("bad-report", str(exc))
        if not verify_equivocation_report(report):
            return self._error("unverified-report", "report does not prove equivocation")
        police_equivocation_report(self.reputation, report)
        self.equivocation_reports[report.feed] = report
        self.frozen_feeds.setdefault(
            report.feed, "ingested a verified equivocation report for this feed"
        )
        return {"kind": "equivocation-ack", "feed": report.feed}

    def _serve_feed(self, msg: dict) -> dict:
        feed_id = msg.get("feed")
        if not isinstance(feed_id, str):
            return self._error("bad-request", "feed must be str")
        start = msg.get("start")
        count = msg.get("count")
        if not isinstance(start, int) or isinstance(start, bool):
            return self._error("bad-request", "start must be int")
        if not (count is None or (isinstance(count, int) and not isinstance(count, bool))):
            return self._error("bad-request", "count must be int or null")
        if feed_id in self.frozen_feeds:
            return self._error("frozen-feed", self.frozen_feeds[feed_id])
        replica = self._owned_or_replicated(feed_id)
        if replica is None:
            return self._error("unknown-feed", feed_id)

        head = replica.head
        if count is None:
            # Whole-feed request: only the canonical full log (start at 0) is served
            # this way; the entries verify directly against the signed head.
            if start != 0:
                return self._error(
                    "unsupported-range", "whole-feed request must start at 0"
                )
            return {
                "kind": "feed-data",
                "head": feed_head_to_record(head),
                "entries": replica.entries,
                "merkle_nodes": [],
            }

        # Range request: serve the slice plus a shared-path multiproof so the peer
        # can verify it against the signed head without the full log.
        if count <= 0:
            return self._error("bad-request", "count must be positive")
        if start < 0 or start + count > head.length:
            return self._error(
                "unsupported-range",
                f"range [{start},{start + count}) out of bounds for length {head.length}",
            )
        proof = prove_range(replica.entries, start, count)
        return {
            "kind": "feed-data",
            "head": feed_head_to_record(head),
            "entries": replica.entries[start : start + count],
            "merkle_nodes": multiproof_to_record(proof),
        }

    # -- Knit handshake ---------------------------------------------------

    async def send_knit(
        self,
        peer: PeerAddress,
        to_pub: str,
        symbol: str,
        amount: int,
        timestamp: int,
    ) -> Knit:
        """Propose, finalize, and locally apply a Knit with ``peer``.

        Sends from one node run one at a time: each signs the account's next nonce, so two at
        once (an attester fee and a payment) would sign the same nonce.
        """
        async with self._send_lock:
            return await self._send_knit(peer, to_pub, symbol, amount, timestamp)

    async def _send_knit(
        self, peer: PeerAddress, to_pub: str, symbol: str, amount: int, timestamp: int
    ) -> Knit:
        if self.account is None:
            raise P2PError("node has no account")
        if amount <= 0:
            raise P2PError("amount must be positive")
        if self.account.balance(symbol) < amount:
            raise P2PError("overdraft: local balance is too low")
        proposed = self.account.propose(to_pub, symbol, amount, timestamp)
        msg = await self._roundtrip(peer, {
            "kind": "knit-proposal",
            "knit": knit_to_record(proposed),
        })
        if msg.get("kind") == "error":
            raise P2PError(f"{msg.get('code')}: {msg.get('message')}")
        if msg.get("kind") != "knit-accepted":
            raise P2PError(f"unexpected response kind: {msg.get('kind')!r}")
        signed = knit_from_record(msg.get("knit"))
        ok, reason = kw.validate_knit(signed, self.account.network)
        if not ok:
            raise P2PError(f"receiver returned invalid knit: {reason}")
        final = await self._roundtrip(peer, {
            "kind": "knit-finalize",
            "knit": knit_to_record(signed),
        })
        if final.get("kind") == "error":
            raise P2PError(f"{final.get('code')}: {final.get('message')}")
        if final.get("kind") != "knit-finalized":
            raise P2PError(f"unexpected response kind: {final.get('kind')!r}")
        finalized = knit_from_record(final.get("knit"))
        if finalized != signed:
            raise P2PError("peer finalized a different knit")
        self.account.apply_sent(finalized)
        self.save_state()  # the payee holds our signature: keep the debit
        return finalized

    def save_state(self) -> None:
        """Durably save this node's state through :attr:`persist` (no-op when unset)."""
        if self.persist is not None:
            self.persist()

    def _handle_knit_proposal(self, msg: dict) -> dict:
        if self.account is None:
            return self._error("no-account", "peer cannot accept knits")
        try:
            knit = knit_from_record(msg.get("knit"))
            refusal = self._high_s_refusal(knit.from_sig)
            if refusal is not None:
                return refusal
            self._validate_incoming_proposal(knit)
            signed = self.account.accept(knit)
            ok, reason = kw.validate_knit(signed, self.account.network)
            if not ok:
                return self._error("invalid-knit", reason)
            return {"kind": "knit-accepted", "knit": knit_to_record(signed)}
        except (ValueError, WireError) as exc:
            return self._error("invalid-knit", str(exc))

    def _handle_knit_finalize(self, msg: dict) -> dict:
        if self.account is None:
            return self._error("no-account", "peer cannot finalize knits")
        try:
            knit = knit_from_record(msg.get("knit"))
            if knit.to_pub != self.account.pub:
                return self._error("invalid-knit", "knit is not addressed to this peer")
            refusal = self._high_s_refusal(knit.to_sig)
            if refusal is not None:
                return refusal
            ok, reason = kw.validate_knit(knit, self.account.network)
            if not ok:
                return self._error("invalid-knit", reason)
            nonce_key = (knit.from_pub, knit.network, knit.from_nonce)
            if nonce_key in self.account.received_nonces:
                return self._error("duplicate-nonce", "sender nonce already finalized")
            self.account.apply_received(knit)
        except (ValueError, WireError) as exc:
            return self._error("invalid-knit", str(exc))
        try:
            self.save_state()  # persist before acknowledging: the payer debits on this reply
        except (OSError, ValueError) as exc:  # a disk error or a store refusal
            self.account.pending.pop(knit.id, None)
            self.account.received_nonces.discard(nonce_key)
            return self._error("persist-failed", str(exc))
        if knit.id in self.account.pending:
            self._kick_witnesses()   # ask the witnesses to attest the payer's debit
        return {"kind": "knit-finalized", "knit": knit_to_record(knit)}

    def _validate_incoming_proposal(self, knit: Knit) -> None:
        if knit.to_pub != self.account.pub:
            raise ValueError("knit is not addressed to this peer")
        if knit.network != self.account.network:
            raise ValueError(
                f"wrong network: knit {knit.network} != expected {self.account.network}"
            )
        if knit.to_sig is not None:
            raise ValueError("proposal already carries receiver signature")
        if not knit.from_sig:
            raise ValueError("proposal is missing sender signature")
        if knit.amount <= 0:
            raise ValueError("amount must be positive")
        if knit.from_pub == knit.to_pub:
            raise ValueError("sender and receiver must differ")
        if not crypto.verify(knit.from_pub, knit.signing_bytes, knit.from_sig):
            raise ValueError("invalid sender signature")

    # -- attestations -----------------------------------------------------

    def learn_owner(
        self,
        profile: dict,
        delegation: dict,
        *,
        anchor: dict | None = None,
        now_ms: int | None = None,
    ) -> str | None:
        """Record the owner of the node behind ``profile`` if its records verify.

        Returns the owner id, or ``None`` when the records do not verify (the owner stays
        unknown). With a ``personhood_scope`` the owner is ``person:<nullifier>`` and needs a
        valid ``anchor``; without one it is the delegation's owner DID. ``now_ms`` defaults
        to the current time in milliseconds.
        """
        if now_ms is None:
            now_ms = time.time_ns() // 1_000_000
        if self.personhood_scope is None:
            resolved = resolve_owner(profile, delegation, now_ms)
            records: tuple = (profile, delegation)
        else:
            resolved = resolve_person(profile, delegation, anchor, now_ms,
                                      scope=self.personhood_scope,
                                      verifiers=self.personhood_verifiers)
            records = (profile, delegation, anchor)
        if resolved is None:
            return None
        address, owner = resolved
        self.owner_of[address] = owner
        self.owner_records[address] = records
        return owner

    async def send_attestation(
        self, peer: PeerAddress, att, *, checkpoints: "list[Checkpoint] | tuple" = ()
    ) -> str:
        """Push a signed witness, work or checkpoint attestation to ``peer``; return the ack status.

        The status is ``"pending"`` (kept, not enough yet), ``"duplicate"`` (this attester
        was already counted for the subject), ``"confirmed"`` (a pending credit became
        spendable) or ``"released"`` (an escrowed reward was paid out). A ``checkpoint-vote``
        returns ``"kept"``, ``"duplicate"`` or ``"slashable"``; ``checkpoints`` carries the
        checkpoint records it needs, oldest first. When this node has a ``profile`` and
        ``delegation`` (and an ``anchor``), they ride along so the receiver can resolve its owner.
        """
        msg = {"kind": "attestation", "attestation": attestation_to_record(att)}
        if checkpoints:
            msg["checkpoints"] = [cp.to_record() for cp in checkpoints]
        if self.profile is not None and self.delegation is not None:
            msg["profile"] = self.profile
            msg["delegation"] = self.delegation
            if self.anchor is not None:
                msg["anchor"] = self.anchor
        if self.port:  # where a releasing treasury pays this node's attester fee
            msg["pay_to"] = self.address.uri()
        if self.bonds is not None and att.record.get("kind") == "pls-work-attestation":
            proofs = self.bonds.proofs_of(att.author_pub, self._finalised_epoch())
            if proofs:   # this attester's bond, so that its attestation counts (#439)
                msg["bonds"] = proofs
        reply = await self._roundtrip(peer, msg)
        if reply.get("kind") == "error":
            raise P2PError(f"{reply.get('code')}: {reply.get('message')}")
        if reply.get("kind") != "attestation-ack":
            raise P2PError(f"unexpected response kind: {reply.get('kind')!r}")
        return reply.get("status")

    def _handle_attestation(self, msg: dict) -> dict:
        """Keep a pushed attestation for a subject this node holds pending, then settle.

        A ``knit-debit`` attestation counts toward the quorum that confirms a pending
        received Knit. A ``pls-work-attestation`` counts toward releasing an escrowed
        reward. Only verified attestations are kept, at most one per attester key and
        subject, so a repeated or re-signed attestation never counts twice.
        """
        try:
            att = attestation_from_record(msg.get("attestation"))
        except WireError as exc:
            return self._error("bad-attestation", str(exc))
        refusal = self._high_s_refusal(att.sig)
        if refusal is not None:
            return refusal
        kind = att.record.get("kind")
        if kind == ISSUANCE_CREDIT_KIND:
            return self._keep_issuance_credit(att)
        if kind == DEBIT_KIND and att.record.get("knit") in self.own_locks:
            return self._keep_lock_debit(att)
        if kind == RELEASE_KIND:
            return self._keep_lock_release(att)
        if kind == DEBIT_KIND:
            return self._keep_debit_attestation(att)
        if kind == VOTE_KIND:
            return self._keep_checkpoint_vote(att, msg)
        if kind == SNAPSHOT_ATTESTATION_KIND:
            return self._keep_snapshot_attestation(att)
        if kind in (RECORDS_VERIFIED_KIND, BEACON_KIND):
            return self._keep_records_verified(att)
        from ..token.mint import WORK_ATTESTATION_KIND  # deferred: token.mint imports p2p

        if kind == WORK_ATTESTATION_KIND:
            return self._keep_work_attestation(att, msg)
        return self._error("bad-attestation", f"unknown attestation kind: {kind!r}")

    def _keep(self, subject: str, att: Attestation) -> str:
        kept = self.attestations.setdefault(subject, {})
        if att.author_pub in kept:
            return "duplicate"
        kept[att.author_pub] = att
        return "pending"

    def _keep_debit_attestation(self, att: Attestation) -> dict:
        knit_id = att.record.get("knit")
        account = self.account
        if self._double_debit(att):
            return {"kind": "attestation-ack", "subject": knit_id, "status": "slashable"}
        knit = None
        if account is not None and isinstance(knit_id, str):
            knit = account.pending.get(knit_id)
        if knit is None:
            return self._error("unknown-subject", "no pending knit with this id")
        policy = account.finality
        if policy is None or count_confirmations(knit, [att], policy) != 1:
            return self._error("bad-attestation", "not a trusted witness attestation for this knit")
        status = self._keep(knit_id, att)
        kept = self.attestations[knit_id].values()
        if status == "pending" and count_confirmations(knit, kept, policy) >= policy.required:
            account.confirm_received(knit_id, kept)
            del self.attestations[knit_id]
            status = "confirmed"
            try:
                self.save_state()
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
        return {"kind": "attestation-ack", "subject": knit_id, "status": status}

    def _keep_work_attestation(self, att: Attestation, msg: dict) -> dict:
        cid = att.record.get("issuance")
        treasury = self.treasury
        if treasury is None or not isinstance(cid, str) or cid not in treasury.pending_rewards:
            return self._error("unknown-subject", "no escrowed reward for this issuance")
        profile, delegation = msg.get("profile"), msg.get("delegation")
        if isinstance(profile, dict) and isinstance(delegation, dict):
            anchor = msg.get("anchor")
            self.learn_owner(profile, delegation,
                             anchor=anchor if isinstance(anchor, dict) else None)
        attester = att.record.get("attester")
        if not isinstance(attester, str) or attester not in self.owner_of:
            return self._error("unknown-owner", "the attester's owner is not known")
        if not att.verify(author_field="attester"):
            return self._error("bad-attestation", "attestation is not signed by its attester")
        learned = self.learn_bonds(msg.get("bonds"))
        if learned:
            try:
                self.save_state()   # a claim built later needs these proofs
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
        pay_to = msg.get("pay_to")
        if isinstance(pay_to, str):
            try:
                self.fee_routes[att.author_pub] = parse_peer_uri(pay_to)
            except ValueError:
                pass
        status = self._keep(cid, att)
        kept = self.attestations[cid].values()
        # A new bond proof can make an attestation kept earlier count (#439).
        if (status == "pending" or learned) and \
                treasury.release(cid, kept, self.owner_of) is not None:
            del self.attestations[cid]
            status = "released"
            try:
                self.save_state()
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
            if treasury.witnessed:
                self._kick_witnesses()   # credited, and fees payable, once the witnesses agree
            else:
                self._pay_fees_soon()
        return {"kind": "attestation-ack", "subject": cid, "status": status}

    def _pay_fees_soon(self) -> None:
        treasury = self.treasury
        if treasury.fees_owed and (self._fee_task is None or self._fee_task.done()):
            self._fee_task = asyncio.get_running_loop().create_task(self.pay_attester_fees())

    # -- witnessed issuance (#410) -----------------------------------------

    def _keep_issuance_credit(self, att: Attestation) -> dict:
        """Count a witness's ``issuance-credit`` toward a reward awaiting the witnesses."""
        cid = att.record.get("issuance")
        treasury, account = self.treasury, self.account
        if (treasury is None or account is None or not isinstance(cid, str)
                or cid not in treasury.awaiting_witness):
            return self._error("unknown-subject", "no reward awaits the witnesses for this issuance")
        amount, policy = treasury.awaiting_witness[cid].amount, account.finality
        if policy is None or count_issuance_confirmations(
                cid, account.pub, amount, account.network, [att], policy) != 1:
            return self._error("bad-attestation", "not a trusted witness credit for this issuance")
        status = self._keep(cid, att)
        if status == "pending" and treasury.confirm_issuance(
                cid, self.attestations[cid].values()) is not None:
            del self.attestations[cid]
            status = "issued"
            try:
                self.save_state()
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
            self._pay_fees_soon()
        return {"kind": "attestation-ack", "subject": cid, "status": status}

    def _release_claim(self, cid: str) -> "Attestation | None":
        """The signed release claim of a reward awaiting the witnesses (built once, kept)."""
        claim = self._claims.get(cid)
        if claim is not None:
            return claim
        from ..token.issuance import claim_record, sign_claim  # deferred: token imports p2p

        inputs = self.treasury.release_inputs(cid)
        if inputs is None:
            return None
        issuance, worker, consumer, job_cid, settlement, atts = inputs
        units = atts[0].record.get("units") if atts else None
        if not isinstance(units, int):
            return None   # attesters that do not sign units cannot back a claim
        addresses = [consumer, issuance.worker, *(a.record.get("attester") for a in atts)]
        owners = [list(self.owner_records[a]) for a in dict.fromkeys(addresses)
                  if a in self.owner_records]
        bonds = None
        if self.treasury.bonded is not None and self.bonds is not None:
            epoch = self._finalised_epoch() + BOND_MARGIN
            bonds = [p for a in atts for p in self.bonds.proofs_of(a.author_pub, epoch)]
        claim = sign_claim(claim_record(
            issuance, worker_pub=worker.pub, job_cid=job_cid, consumer=consumer, units=units,
            network=worker.network, settlement=settlement, attestations=atts, owners=owners,
            bonds=bonds,
        ), worker.priv)
        self._claims[cid] = claim
        return claim

    def _kick_witnesses(self) -> None:
        """Start a round of :meth:`chase_witnesses` unless one is running."""
        if not self.witness_peers:
            return
        if self._chase_task is None or self._chase_task.done():
            self._chase_task = asyncio.get_running_loop().create_task(self.chase_witnesses())

    async def chase_witnesses(self) -> int:
        """Ask the witness peers for what this node waits on; return the attestations kept.

        For every reward awaiting the witnesses it sends the signed release claim
        (``issuance-claim``), and for every pending received Knit a ``debit-request``. Each goes
        only to the witness peers that have not answered it yet, claims in the order of the
        consumers' nonces, so no witness is asked twice for an answer it gave. A claim keeps
        going to the witnesses that missed it after the reward was credited, while this process
        runs, so a witness that was offline catches up; it is dropped once all answered.
        """
        if not self.witness_peers:
            return 0
        treasury, account = self.treasury, self.account
        if treasury is not None and treasury.witnessed:
            for cid in treasury.awaiting_witness:
                self._release_claim(cid)
        live_debits = set(account.pending) if account is not None else set()
        lock_requests = self._lock_requests()
        live_locks = {subject for subject, _ in lock_requests}
        for subject in list(self._answered):
            if subject not in self._claims and subject not in live_debits \
                    and subject not in live_locks:
                del self._answered[subject]
        claims = sorted(self._claims.items(), key=lambda kv: _claim_order(kv[1]))
        requests = lock_requests + [
            (cid, {"kind": "issuance-claim", "claim": attestation_to_record(c)})
            for cid, c in claims]
        if account is not None:
            requests += [(kid, {"kind": "debit-request", "knit": knit_to_record(k)})
                         for kid, k in sorted(account.pending.items(),
                                              key=lambda kv: kv[1].from_nonce)]
        counts = await asyncio.gather(*(self._ask_witness(peer, requests)
                                        for peer in self.witness_peers))
        for cid in list(self._claims):
            if self._answered.get(cid, set()) >= {p.uri() for p in self.witness_peers}:
                del self._claims[cid]
                del self._answered[cid]
        return sum(counts)

    async def _ask_witness(self, peer: PeerAddress, requests) -> int:
        """Send ``peer`` every request it has not answered, in order; keep what it attests."""
        kept, key = 0, peer.uri()
        for subject, msg in requests:
            answered = self._answered.setdefault(subject, set())
            if key in answered:
                continue
            try:
                reply = await self._roundtrip(peer, msg)
            except (P2PError, WireError, OSError, asyncio.TimeoutError):
                return kept   # unreachable now: try again next round
            if reply.get("kind") != "witness-attestation":
                if reply.get("code") in ("bad-claim", "bad-knit", "not-a-witness", "bad-lock",
                                         "lock-burned", "high-s-signature"):
                    answered.add(key)   # a final answer: do not ask this peer again
                continue      # refused for now (for example a nonce it has not seen yet)
            answered.add(key)
            try:
                att = attestation_from_record(reply.get("attestation"))
            except WireError:
                continue
            status = self._handle_attestation({"attestation": attestation_to_record(att)})
            if status.get("kind") == "attestation-ack":
                kept += 1
        return kept

    def _handle_issuance_claim(self, msg: dict) -> dict:
        """As a witness: check a release claim, credit it in the view, persist, attest.

        The claim may also be an authority-signed ``bootstrap-issuance`` record
        (:mod:`knitweb.token.bootstrap`), answered the same way.
        """
        raw = msg.get("claim")
        if isinstance(raw, dict) and isinstance(raw.get("record"), dict) \
                and raw["record"].get("kind") == "bootstrap-issuance":
            return self._handle_allowance_claim(raw)
        if self.debit_witness is None or self.claim_check is None:
            return self._error("not-a-witness", "this node is not a witness of the web")
        from ..token.issuance import ClaimError, witness_claim  # deferred: token imports p2p

        check = self.claim_check
        if check.bonds is not None and self.account is not None and self.account.finality:
            check = replace(check, witnesses=self.account.finality)   # the set in force now
        try:
            claim = attestation_from_record(msg.get("claim"))
        except WireError as exc:
            return self._error("bad-claim", str(exc))
        refusal = self._high_s_refusal(claim.sig)   # the outer signature only; see _high_s_refusal
        if refusal is not None:
            return refusal
        try:
            before = self.debit_witness.minted
            credit = witness_claim(self.debit_witness, claim, check)
            if self.debit_witness.minted > before:   # a new credit, not a resent one
                self._note_job(credit.record["issuance"], claim.record["issuance"],
                               credit.record["amount"])
        except WireError as exc:
            return self._error("bad-claim", str(exc))
        except ClaimError as exc:   # the web may have credited it while this view could not
            self._want_credits(_claim_parties(msg.get("claim")))
            return self._error("bad-claim", str(exc))
        except FinalityError as exc:   # a short view: fetch what it missed, answer next round
            self._want_credits(_claim_parties(msg.get("claim")))
            return self._error("refused", str(exc))
        return self._witness_reply(credit)

    def _handle_allowance_claim(self, raw: dict) -> dict:
        """As a witness: check a bootstrap allowance, credit it in the view, persist, attest."""
        if self.debit_witness is None:
            return self._error("not-a-witness", "this node is not a witness of the web")
        check = self.allowance_check
        if check is None or check.closed_reason is not None:
            return self._error("bad-claim", "the bootstrap allowance is closed on this node")
        from ..token.bootstrap import AllowanceError, witness_allowance  # deferred: token imports p2p

        try:
            credit = witness_allowance(self.debit_witness, attestation_from_record(raw), check)
        except (WireError, AllowanceError) as exc:
            return self._error("bad-claim", str(exc))
        except FinalityError as exc:   # an earlier record is missing, or the cap: not credited
            return self._error("refused", str(exc))
        return self._witness_reply(credit)

    async def redeem_allowance(self, att: Attestation, check) -> bool:
        """Credit a bootstrap allowance to this node's wallet; ``False`` if it was credited before.

        Sends the authority-signed record (``issuance-claim``) to every witness peer, keeps the
        ``issuance-credit`` each one returns, and credits the wallet once a quorum of the
        witnesses did (:func:`knitweb.token.bootstrap.confirm_allowance`). ``check`` holds the
        web's allowance rules. Raises :class:`~knitweb.ledger.finality.FinalityError` when no
        quorum credited it (yet), and ``AllowanceError`` for a record that does not verify.
        """
        from ..token.bootstrap import confirm_allowance  # deferred: token imports p2p

        if self.account is None:
            raise P2PError("this node has no wallet to credit")
        msg = {"kind": "issuance-claim", "claim": attestation_to_record(att)}
        credits = []
        for peer in self.witness_peers:
            try:
                reply = await self._roundtrip(peer, msg)
                if reply.get("kind") == "witness-attestation":
                    credits.append(attestation_from_record(reply.get("attestation")))
            except (P2PError, WireError, OSError, asyncio.TimeoutError):
                continue   # an unreachable or refusing witness: the quorum decides
        credited = confirm_allowance(self.account, att, credits, check)
        if credited:
            self.save_state()
        return credited

    def _handle_debit_request(self, msg: dict) -> dict:
        """As a witness: attest a received Knit's debit against the view, persist, attest."""
        if self.debit_witness is None:
            return self._error("not-a-witness", "this node is not a witness of the web")
        try:
            knit = knit_from_record(msg.get("knit"))
            att = self.debit_witness.attest_debit(knit)
        except WireError as exc:
            return self._error("bad-knit", str(exc))
        except FinalityError as exc:   # a short view: fetch credits it missed, answer next round
            self._want_credits([knit.from_pub])
            return self._error("refused", str(exc))
        return self._witness_reply(att)

    def _witness_reply(self, att) -> dict:
        try:
            self.save_state()   # the view is on disk before the attestation leaves
        except (OSError, ValueError) as exc:
            return self._error("persist-failed", str(exc))
        return {"kind": "witness-attestation", "attestation": attestation_to_record(att)}

    # -- locks and attester bonds (#439) -------------------------------------

    # -- the dynamic bond terms and the node status (KIP-0004) ----------------------------

    def _note_job(self, issuance_cid: str, issuance: dict, reward: int) -> None:
        """Count one witnessed issuance in the bond statistics, in the epoch it is seen in.

        The bucket is this node's last finalised epoch (never one that was folded already). Its
        latency sample is the epochs from the issuance's own timestamp to now, when the clock is
        known. Nothing happens with the dynamic bond off.
        """
        if self.bond_stats is None or self.bond_schedule is None:
            return
        epoch = max(1, self._finalised_epoch(), self.bond_schedule.as_of + 1)
        latency = None
        if self.epoch_of_ms is not None and isinstance(issuance.get("timestamp"), int):
            latency = self.epoch_of_ms(time.time_ns() // 1_000_000) \
                - self.epoch_of_ms(issuance["timestamp"])
        self.bond_stats.add_job(epoch, issuance_cid, issuance["escrow"], reward, latency)

    def advance_bond_terms(self) -> None:
        """Fold the epochs that closed (every epoch below the last finalised one) into the terms.

        The epoch loop calls it once per tick. The schedule is saved with the other bond state.
        """
        schedule = self.bond_schedule
        if schedule is None or self.bond_stats is None:
            return
        through = self._finalised_epoch() - 1
        if through > schedule.as_of:
            schedule.advance_to(through, self.bond_stats)
            try:
                self.save_state()
            except (OSError, ValueError):
                pass   # the autosave tries again

    def status_record(self) -> dict:
        """What ``node-status`` answers: the finalised epoch and the bond rules in force."""
        from ..core import canonical

        finalised = self._finalised_epoch()
        static = {"required_bond": self.bonds.min_bond if self.bonds is not None else 1,
                  "lock_epochs": self.bond_epochs}
        bond = {"mode": "static", "active": False, **static, "static": static}
        schedule = self.bond_schedule
        if schedule is not None:
            terms, active = schedule.current, schedule.active(finalised)
            bond.update(mode="dynamic", active=active, as_of_epoch=terms.as_of_epoch,
                        demand=str(terms.demand), reward_at_risk=terms.reward_at_risk,
                        p_detect_ppm=terms.p_detect_ppm,
                        terms_cid=canonical.cid(terms.to_record()),
                        activation_epoch=schedule.params.activation_epoch)
            if active:
                bond.update(required_bond=terms.required_bond, lock_epochs=terms.lock_epochs,
                            effective_lock_epochs=terms.effective_lock_epochs(BOND_MARGIN))
        return {"kind": "node-status-reply", "network": self.account.network
                if self.account is not None else 0, "finalised_epoch": finalised, "bond": bond}

    def _handle_node_status(self, msg: dict) -> dict:
        return self.status_record()

    def _finalised_epoch(self) -> int:
        return self.gadget.last_finalised.epoch if self.gadget is not None else 0

    def protocol_v2_active(self) -> bool:
        """True iff protocol v2 is active here: the last finalised epoch is at least its epoch."""
        return self.activation is not None and self.activation.active(
            PROTOCOL_V2, self._finalised_epoch())

    def _high_s_refusal(self, *sigs) -> "dict | None":
        """The error to answer with when a new signature is high-s from the activation epoch on.

        Only the outer, fresh signature a message introduces is checked here: an attestation push,
        a Knit proposal (``from_sig``) or finalisation (``to_sig``), a release claim, a lock.
        Replay (``checkpoint-chain``), fetched credits, snapshots, evidence, bond proofs and
        everything embedded in a claim are historical and keep both forms (KIP-0002). A signature
        that is not well-formed is left to the check that follows.
        """
        if self.activation is None or not low_s_required(self.activation, self._finalised_epoch()):
            return None
        if any(isinstance(sig, str) and crypto.is_high_s(sig) for sig in sigs):
            return self._error("high-s-signature",
                               "from the activation epoch of protocol v2 a new signature must be low-s")
        return None

    def bonded(self, pub: str) -> bool:
        """True iff ``pub`` holds an attester bond, known from a proof, that runs at least
        :data:`BOND_MARGIN` epochs past the last finalised one.

        Under witnessed issuance only such attesters count toward k (``Treasury.bonded``): an
        attester without a bond has nothing to burn when its attestation is false. The margin
        keeps a claim valid at witnesses that have finalised a few epochs more than this node;
        they count a bond while it runs past their own finalised epoch.
        """
        return self.bonds is not None and self.bonds.bonded(
            pub, self._finalised_epoch() + BOND_MARGIN)

    def learn_bonds(self, proofs) -> int:
        """Keep the valid bond proofs among ``proofs``; return how many were new."""
        account = self.account
        if self.bonds is None or account is None or account.finality is None \
                or not isinstance(proofs, list):
            return 0
        before = len(self.bonds.proofs)
        for proof in proofs[:16]:   # a few bonds per attester at most
            self.bonds.add(proof, account.finality)
        return len(self.bonds.proofs) - before

    def _register_attester(self, pub: str) -> None:
        """Register ``pub`` in the gadget with its bond, so its false work burns the bond."""
        gadget = self.gadget
        if gadget is None or pub in gadget.attesters:
            return
        epoch = self._finalised_epoch()
        bond = max(self.bonds.bond(pub, epoch) if self.bonds is not None else 0,
                   self.lock_book.counted_bond(pub, epoch=epoch)
                   if self.lock_book is not None else 0)
        try:
            gadget.register_attester(pub, bond=bond)
        except CheckpointError:
            pass   # no bond: the evidence is refused, and the attestation never counted

    def on_slash(self, evidence) -> None:
        """Every slashable offence burns the offender's locks (#439).

        That is ``false-work``, a double or surround vote, a double debit and a
        ``false-attestation`` alike. The key no longer counts as bonded here, and a witness
        burns its locks in the lock book.
        """
        if self.bonds is not None:
            self.bonds.bar(evidence.author_pub)
        if self.lock_book is not None:
            self.lock_book.on_slash(evidence)
        try:
            self.save_state()   # on every path: a burned bond stays burned after a restart
        except (OSError, ValueError):
            pass   # the caller's own save, or the autosave, tries again

    async def lock_bond(self, amount: int, until: int, timestamp: int | None = None,
                        terms_epoch: int | None = None) -> Lock:
        """Lock ``amount`` of this node's PLS as its attester bond until epoch ``until``.

        With ``terms_epoch`` the lock is made under the dynamic bond terms of that epoch (KIP-0004).

        The lock takes the next sender nonce, so it waits for any Knit being sent. It is on disk
        before any witness sees it; the witness peers are then asked to debit it. Once a quorum
        did, the bond proof rides along with this node's work attestations.
        """
        account = self.account
        if account is None:
            raise P2PError("node has no account")
        ts = time.time_ns() // 1_000_000 if timestamp is None else timestamp
        async with self._send_lock:
            lock = lock_funds(account, amount, purpose=ATTESTER_BOND, until=until, timestamp=ts,
                              terms_epoch=terms_epoch)
            self.own_locks[lock.cid] = _OwnLock(lock)
            self.save_state()
        self._kick_witnesses()
        return lock

    def _is_witness(self) -> bool:
        policy = self.account.finality if self.account is not None else None
        return policy is not None and self.account.pub in policy.witnesses

    async def _quorum_terms(self):
        """The newest bond terms that a witness quorum reports as active, or ``None``.

        A daemon that is not a witness folds no statistics, so it reads ``node-status`` of the
        witness peers. Replies are grouped by ``terms_cid``: the terms count only if a quorum
        of the web's witnesses (their addresses are the witness keys) returns the same record.
        """
        from ..token.bond_policy import BondTerms  # deferred: token imports p2p

        policy = self.account.finality if self.account is not None else None
        if policy is None:
            return None
        replies = await asyncio.gather(
            *(self._roundtrip(peer, {"kind": "node-status"}) for peer in self.witness_peers),
            return_exceptions=True)
        groups: dict[str, list[dict]] = {}
        for reply in replies:
            bond = reply.get("bond") if isinstance(reply, dict) else None
            if (isinstance(bond, dict) and reply.get("kind") == "node-status-reply"
                    and bond.get("mode") == "dynamic" and bond.get("active") is True
                    and isinstance(bond.get("terms_cid"), str)):
                groups.setdefault(bond["terms_cid"], []).append(bond)
        best = None
        for group in groups.values():
            if len(group) >= policy.required and (
                    best is None or group[0]["as_of_epoch"] > best[0]["as_of_epoch"]):
                best = group
        if best is None:
            return None
        b = best[0]
        try:
            return BondTerms(as_of_epoch=b["as_of_epoch"], required_bond=b["required_bond"],
                             lock_epochs=b["lock_epochs"], demand=int(b["demand"]),
                             reward_at_risk=b["reward_at_risk"], p_detect_ppm=b["p_detect_ppm"])
        except (KeyError, TypeError, ValueError):
            return None

    async def keep_bond(self, timestamp: int | None = None) -> "Lock | None":
        """Lock a new bond of ``bond_amount`` before the own bond stops counting.

        Workers stop counting a bond :data:`BOND_MARGIN` epochs before it ends, so a new bond
        is locked one epoch earlier than that.

        The new bond runs ``bond_epochs`` past the last finalised epoch. Nothing happens
        without ``bond_amount``, without witness peers, or when the balance does not cover it.
        """
        account = self.account
        if not self.bond_amount or account is None or not self.witness_peers:
            return None
        epoch = self._finalised_epoch()
        schedule = self.bond_schedule
        dynamic = schedule is not None and schedule.active(epoch)
        horizon = epoch + BOND_MARGIN + 1
        if any(o.lock.until > horizon for o in self.own_locks.values()
               if o.lock.purpose == ATTESTER_BOND and not o.released
               # a static bond that has stopped counting under the dynamic terms is no bond
               and not (dynamic and o.lock.terms_epoch is None
                        and not schedule.legacy_counts(horizon))):
            return None
        if dynamic:
            # Dynamic terms (KIP-0004): lock what the latest folded epoch requires, with some
            # headroom, if the operator's ceiling (``bond_amount``) and the balance allow it.
            # A witness reads its own terms. Any other daemon folds nothing (it witnesses no
            # settlement), so it asks the witnesses and acts only on terms that a quorum shares.
            terms = schedule.current if self._is_witness() else await self._quorum_terms()
            if terms is None or terms.as_of_epoch < 1:   # epoch 0 is genesis: no terms are kept
                return None
            amount = terms.required_bond + terms.required_bond * BOND_HEADROOM_BPS // 10_000
            amount = min(amount, self.bond_amount)
            if amount < terms.required_bond or account.balance() < amount:
                return None
            until = terms.as_of_epoch + terms.effective_lock_epochs(BOND_MARGIN)
            # A witness that is one epoch ahead must still accept these terms: a lock that the
            # witnesses refuse has taken its nonce and cannot be taken back.
            if schedule.check_lock(amount=amount, until=until, terms_epoch=terms.as_of_epoch,
                                   finalised_epoch=epoch + 1, folded=terms) is not None:
                return None
            return await self.lock_bond(amount, until, timestamp, terms_epoch=terms.as_of_epoch)
        if account.balance() < self.bond_amount:
            return None
        until = epoch + self.bond_epochs
        if schedule is not None and schedule.params.activation_epoch is not None:
            # Before the activation: a static bond ends when the grandfathering does, so that the
            # operator's PLS is not locked for ``bond_epochs`` after the terms changed.
            until = min(until, max(epoch + BOND_MARGIN + 2,
                                   schedule.params.activation_epoch + schedule.params.lock_max))
        return await self.lock_bond(self.bond_amount, until, timestamp)

    async def report_exposure(self, record: dict) -> int:
        """Send a key-exposure record to the witness and checkpoint peers; return the acks."""
        if verify_exposure(record) is None:
            raise P2PError("not a valid exposure record")
        self._handle_key_exposure({"exposure": record})
        acks = 0
        peers = {p.uri(): p for p in [*self.witness_peers, *self.checkpoint_peers]}
        peers.pop(self.address.uri(), None)   # handled above
        for peer in peers.values():
            try:
                reply = await self._roundtrip(peer, {"kind": "key-exposure", "exposure": record})
            except (P2PError, WireError, OSError, asyncio.TimeoutError):
                continue
            acks += reply.get("kind") == "exposure-ack"
        return acks

    def _lock_requests(self) -> list:
        """This node's lock and release requests for the witness peers, in nonce order."""
        requests = []
        epoch = self._finalised_epoch()
        for cid, own in sorted(self.own_locks.items(), key=lambda kv: kv[1].lock.from_nonce):
            requests.append((cid, {"kind": "lock-request", "lock": own.lock.to_wire()}))
            if not own.released and own.lock.until <= epoch and self.gadget is not None:
                requests.append((release_id(cid), {"kind": "release-request", "lock": cid}))
        return requests

    def _keep_lock_debit(self, att: Attestation) -> dict:
        """Count a witness's debit of this node's own lock; at a quorum the bond is proven."""
        cid = att.record.get("knit")
        own, policy = self.own_locks[cid], self.account.finality
        if policy is None or count_lock_confirmations(own.lock, [att], policy) != 1:
            return self._error("bad-attestation", "not a trusted witness debit of this lock")
        status = "duplicate" if att.author_pub in own.debits else "pending"
        own.debits[att.author_pub] = att
        if not own.proven and count_lock_confirmations(
                own.lock, own.debits.values(), policy) >= policy.required:
            own.proven = True
            if self.bonds is not None and own.lock.purpose == ATTESTER_BOND:
                self.bonds.add(bond_proof(own.lock, own.debits.values()), policy)
            status = "bonded"
            try:
                self.save_state()
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
        return {"kind": "attestation-ack", "subject": cid, "status": status}

    def _keep_lock_release(self, att: Attestation) -> dict:
        """Count a witness's release of this node's own lock; at a quorum credit it back."""
        cid = att.record.get("lock")
        own, account = self.own_locks.get(cid), self.account
        policy = account.finality if account is not None else None
        if own is None or policy is None:
            return self._error("unknown-subject", "no own lock with this id")
        if count_release_confirmations(own.lock, [att], policy) != 1:
            return self._error("bad-attestation", "not a trusted witness release of this lock")
        status = "duplicate" if att.author_pub in own.releases else "pending"
        own.releases[att.author_pub] = att
        if not own.released and count_release_confirmations(
                own.lock, own.releases.values(), policy) >= policy.required:
            confirm_release(account, own.lock, own.releases.values())
            own.released = True
            status = "released"
            try:
                self.save_state()
            except (OSError, ValueError) as exc:
                return self._error("persist-failed", str(exc))
        return {"kind": "attestation-ack", "subject": cid, "status": status}

    def _handle_lock_request(self, msg: dict) -> dict:
        """As a witness: debit a signed lock in the view and the lock book, persist, attest."""
        if self.lock_book is None:
            return self._error("not-a-witness", "this node keeps no lock book (--checkpoints)")
        try:
            lock = Lock.from_wire(msg.get("lock"))
        except (TypeError, ValueError) as exc:
            return self._error("bad-lock", str(exc))
        refusal = self._high_s_refusal(lock.sig)
        if refusal is not None:
            return refusal
        if lock.network != self.lock_book.witness.network or not lock.verify():
            return self._error("bad-lock", "not a valid lock for this web")
        try:
            att = self.lock_book.lock(lock)
        except FinalityError as exc:
            return self._error("refused", str(exc))   # for example a nonce it has not seen yet
        return self._witness_reply(att)

    def _handle_release_request(self, msg: dict) -> dict:
        """As a witness: release a lock by rule (its epoch finalised, no evidence), or burn it."""
        book = self.lock_book
        if book is None or self.gadget is None:
            return self._error("not-a-witness", "this node keeps no lock book (--checkpoints)")
        cid = msg.get("lock")
        if not isinstance(cid, str) or cid not in book.locks:
            return self._error("refused", "no such lock in this view yet")
        try:
            att = book.release(cid, finalised_epoch=self._finalised_epoch(),
                               slashed=self.gadget.evidence)
        except FinalityError as exc:
            if book.state.get(cid) != "burned":
                return self._error("refused", str(exc))
            try:
                self.save_state()
            except (OSError, ValueError) as err:
                return self._error("persist-failed", str(err))
            return self._error("lock-burned", str(exc))
        return self._witness_reply(att)

    def _handle_key_exposure(self, msg: dict) -> dict:
        """Burn on exposure: a valid record (``d·G == pub``) bars the key and burns its locks."""
        record = msg.get("exposure")
        pub = verify_exposure(record)
        if pub is None:
            return self._error("bad-exposure", "not a valid key-exposure record")
        if self.bonds is not None:
            self.bonds.bar(pub)
        if self.lock_book is not None:
            self.lock_book.expose(record)
        try:
            self.save_state()
        except (OSError, ValueError) as exc:
            return self._error("persist-failed", str(exc))
        return {"kind": "exposure-ack", "key": pub}

    def bond_state(self) -> dict:
        """The bonds this node knows and its own locks, as a record for ``<wallet>.bonds``."""
        record = {
            "bonds": self.bonds.to_record() if self.bonds is not None else None,
            "own": [own.to_record() for _, own in sorted(self.own_locks.items())],
        }
        if self.bond_schedule is not None and self.bond_stats is not None:
            record["terms"] = {"schedule": self.bond_schedule.to_record(),
                               "stats": self.bond_stats.to_record()}
        return record

    def restore_bond_state(self, record) -> None:
        """Load :meth:`bond_state` output; proofs and witness signatures are checked again."""
        if not isinstance(record, dict):
            raise ValueError("not a bond state record")
        policy = self.account.finality if self.account is not None else None
        if self.bonds is not None and record.get("bonds") is not None and policy is not None:
            self.bonds.restore(record["bonds"], policy)
        for rec in record.get("own") or []:
            own = _OwnLock.from_record(rec)
            self.own_locks[own.lock.cid] = own
        terms = record.get("terms")
        if terms is not None and self.bond_schedule is not None:
            try:   # a record folded under other constants is not used: the fold restarts
                self.bond_schedule = type(self.bond_schedule).from_record(
                    terms["schedule"], self.bond_schedule.params)
                self.bond_stats = type(self.bond_stats).from_record(terms["stats"])
            except (KeyError, TypeError, ValueError):
                pass
            self._link_bond_schedule()

    def enable_dynamic_bond(self, params, epoch_of_ms: "Callable[[int], int] | None" = None) -> None:
        """Turn the dynamic bond of KIP-0004 on: a schedule folded from what this node witnesses.

        Call it before :meth:`restore_bond_state`, which restores the schedule when it was folded
        under the same ``params``. ``epoch_of_ms`` maps a time in ms to an epoch (the checkpoint
        clock), for the latency samples.
        """
        from ..token.bond_policy import BondSchedule, StatsLedger  # deferred: token imports p2p

        self.bond_schedule, self.bond_stats = BondSchedule(params), StatsLedger()
        self.epoch_of_ms = epoch_of_ms
        self._link_bond_schedule()

    def _link_bond_schedule(self) -> None:
        """Point the bond view, the lock book and the checks at the current schedule."""
        if self.bonds is not None:
            self.bonds.schedule = self.bond_schedule
        if self.lock_book is not None:
            self.lock_book.schedule = self.bond_schedule
            self.lock_book.epoch = self._finalised_epoch
            if self.bonds is not None:
                self.lock_book.min_bond = self.bonds.min_bond

    async def pay_attester_fees(self, timestamp: int | None = None) -> int:
        """Send each owed attester fee (``treasury.fees_owed``) as a PLS Knit; return PLS-wei paid.

        A fee goes to the attester's key through the ``pay_to`` address of its attestation.
        Fees without a known address, or whose transfer fails, stay owed for a later call.
        The attester's node credits the fee as pending, like any received Knit, until its
        witnesses confirm this wallet's debit (docs/PLS_ECONOMICS.md, G6).
        """
        from ..token.mint import NATIVE  # deferred: token.mint imports p2p

        treasury, paid = self.treasury, 0
        if treasury is None:
            return 0
        ts = int(time.time()) if timestamp is None else timestamp
        for pub in sorted(treasury.fees_owed):
            route = self.fee_routes.get(pub)
            if route is None:
                continue
            amount = treasury.fees_owed.pop(pub)  # taken before the await: no double payment
            try:
                await self.send_knit(route, pub, NATIVE, amount, ts)
                paid += amount
            except (P2PError, OSError, asyncio.TimeoutError):
                treasury.fees_owed[pub] = treasury.fees_owed.get(pub, 0) + amount
        return paid

    # -- cooperative verification -----------------------------------------

    def _keep_records_verified(self, att: Attestation) -> dict:
        """Hand a peer's ``records-verified`` batch or ``coop-beacon`` share to the cooperative
        verifier."""
        if self.coop is None:
            return self._error("unknown-subject", "this node does not verify cooperatively")
        try:
            if att.record.get("kind") == BEACON_KIND:
                status = self.coop.add_share(att)
            else:
                status = self.coop.add_attestation(att)
        except CoopError as exc:
            return self._error("bad-attestation", str(exc))
        return {"kind": "attestation-ack", "subject": att.record.get("witness"), "status": status}

    async def query_record_state(self, peer: PeerAddress, cid: str) -> dict:
        """Ask ``peer`` for the confidence state of a record: ``{state, risk_ppm, attesters,
        checked}`` (``docs/COOPERATIVE_VERIFICATION.md``). Raises :class:`P2PError` on refusal."""
        reply = await self._roundtrip(peer, {"kind": "record-state", "cid": cid})
        if reply.get("kind") == "error":
            raise P2PError(f"{reply.get('code')}: {reply.get('message')}")
        if reply.get("kind") != "record-state":
            raise P2PError(f"unexpected response kind: {reply.get('kind')!r}")
        return {k: reply.get(k) for k in ("state", "risk_ppm", "attesters", "checked")}

    def _serve_record_state(self, msg: dict) -> dict:
        cid = msg.get("cid")
        if self.coop is None:
            return self._error("unknown-subject", "this node does not verify cooperatively")
        status = self.coop.status(cid) if isinstance(cid, str) else None
        if status is None:
            return self._error("unknown-subject", "no record with this CID")
        return {"kind": "record-state", "cid": cid, **status.to_record()}

    # -- checkpoints and finality -----------------------------------------

    def _double_debit(self, att: Attestation) -> bool:
        """True iff ``att`` and an earlier debit attestation of its witness are a double debit.

        Runs before the pending check, because the conflicting twin usually names a Knit this
        node does not hold. Only slots of Knits held pending here are indexed. The evidence
        goes to the gadget (and its ``on_slash`` hook); the attestation does not count.
        """
        gadget, account = self.gadget, self.account
        if gadget is None or account is None:
            return False
        rec = att.record
        slot = (rec.get("from"), rec.get("network"), rec.get("from_nonce"))
        held = any((k.from_pub, k.network, k.from_nonce) == slot for k in account.pending.values())
        return gadget.observe_debit(att, index=held, reporter=self._reporter_id) is not None

    def _sync_witness_policy(self) -> None:
        """Count received debits against the witness set of the latest finalised checkpoint."""
        if self.gadget is not None and self.account is not None:
            self.account.finality = self.gadget.policy()

    def _keep_checkpoint_vote(self, att: Attestation, msg: dict) -> dict:
        """Feed a pushed ``checkpoint-vote`` (and the checkpoints it carries) to the gadget.

        Every vote is kept, including a second, conflicting one: that pair is the evidence.
        """
        gadget = self.gadget
        if gadget is None:
            return self._error("unknown-subject", "this node tracks no checkpoints")
        records = msg.get("checkpoints", [])
        if not isinstance(records, list):
            return self._error("bad-attestation", "checkpoints must be a list")
        try:
            checkpoints = [Checkpoint.from_record(r) for r in records]
            status = gadget.add_vote(att, checkpoints, reporter=self._reporter_id)
        except CheckpointError as exc:
            return self._error("bad-attestation", str(exc))
        source = att.record["source"]["epoch"]
        if source > gadget.last_justified.epoch:   # a peer is ahead: catch up (#447)
            self.sync_hint = max(self.sync_hint, source)
        self._sync_witness_policy()
        return {"kind": "attestation-ack", "subject": att.record["target"]["cid"],
                "status": status}

    async def cast_checkpoint_vote(
        self, witness: CheckpointWitness, target: Checkpoint, peers: "list[PeerAddress]"
    ) -> Attestation:
        """Vote for ``target`` from its highest justified ancestor and push the vote to ``peers``.

        This is one epoch's step for a witness: the vote is checked by ``witness``'s slashing
        protection, counted locally, then sent to each peer with the checkpoint records above
        this node's latest finalised checkpoint, so a peer that is one epoch behind can place it.
        """
        gadget = self.gadget
        if gadget is None:
            raise P2PError("node has no finality gadget")
        gadget.add_checkpoint(target)
        vote = witness.vote(gadget.source_for(target), target)
        gadget.add_vote(vote, reporter=self._reporter_id)
        self._sync_witness_policy()
        chain = gadget.path(target, gadget.last_finalised)
        for peer in peers:
            await self.send_attestation(peer, vote, checkpoints=chain)
        return vote

    async def gossip_slashing_evidence(self, peer: PeerAddress, evidence: VoteSlashing) -> bool:
        """Send verified double or surround vote evidence to ``peer``; return its accept ack."""
        msg = await self._roundtrip(
            peer, {"kind": "slashing-evidence", "evidence": evidence.to_record()}
        )
        if msg.get("kind") == "error":
            raise P2PError(f"{msg.get('code')}: {msg.get('message')}")
        return msg.get("kind") == "slashing-ack"

    def _handle_slashing_evidence(self, msg: dict) -> dict:
        """Verify gossiped vote evidence from its own bytes, then slash the key in the gadget.

        ``false-attestation`` evidence goes to the cooperative verifier, which also rejects the
        record it names and hands the evidence on to the gadget.
        """
        if self.gadget is None and self.coop is None:
            return self._error("unknown-subject", "this node tracks no checkpoints")
        try:
            evidence = vote_slashing_from_record(msg.get("evidence"))
        except WireError as exc:
            return self._error("bad-evidence", str(exc))
        if self.coop is not None and evidence.offence == FALSE_ATTESTATION:
            accepted = self.coop.add_evidence(evidence)
        elif self.gadget is None:
            return self._error("unknown-subject", "this node tracks no checkpoints")
        else:
            if evidence.offence == FALSE_WORK:
                self._register_attester(evidence.author_pub)
            accepted = self.gadget.add_evidence(evidence)
        if not accepted:
            return self._error("unverified-evidence", "evidence does not prove a slashable vote")
        try:
            self.save_state()   # a burned bond stays burned after a restart
        except (OSError, ValueError) as exc:
            return self._error("persist-failed", str(exc))
        return {"kind": "slashing-ack", "witness": evidence.author_pub}

    # -- catch-up from peers (#447) -----------------------------------------

    def _handle_checkpoint_sync(self, msg: dict) -> dict:
        """Serve the finalised chain above a peer's last finalised checkpoint."""
        if self.gadget is None:
            return self._error("unknown-subject", "this node tracks no checkpoints")
        from .catchup import sync_reply

        return sync_reply(self.gadget, msg)

    def _handle_claim_request(self, msg: dict) -> dict:
        """As a witness: list the credits held for a key, or serve one credit."""
        from .catchup import claim_reply

        return claim_reply(self.debit_witness, msg)

    def _handle_snapshot_request(self, msg: dict) -> dict:
        """Serve an offer or a chunk of a finalised state snapshot (#460)."""
        from .fastsync import snapshot_reply

        return snapshot_reply(self.snapshots, self.gadget, msg)

    def _keep_snapshot_attestation(self, att: Attestation) -> dict:
        """Keep a witness's attestation of a snapshot root (#460): it counts toward the
        certificate that commits a snapshot to a finalised checkpoint."""
        if self.snapshots is None or self.gadget is None:
            return self._error("unknown-subject", "this node keeps no snapshots")
        try:
            status = self.snapshots.keep_attestation(att, self.gadget)
        except ValueError as exc:
            return self._error("bad-attestation", str(exc))
        return {"kind": "attestation-ack", "subject": att.record.get("state"), "status": status}

    async def fast_sync_checkpoints(self, timeout_s: float = 2.0):
        """Restore a finalised state snapshot from the checkpoint peers and anchor the gadget at
        it (#460); the chain above it comes from :meth:`catch_up_checkpoints`."""
        from .fastsync import fast_sync

        return await fast_sync(self, list(self.checkpoint_peers), timeout_s=timeout_s)

    async def catch_up_checkpoints(self, timeout_s: float = 2.0) -> bool:
        """Pull the finalised chain from the checkpoint peers; True if this node advanced."""
        if self.gadget is None:
            return False
        from .catchup import catch_up

        return await catch_up(self, list(self.checkpoint_peers), timeout_s=timeout_s)

    def _credit_peers(self) -> list[PeerAddress]:
        own = self.address.uri() if self.port else None
        peers = {p.uri(): p for p in [*self.witness_peers, *self.checkpoint_peers]}
        return [p for uri, p in peers.items() if uri != own]

    def _want_credits(self, pubs) -> None:
        """Fetch, in the background, the credits for ``pubs`` this witness's view lacks.

        A key is fetched at most once per ``CREDIT_FETCH_INTERVAL_S``, and never twice at once,
        so a refusal that repeats every chase round costs one listing per interval.
        """
        if self.debit_witness is None:
            return
        peers = self._credit_peers()
        if not peers:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        for pub in pubs:
            task = self._credit_tasks.get(pub)
            last = self._credit_asked.get(pub)
            if (task is not None and not task.done()) or \
                    (last is not None and loop.time() - last < CREDIT_FETCH_INTERVAL_S):
                continue
            self._credit_asked[pub] = loop.time()
            self._credit_tasks[pub] = loop.create_task(self.fetch_credits(pub, peers))

    async def fetch_credits(self, pub: str, peers: "list[PeerAddress] | None" = None) -> int:
        """Fetch and check the credits for ``pub`` this witness lacks; return those credited."""
        from .catchup import fetch_credits

        try:
            return await fetch_credits(self, pub, self._credit_peers() if peers is None else peers)
        except (OSError, ValueError) as exc:   # a failed save: the next refusal tries again
            print(f"  credit fetch for {pub[:16]} failed: {exc}")
            return 0

    # -- transport --------------------------------------------------------

    def _id_signing_key(self) -> "str | None":
        """This node's account key signs its OPTIONAL piggybacked identity proofs.

        A keyless (account-less) node returns ``None`` and dials without a proof,
        so the receiver falls back to the carrier id — pre-#58 behaviour.
        """
        return self.account.priv if self.account is not None else None

    async def _roundtrip(self, peer: PeerAddress, msg: dict) -> dict:
        # The Dialer routes by peer.transport, so a tcp:// peer uses TcpTransport
        # and a relay:// peer uses RelayTransport — identical frame bytes either
        # way (the carrier never re-encodes the canonical-CBOR payload). We stamp
        # an OPTIONAL identity proof onto the outbound request (step 2 of #58) so
        # the receiver keys reputation on our proven node key, not our IP; the
        # proof rides in the stripped _relay_* envelope and never touches the
        # canonical frame bytes.
        return await self._dial_with_id(peer, msg)

    def _route(self, kind, msg: dict, source_id: "str | None" = None) -> dict:
        """Asyncio routing table: feed sync, Knit handshake, equivocation, attestations, PEX,
        slashing evidence.

        ``source_id`` is the carrier id of the sender (``tcp:<ip>`` / ``relay:<mailbox>``),
        threaded from :meth:`_dispatch` so PEX can key learned addresses on *who advertised
        them* — the source-group eclipse defence (#94).
        """
        if kind == "feed-request":
            return self._serve_feed(msg)
        elif kind == "knit-proposal":
            return self._handle_knit_proposal(msg)
        elif kind == "knit-finalize":
            return self._handle_knit_finalize(msg)
        elif kind == "issuance-claim":
            return self._handle_issuance_claim(msg)
        elif kind == "debit-request":
            return self._handle_debit_request(msg)
        elif kind == "lock-request":
            return self._handle_lock_request(msg)
        elif kind == "release-request":
            return self._handle_release_request(msg)
        elif kind == "key-exposure":
            return self._handle_key_exposure(msg)
        elif kind == "equivocation-report":
            return self._handle_equivocation_report(msg)
        elif kind == "attestation":
            return self._handle_attestation(msg)
        elif kind == "slashing-evidence":
            return self._handle_slashing_evidence(msg)
        elif kind == "record-state":
            return self._serve_record_state(msg)
        elif kind == "checkpoint-sync":
            return self._handle_checkpoint_sync(msg)
        elif kind == "claim-request":
            return self._handle_claim_request(msg)
        elif kind == "snapshot-request":
            return self._handle_snapshot_request(msg)
        elif kind == "node-status":
            return self._handle_node_status(msg)
        elif kind == PEER_EXCHANGE_KIND:
            return self._handle_peer_exchange(msg, source_id)
        return self._error("unknown-kind", str(kind))


BOND_MARGIN = 2   # epochs before a bond ends at which workers stop counting it (#439)
# A daemon under the dynamic bond (KIP-0004) locks the requirement plus this share, in basis
# points, so that a witness whose folded statistics differ a little still accepts the bond. It is
# operator behaviour, not a protocol rule: the witnesses enforce only the requirement itself.
BOND_HEADROOM_BPS = 2_000
CREDIT_FETCH_INTERVAL_S = 2.0   # at most one credit fetch per key in this time (#447)


def _claim_parties(record) -> list[str]:
    """The worker's and the consumer's keys of a release-claim wire map (best effort)."""
    rec = record.get("record") if isinstance(record, dict) else None
    if not isinstance(rec, dict):
        return []
    settlement = rec.get("settlement")
    keys = [rec.get("worker_pub"), settlement.get("from") if isinstance(settlement, dict) else None]
    return [k for k in keys if isinstance(k, str)]


def _claim_order(claim: Attestation) -> tuple:
    """Send claims in the order of their settlement's sender nonce (then by CID)."""
    settlement = claim.record.get("settlement") or {}
    return (settlement.get("from", ""), settlement.get("from_nonce", -1), claim.cid)


@dataclass
class _OwnLock:
    """One of this node's own locks, with the witnesses' debits and releases of it (#439)."""

    lock: Lock
    debits: dict = None
    releases: dict = None
    proven: bool = False
    released: bool = False

    def __post_init__(self) -> None:
        self.debits = {} if self.debits is None else self.debits
        self.releases = {} if self.releases is None else self.releases

    def to_record(self) -> dict:
        return {"lock": self.lock.to_wire(),
                "debits": [[a.record, a.author_pub, a.sig] for _, a in sorted(self.debits.items())],
                "releases": [[a.record, a.author_pub, a.sig]
                             for _, a in sorted(self.releases.items())],
                "proven": self.proven, "released": self.released}

    @classmethod
    def from_record(cls, rec: dict) -> "_OwnLock":
        from ..ledger.finality import DebitAttestation

        lock = Lock.from_wire(rec["lock"])
        if not lock.verify():
            raise ValueError("a saved own lock does not verify")
        atts = {}
        for field in ("debits", "releases"):
            atts[field] = {}
            for record, pub, sig in rec.get(field) or []:
                att = DebitAttestation(record, pub, sig)
                if not att.verify():
                    raise ValueError("a saved witness attestation does not verify")
                atts[field][pub] = att
        return cls(lock, atts["debits"], atts["releases"], bool(rec.get("proven")),
                   bool(rec.get("released")))
