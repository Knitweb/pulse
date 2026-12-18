"""Per-epoch checkpoint work of a running node (``pulse node --checkpoints``).

Every daemon of one web must build the same genesis checkpoint and the same checkpoint for each
epoch, or no quorum forms. So both are pure functions of shared configuration:

* :func:`genesis_checkpoint` commits to the web id, the witness set and quorum, the genesis time
  and the epoch length.
* The epoch of a time is ``(now_ms - genesis_ms) // epoch_ms``.
* The target of an epoch is rebuilt each tick from the latest justified checkpoint with
  :meth:`~knitweb.fabric.checkpoint.FinalityGadget.propose`, never from this daemon's own
  earlier proposal. Daemons that briefly hold different slashing evidence propose different
  checkpoints; rebuilding lets them converge again once the evidence has spread.

:meth:`CheckpointDuty.tick` is one epoch's step: share cooperative verification work (when the
node has a ``coop`` verifier), gossip evidence this daemon has not yet sent, then, if the wallet
key is a witness, vote for the epoch's checkpoint, and send each peer the votes it has not
acknowledged. Each send has a timeout. A failed send is retried next epoch
until the vote's target is finalised, so one dead peer never stalls the loop and a peer that
missed a vote still justifies that epoch.
"""

from __future__ import annotations

import asyncio
import time
from typing import Callable, Optional

from ..core import canonical
from ..core.activation import near_warning, warning_level
from ..fabric.attest import Attestation
from ..fabric.checkpoint import Checkpoint, CheckpointError, CheckpointWitness
from .transport import PeerAddress

__all__ = ["CheckpointDuty", "epoch_state", "genesis_checkpoint"]


def genesis_checkpoint(
    network: int, witnesses, quorum: Optional[int], genesis_ms: int, epoch_ms: int
) -> Checkpoint:
    """The epoch-0 checkpoint every daemon with this configuration derives identically."""
    state = canonical.cid({
        "kind": "checkpoint-genesis",
        "network": network,
        "witnesses": sorted(witnesses),
        "quorum": quorum,
        "genesis_ms": genesis_ms,
        "epoch_ms": epoch_ms,
    })
    return Checkpoint(0, None, state)


def epoch_state(network: int, epoch: int) -> str:
    """The default ``state`` of an epoch: a marker without payload, the same on every daemon."""
    return canonical.cid({"kind": "epoch-boundary", "network": network, "epoch": epoch})


class CheckpointDuty:
    """One daemon's epoch loop: gossip slashing evidence, and vote when it is a witness.

    ``persist(last)`` stores the witness's ``(source epoch, target epoch)`` before a vote leaves,
    so a restarted daemon never signs a slashable vote. ``state(epoch)`` gives each epoch's state
    CID (default :func:`epoch_state`). Peers are read from ``p2p.checkpoint_peers`` each tick.
    """

    def __init__(
        self,
        p2p,
        *,
        genesis_ms: int,
        epoch_ms: int,
        witness: Optional[CheckpointWitness] = None,
        state: Optional[Callable[[int], str]] = None,
        persist: Optional[Callable[[tuple[int, int]], None]] = None,
        send_timeout_s: float = 2.0,
        fast_sync: bool = False,
    ) -> None:
        if p2p.gadget is None:
            raise ValueError("the node has no finality gadget")
        self.p2p = p2p
        self.genesis_ms = genesis_ms
        self.epoch_ms = epoch_ms
        self.witness = witness
        network = p2p.gadget.network
        self.state = state or (lambda epoch: epoch_state(network, epoch))
        self.persist = persist
        self.send_timeout_s = send_timeout_s
        self._sent: dict[str, set[str]] = {}   # peer uri -> evidence CIDs it acknowledged
        self._votes: list[Attestation] = []    # own votes whose target is not finalised yet
        self._acked: dict[str, set[str]] = {}  # peer uri -> vote record CIDs it acknowledged
        self._started = False                  # the first epoch after a start catches up
        # Fast sync (#460, ``--fast-sync``): a fresh gadget first restores a finalised state
        # snapshot from the peers, a few tries, before it catches up above it.
        self.fast_sync = fast_sync
        self.fast_sync_tries = 3
        self.fast_sync_result = None
        # Protocol v2 notices (KIP-0002): the warning level last given per feature, and the
        # features already announced as active, so each notice is printed once.
        self._warned: dict[str, int] = {}
        self._announced: set[str] = set()

    def epoch_at(self, now_ms: int) -> int:
        return (now_ms - self.genesis_ms) // self.epoch_ms

    def target(self, epoch: int) -> Checkpoint:
        """The checkpoint of ``epoch``, built from the latest justified checkpoint up."""
        gadget = self.p2p.gadget
        cp = gadget.last_justified
        while cp.epoch < epoch:
            cp = gadget.propose(cp, self.state(cp.epoch + 1))
            gadget.add_checkpoint(cp)
        return cp

    async def _send(self, coro) -> bool:
        try:
            await asyncio.wait_for(coro, timeout=self.send_timeout_s)
            return True
        except (asyncio.TimeoutError, OSError, ValueError, RuntimeError):
            return False   # P2PError is a RuntimeError; WireError a ValueError

    async def gossip_evidence(self) -> None:
        """Send every piece of evidence a peer has not acknowledged yet."""
        evidence = list(self.p2p.gadget.evidence.values())
        for peer in list(self.p2p.checkpoint_peers):
            sent = self._sent.setdefault(peer.uri(), set())
            for ev in evidence:
                if ev.cid not in sent and await self._send(
                    self.p2p.gossip_slashing_evidence(peer, ev)
                ):
                    sent.add(ev.cid)

    async def push_votes(self) -> None:
        """Send each peer this daemon's votes it has not acknowledged, oldest target first.

        Votes whose target is at or below the latest finalised checkpoint are dropped. The
        checkpoint records a vote needs are recomputed at send time.
        """
        gadget = self.p2p.gadget
        final = gadget.last_finalised
        self._votes = [v for v in self._votes if v.record["target"]["epoch"] > final.epoch]
        live = {canonical.cid(v.record) for v in self._votes}
        for peer in list(self.p2p.checkpoint_peers):
            acked = self._acked.setdefault(peer.uri(), set())
            acked &= live
            for vote in self._votes:
                key = canonical.cid(vote.record)
                if key in acked:
                    continue
                target = gadget.checkpoints[vote.record["target"]["cid"]]
                chain = gadget.path(target, final)
                if await self._send(self.p2p.send_attestation(peer, vote, checkpoints=chain)):
                    acked.add(key)

    def snapshot_step(self, now_ms: int):
        """Cut this epoch's state snapshot, if ``--snapshot-every`` says so (#460).

        Done first in the tick, before any network step, so that witnesses cut their views at
        the same boundary. The checkpoint of the epoch is the one a vote would target.
        """
        keeper, epoch = self.p2p.snapshots, self.epoch_at(now_ms)
        if keeper is None or not keeper.due(epoch) or self.p2p.debit_witness is None:
            return None
        return keeper.capture(self.p2p, epoch, self.target(epoch))

    def activation_notices(self) -> list[str]:
        """The notices due about an activation epoch (KIP-0002), each given once.

        A loud warning when the epoch comes within a week, again at each threshold of
        ``core.activation.WARN_AT_MS``, and a line when the feature turns active. The epoch that
        counts is the last *finalised* one, as for the rule itself.
        """
        act = getattr(self.p2p, "activation", None)
        if act is None or not act.configured:
            return []
        final, notices = self.p2p.gadget.last_finalised.epoch, []
        for feature, epoch in sorted(act.epochs.items()):
            if epoch is None:
                continue
            if final >= epoch:
                if feature not in self._announced:
                    self._announced.add(feature)
                    notices.append(f"{feature} is active from finalised epoch {epoch}: new "
                                   "signatures must be low-s, and released rewards are credited "
                                   "only through the witnesses")
                continue
            level = warning_level((epoch - final) * self.epoch_ms)
            if level is not None and self._warned.get(feature) != level:
                self._warned[feature] = level
                notices.append(near_warning(feature, epoch, final, self.epoch_ms))
        return notices

    async def tick(self, now_ms: int) -> Optional[Attestation]:
        """One epoch's step at ``now_ms``. Returns this daemon's vote, if it cast one."""
        for notice in self.activation_notices():
            print(f"  {notice}")
        self.p2p.advance_bond_terms()   # a no-op unless the dynamic bond is on (KIP-0004)
        self.snapshot_step(now_ms)
        await self.share_verification(now_ms)
        await self.gossip_evidence()
        vote = self._vote(now_ms)
        await self.push_votes()
        keeper = self.p2p.snapshots
        if keeper is not None:
            await keeper.push(self.p2p, self.send_timeout_s)
            keeper.prune(self.p2p.gadget)
        return vote

    async def share_verification(self, now_ms: int) -> None:
        """With a cooperative verifier (``p2p.coop``): stamp the epoch on arriving records, send
        this epoch's beacon share first (its commit must arrive before the next epoch), close the
        window of records below the latest finalised checkpoint, and send each peer the batch
        attestation of the records this daemon checked in the last epoch."""
        coop = getattr(self.p2p, "coop", None)
        if coop is None:
            return
        coop.epoch = self.epoch_at(now_ms)
        share = coop.share()
        coop.finalise(self.p2p.gadget.last_finalised.epoch)
        for att in ([share] if share is not None else []) + coop.flush():
            for peer in list(self.p2p.checkpoint_peers):
                await self._send(self.p2p.send_attestation(peer, att))

    def _vote(self, now_ms: int) -> Optional[Attestation]:
        """Sign, persist and count this epoch's vote, if this daemon is a witness and may vote."""
        gadget, witness = self.p2p.gadget, self.witness
        epoch = self.epoch_at(now_ms)
        if witness is None or witness.pub not in gadget.known_keys or epoch < 1:
            return None
        if witness.last is not None and epoch <= witness.last[1]:
            return None
        if gadget.last_justified.epoch >= epoch:
            return None
        target = self.target(epoch)
        try:
            vote = witness.vote(gadget.source_for(target), target)
        except CheckpointError:
            return None   # the slashing protection refuses it
        if self.persist is not None:
            self.persist(witness.last)   # on disk before the vote can leave
        gadget.add_vote(vote, reporter=self.p2p._reporter_id)
        self.p2p._sync_witness_policy()
        self._votes.append(vote)
        return vote

    async def catch_up(self, now_ms: int) -> bool:
        """Replay the finalised chain from peers when this daemon is behind them (#447).

        It runs before the first epoch after a start, unless the web is younger than two
        epochs, and later whenever a peer voted from a source this daemon has not justified
        (``p2p.sync_hint``). The peers' votes are checked like live ones
        (:func:`~knitweb.p2p.catchup.apply_chain`), so a daemon that restarted votes again
        from a justified source instead of staying an observer.
        """
        gadget = self.p2p.gadget
        if self.fast_sync and self.fast_sync_tries > 0 and gadget.last_finalised.epoch == 0:
            self.fast_sync_tries -= 1
            result = await self.p2p.fast_sync_checkpoints(timeout_s=self.send_timeout_s)
            if result.ok:
                self.fast_sync_tries = 0
                self.fast_sync_result = result
                print(f"  fast sync: snapshot of epoch {result.epoch}, {result.chunks} chunk(s), "
                      f"{result.bytes_in} bytes in {result.seconds:.2f} s")
        first, self._started = not self._started, True
        behind = self.p2p.sync_hint > gadget.last_justified.epoch
        if not behind and not (first and self.epoch_at(now_ms) > gadget.last_justified.epoch + 1):
            return False
        return await self.p2p.catch_up_checkpoints(timeout_s=self.send_timeout_s)

    async def run(self, stop: asyncio.Event) -> None:
        """Tick at every epoch boundary until ``stop`` is set."""
        while not stop.is_set():
            now = time.time_ns() // 1_000_000
            try:
                await self.catch_up(now)
                await self.tick(now)
            except Exception as exc:  # keep the daemon running; a failed persist sends nothing
                print(f"  checkpoint epoch {self.epoch_at(now)} skipped: {exc}")
            now = time.time_ns() // 1_000_000
            next_ms = self.genesis_ms + (self.epoch_at(now) + 1) * self.epoch_ms
            try:
                await asyncio.wait_for(stop.wait(), timeout=max(0, next_ms - now) / 1000)
            except asyncio.TimeoutError:
                pass
