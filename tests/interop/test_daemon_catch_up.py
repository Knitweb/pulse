"""Catch-up from peers across ``pulse node`` daemons (#447).

A witness daemon that was stopped while the others finalised epochs pulls the finalised chain
from its peers when it starts again, checks every vote, and votes again instead of staying an
observer. A witness that missed a release claim fetches the credit from its peers, with their
credits and debits, and catches up with the web's view.
"""

import asyncio
import time

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.p2p.node import BOND_MARGIN
from knitweb.token.mint import attest_useful_work

from .test_daemon_witnessed_issuance import NAMES, Web, _free_ports, _job, _until

EPOCH_MS = 150


def _voted_after(gadget, pub, epoch) -> bool:
    """True iff ``pub``'s vote is in a link that justified a checkpoint above ``epoch``."""
    return any(pub in votes and gadget.checkpoints[t].epoch > epoch and t in gadget.justified
               for (_, t), votes in gadget.link_votes.items())


@pytest.mark.interop
def test_a_restarted_witness_daemon_catches_up_and_votes_again(tmp_path):
    paths = [str(tmp_path / f"w{i}.cbor") for i in range(4)]
    pubs = [cli.cmd_wallet_new(p, genesis=0).pub for p in paths]
    ports = _free_ports(4)
    genesis_ms = time.time_ns() // 1_000_000

    def config(i):
        return NodeConfig(witnesses=tuple(pubs), checkpoints=True, epoch_ms=EPOCH_MS,
                          checkpoint_genesis_ms=genesis_ms,
                          checkpoint_peers=tuple(f"127.0.0.1:{ports[j]}"
                                                 for j in range(4) if j != i))

    async def start(i):
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            paths[i], ("127.0.0.1", ports[i]), ready=ready, stop=stop, autosave_poll_s=0.05,
            config=config(i), on_start=live.append))
        await asyncio.wait_for(ready.wait(), timeout=5)
        return live[0], stop, task

    async def scenario():
        daemons = [await start(i) for i in range(4)]
        try:
            await _until(lambda: all(d[0].gadget.last_finalised.epoch >= 2 for d in daemons))
            # Stop one witness; the other three still make the quorum (3 of 4).
            daemons[3][1].set()
            await daemons[3][2]
            others = [d[0] for d in daemons[:3]]
            f0 = max(n.gadget.last_finalised.epoch for n in others)
            await _until(lambda: all(n.gadget.last_finalised.epoch >= f0 + 3 for n in others))

            daemons[3] = await start(3)
            back = daemons[3][0]
            f1 = min(n.gadget.last_finalised.epoch for n in others)
            # It replays the chain it missed, checking each vote, then votes again.
            await _until(lambda: back.gadget.last_finalised.epoch >= f1)
            await _until(lambda: all(_voted_after(n.gadget, pubs[3], f1 + 1) for n in others))
            # Every checkpoint any of them finalised up to f1 is finalised by all four.
            # Finalised epochs need not be contiguous: a justified checkpoint is finalised
            # only by a quorum link to its *direct child*, so an epoch with no such link —
            # typically the first few, before all four daemons are voting, or one whose
            # quorum landed late — has no finalised checkpoint on any node. Agreement is checked
            # over the epochs that were finalised, and awaited, since the votes that
            # finalise a checkpoint on one node reach the others a moment later.
            nodes = [*others, back]

            def agreed() -> bool:
                first = {n.gadget.checkpoints[c].epoch: c for n in nodes
                         for c in n.gadget.finalised}
                upto = [e for e in first if 1 <= e <= f1]
                return bool(upto) and all(first[e] in n.gadget.finalised
                                          for n in nodes for e in upto)

            await _until(agreed)
            assert all(not d[0].gadget.evidence for d in daemons)
        finally:
            for d in daemons:
                d[1].set()
            for d in daemons:
                await d[2]

    asyncio.run(scenario())


class _Web(Web):
    async def restart(self, n):
        live, stop, task = self.nodes[n]
        stop.set()
        await task
        return await self.start(n)

    async def halt(self, n):
        live, stop, task = self.nodes.pop(n)
        stop.set()
        await task


@pytest.mark.interop
def test_a_witness_that_missed_a_claim_fetches_the_credit_from_its_peers(tmp_path):
    # Short bonds: the attester's bond behind the first claim has expired by the time the late
    # witness is back, so only the peers' quorum of credits can bring it in (#447).
    web = _Web(tmp_path, bond_epochs=5)
    job1, proof1 = _job(11)
    job2, proof2 = _job(12)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        try:
            att = web["att"]
            await _until(lambda: att.bonded(att.account.pub))
            await _until(lambda: all(web[n].lock_book.locked >= 10 for n in NAMES))
            await web.halt("w4")

            first_bond = max(o.lock.until for o in att.own_locks.values())
            iss1 = web.complete(job1, proof1, ts=1)
            status = await att.send_attestation(
                web["hub"].address, attest_useful_work(job1, proof1, iss1, att.account.priv))
            assert status == "released"
            await _until(lambda: not web["hub"].treasury.awaiting_witness)
            await _until(lambda: web["hub"]._finalised_epoch() > first_bond + BOND_MARGIN,
                         timeout=30)
            # The worker restarts: it no longer resends the first claim to anyone.
            hub = await web.restart("hub")
            assert hub._claims == {}

            priv = store.load_node(web.paths["w4"]).priv
            saved = store.load_debit_witness(cli._debit_witness_path(web.paths["w4"]), priv)
            assert saved.issued(iss1.cid) is None   # it was down for the first claim
            w4 = await web.start("w4")
            # The consumer's next job: its settlement is the consumer's next nonce, which the
            # late witness cannot attest without the first credit, so it fetches that first.
            iss2 = web.complete(job2, proof2, ts=2)
            work2 = attest_useful_work(job2, proof2, iss2, att.account.priv)
            # The short bond may be between renewals while the worker restarts: resend, as the
            # attester's daemon would, until the attestation carries a live bond.
            for _ in range(200):
                if iss2.cid not in hub.treasury.pending_rewards or \
                        await att.send_attestation(hub.address, work2) == "released":
                    break
                await asyncio.sleep(0.05)
            assert iss2.cid not in hub.treasury.pending_rewards
            await _until(lambda: w4.debit_witness.issued(iss1.cid) is not None, timeout=30)
            assert w4._credit_asked   # it came by a fetch: nobody resends the first claim
            await _until(lambda: all(web[n].debit_witness.minted == iss1.amount + iss2.amount
                                     for n in NAMES), timeout=30)
            consumer = web.consumer.pub
            views = [web[n].debit_witness for n in NAMES]
            assert len({v.balance(consumer) for v in views}) == 1
            assert len({v._nonces.get(consumer) for v in views}) == 1 and views[0]._nonces[
                consumer] == 2
            assert all(s.conserved for s in web.supplies())
        finally:
            await web.stop()

    asyncio.run(scenario())
