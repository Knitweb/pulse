"""Fast sync across ``pulse node`` daemons (#460).

Three of four witness daemons run, attest the same debits and cut a state snapshot every third
epoch (``--snapshot-every 3``). Once a snapshot's checkpoint is finalised and a quorum of the
witnesses vouched for its root, they serve it. The fourth witness has never run. It starts with
``--fast-sync``: it verifies the offer and every chunk itself, restores the view, anchors its
gadget at the checkpoint without any of the epochs before it, catches up above it, and votes
again.
"""

import asyncio
import socket
import time

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.fabric.state_snapshot import state_items
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode
from knitweb.p2p.transport import PeerAddress
from knitweb.p2p.wire import knit_to_record
from knitweb.token.mint import NATIVE

EPOCH_MS = 150
EVERY = 3
NAMES = ["w0", "w1", "w2", "w3"]


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


async def _until(cond, timeout=20.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


def _voted_after(gadget, pub, epoch) -> bool:
    return any(pub in votes and gadget.checkpoints[t].epoch > epoch and t in gadget.justified
               for (_, t), votes in gadget.link_votes.items())


@pytest.mark.interop
def test_a_new_witness_restores_a_finalised_snapshot_and_rejoins(tmp_path):
    paths = {n: str(tmp_path / f"{n}.cbor") for n in NAMES}
    pubs = {n: cli.cmd_wallet_new(paths[n], genesis=0).pub for n in NAMES}
    ports = dict(zip(NAMES, _free_ports(4)))
    payer, payee = AccountNode(genesis_balances={NATIVE: 1_000}), AccountNode()
    genesis = {payer.pub: 1_000}
    genesis_ms = time.time_ns() // 1_000_000 + 2_000   # the debits land before epoch 1

    def config(n, *, fast=False):
        return NodeConfig(
            witnesses=tuple(pubs.values()), checkpoints=True, epoch_ms=EPOCH_MS,
            checkpoint_genesis_ms=genesis_ms, snapshot_every=EVERY, fast_sync=fast,
            checkpoint_peers=tuple(f"127.0.0.1:{ports[m]}" for m in NAMES if m != n))

    async def start(n, *, fast=False):
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            paths[n], ("127.0.0.1", ports[n]), ready=ready, stop=stop, autosave_poll_s=0.05,
            config=config(n, fast=fast), on_start=live.append, witness_genesis=genesis))
        await asyncio.wait_for(ready.wait(), timeout=5)
        return live[0], stop, task

    async def debits():
        client = AsyncioP2PNode()
        for i in range(12):
            knit = payee.accept(payer.propose(payee.pub, "PLS", 10 + i, 1))
            payer.apply_sent(knit)
            for n in NAMES[:3]:
                reply = await client._roundtrip(
                    PeerAddress("127.0.0.1", ports[n]),
                    {"kind": "debit-request", "knit": knit_to_record(knit)})
                assert reply["kind"] == "witness-attestation", reply

    async def scenario():
        daemons = {n: await start(n) for n in NAMES[:3]}
        late = None
        try:
            await debits()
            live = [daemons[n][0] for n in NAMES[:3]]
            # Three of four witnesses are a quorum: they finalise, snapshot and vouch for it.
            await _until(lambda: all(p.snapshots.offers(p.gadget) for p in live), timeout=30)
            await _until(lambda: all(p.gadget.last_finalised.epoch >= 2 * EVERY for p in live))
            snapped = live[0].snapshots.offers(live[0].gadget)[0][0]
            assert snapped.epoch % EVERY == 0
            roots = {p.snapshots.offers(p.gadget)[0][0].state_cid for p in live}
            assert len(roots) == 1                       # the witnesses cut the same state
            assert all(len(p.snapshots.snapshots) <= p.snapshots.retain + 4 for p in live)

            late = await start("w3", fast=True)
            back = late[0]
            await _until(lambda: back.gadget._anchor is not None)
            anchor = back.gadget.checkpoints[back.gadget._anchor[0]]
            assert anchor.epoch >= EVERY and anchor.epoch % EVERY == 0
            # No epoch below the anchor was replayed: only genesis and the chain above it.
            assert {cp.epoch for cp in back.gadget.checkpoints.values()
                    if cp.cid != back.gadget.genesis.cid} <= set(range(anchor.epoch, 10_000))
            # The view is the web's: balances, nonces and the debit total of the payer.
            assert back.debit_witness.balance(payer.pub) == live[0].debit_witness.balance(payer.pub)
            assert back.debit_witness._nonces == live[0].debit_witness._nonces
            assert back.debit_witness.balance(payee.pub) == sum(10 + i for i in range(12))
            # It never signed those debits itself, and keeps none of the others' signatures.
            assert not back.debit_witness._attested
            # It catches up above the anchor and votes again.
            top = min(p.gadget.last_finalised.epoch for p in live)
            await _until(lambda: back.gadget.last_finalised.epoch >= top)
            await _until(lambda: all(_voted_after(p.gadget, pubs["w3"], anchor.epoch + 1)
                                     for p in live))
            assert all(not d[0].gadget.evidence for d in [*daemons.values(), late])
            # The restored view is saved: a restart keeps it.
            assert store.load_debit_witness(
                cli._debit_witness_path(paths["w3"]), store.load_node(paths["w3"]).priv
            ).balance(payee.pub) == sum(10 + i for i in range(12))
            assert state_items(back.debit_witness, back.lock_book)
        finally:
            for d in [*daemons.values(), *([late] if late else [])]:
                d[1].set()
            for d in [*daemons.values(), *([late] if late else [])]:
                await d[2]

    asyncio.run(scenario())


@pytest.mark.interop
def test_snapshots_and_fast_sync_are_off_by_default(tmp_path):
    """A daemon without the flags writes nothing, serves nothing, and refuses the messages."""
    path = str(tmp_path / "n.cbor")
    pub = cli.cmd_wallet_new(path, genesis=0).pub
    port = _free_ports(1)[0]
    config = NodeConfig(witnesses=(pub,), checkpoints=True, epoch_ms=EPOCH_MS,
                        checkpoint_genesis_ms=time.time_ns() // 1_000_000)
    assert config.snapshot_every == 0 and config.fast_sync is False
    assert NodeConfig.from_env({}).snapshot_every == 0 and NodeConfig.from_env({}).fast_sync is False

    async def scenario():
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            path, ("127.0.0.1", port), ready=ready, stop=stop, autosave_poll_s=0.05,
            config=config, on_start=live.append))
        await asyncio.wait_for(ready.wait(), timeout=5)
        try:
            node = live[0]
            assert node.snapshots is None
            client = AsyncioP2PNode()
            peer = PeerAddress("127.0.0.1", port)
            reply = await client._roundtrip(peer, {"kind": "snapshot-request", "network": 1,
                                                   "want": "offer"})
            assert reply["kind"] == "error" and reply["code"] == "unknown-subject"
            await asyncio.sleep(EPOCH_MS * 4 / 1000)
            assert not (tmp_path / "n.cbor.snapshots").exists()
        finally:
            stop.set()
            await task

    asyncio.run(scenario())


def test_the_flags_need_checkpoints_and_peers():
    with pytest.raises(ValueError, match="--checkpoints"):
        NodeConfig(snapshot_every=5)
    with pytest.raises(ValueError, match="--checkpoints"):
        NodeConfig(fast_sync=True)
    key = "02" + "11" * 32
    base = dict(witnesses=(key,), checkpoints=True, checkpoint_genesis_ms=0)
    with pytest.raises(ValueError, match="checkpoint peers"):
        NodeConfig(**base, fast_sync=True)
    with pytest.raises(ValueError, match="snapshot_every"):
        NodeConfig(**base, snapshot_every=-1)
    assert NodeConfig(**base, snapshot_every=5).snapshot_every == 5
    env = NodeConfig.from_env({"PULSE_CHECKPOINTS": "1", "PULSE_WITNESSES": key,
                               "PULSE_CHECKPOINT_GENESIS_MS": "0", "PULSE_SNAPSHOT_EVERY": "7",
                               "PULSE_CHECKPOINT_PEERS": "127.0.0.1:9", "PULSE_FAST_SYNC": "1"})
    assert env.snapshot_every == 7 and env.fast_sync is True
