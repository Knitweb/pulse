"""Cooperative verification over the p2p wire (#423).

Batches travel as ``attestation`` messages of kind ``records-verified``; a node answers
``record-state``; ``false-attestation`` evidence travels as ``slashing-evidence`` and reaches the
finality gadget's ``on_slash`` hook. The epoch duty sends each epoch's batch to its peers.
"""

import asyncio
import hashlib
import time

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric import coop
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import Checkpoint, FinalityGadget
from knitweb.fabric.coop import CoopConfig, CoopVerifier
from knitweb.fabric.node import _record_signable
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError
from knitweb.p2p.checkpoint_duty import CheckpointDuty

CONFIG = CoopConfig(spot_bps=0)


def _priv(i) -> str:
    return hashlib.sha256(f"p2p-coop:{i}".encode()).hexdigest()


AUTHOR = _priv("author")


def _envelope(n: int, *, forged: bool = False):
    record = {"kind": "note", "n": n}
    signed = {"other": n} if forged else record
    return crypto.public_from_private(AUTHOR), record, crypto.sign(AUTHOR, _record_signable(signed))


def _node(priv, pubs, gadget=None, on_slash=None) -> AsyncioP2PNode:
    account = AccountNode(priv, crypto.public_from_private(priv))
    verifier = CoopVerifier(priv, pubs, CONFIG, gadget=gadget, on_slash=on_slash)
    return AsyncioP2PNode(account=account, gadget=gadget, coop=verifier)


@pytest.mark.interop
def test_batches_states_and_false_attestation_evidence_over_the_wire():
    async def scenario():
        privs = [_priv(i) for i in range(4)]
        pubs = [crypto.public_from_private(p) for p in privs]
        slashed = []
        gadget = FinalityGadget(Checkpoint(0, None, "genesis"), [pubs[3]],
                                on_slash=slashed.append)
        nodes = [_node(p, pubs) for p in privs[:3]] + [_node(privs[3], pubs, gadget)]
        plain = AsyncioP2PNode()
        async with nodes[0], nodes[1], nodes[2], nodes[3], plain:
            good = _envelope(1)
            cid = canonical.cid(good[1])
            for n in nodes:
                n.coop.receive(*good)
            for n in nodes:
                for att in n.coop.flush():
                    for peer in nodes:
                        if peer is not n:
                            assert await n.send_attestation(peer.address, att) == "kept"
            outsider = next(n for n in nodes if n.coop.pub not in n.coop.assign(cid))
            state = await plain.query_record_state(outsider.address, cid)
            assert state == {"state": "sampled", "risk_ppm": 90_000, "attesters": 2,
                             "checked": False}

            # A liar attests a forged record; the honest node that checks it builds evidence.
            forged = _envelope(2, forged=True)
            liar, honest = nodes[0], nodes[1]
            entries = [coop.envelope_id(canonical.cid(forged[1]), forged[0], forged[2])]
            body = {"kind": coop.RECORDS_VERIFIED_KIND, "network": 1,
                    "witness": liar.coop.address, "batch": entries}
            lie = Attestation(body, liar.coop.pub, crypto.sign(privs[0], canonical.encode(body)))
            honest.coop.receive(*forged, force=True)
            assert await liar.send_attestation(honest.address, lie) == "slashable"
            (evidence,) = honest.coop.outbox
            nodes[3].coop.receive(*forged)
            assert await honest.gossip_slashing_evidence(nodes[3].address, evidence)
            assert nodes[3].coop.status(canonical.cid(forged[1])).state == coop.REJECTED
            assert slashed == [evidence] and pubs[0] in gadget.evidence

            # A node without a cooperative verifier refuses both kinds.
            with pytest.raises(P2PError, match="unknown-subject"):
                await liar.send_attestation(plain.address, lie)
            with pytest.raises(P2PError, match="unknown-subject"):
                await liar.query_record_state(plain.address, cid)
            with pytest.raises(P2PError, match="unknown-subject"):
                await liar.query_record_state(outsider.address, "bafy-unknown")

    asyncio.run(scenario())


@pytest.mark.interop
def test_the_epoch_duty_stamps_epochs_and_sends_the_batch():
    async def scenario():
        privs = [_priv(i) for i in range(3)]
        pubs = [crypto.public_from_private(p) for p in privs]
        genesis = Checkpoint(0, None, "genesis")
        sender = _node(privs[0], pubs, FinalityGadget(genesis, pubs))
        receiver = _node(privs[1], pubs)
        async with sender, receiver:
            sender.checkpoint_peers = [receiver.address]
            duty = CheckpointDuty(sender, genesis_ms=0, epoch_ms=100)
            await duty.tick(250)
            assert sender.coop.epoch == 2
            good = _envelope(3)
            sender.coop.receive(*good, force=True)
            await duty.tick(350)
            eid = coop.envelope_id(canonical.cid(good[1]), good[0], good[2])
            assert eid in receiver.coop._claims          # the batch arrived
            assert sender.coop.records[eid].epoch == 2

    asyncio.run(scenario())


def test_coop_daemon_settings():
    from knitweb.app.cli import NodeConfig

    key = crypto.public_from_private(_priv("w"))
    base = {"witnesses": (key,), "checkpoints": True, "checkpoint_genesis_ms": 0}
    assert NodeConfig(**base).coop_config() is None                        # off by default
    config = NodeConfig.from_env({"PULSE_COOP": "1", "PULSE_COOP_SPOT_BPS": "300"}, **base)
    assert config.coop_config() == CoopConfig(spot_bps=300)
    assert NodeConfig.from_env({}, coop=True, coop_quorum=3, **base).coop_config().quorum == 3
    for bad, message in (({"coop": True, "witnesses": (key,)}, "needs --checkpoints"),
                         ({"coop_spot_bps": 100, **base}, "need --coop"),
                         ({"coop": True, "coop_quorum": 4, **base}, "quorum")):
        with pytest.raises(ValueError, match=message):
            NodeConfig(**bad)


@pytest.mark.interop
def test_a_coop_daemon_answers_record_state(tmp_path):
    from knitweb.app import cli
    from knitweb.app.cli import NodeConfig

    async def scenario():
        path = str(tmp_path / "w.cbor")
        wallet = cli.cmd_wallet_new(path, genesis=0)
        config = NodeConfig(witnesses=(wallet.pub,), checkpoints=True, epoch_ms=60_000,
                            checkpoint_genesis_ms=time.time_ns() // 1_000_000, coop=True)
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(path, ("127.0.0.1", 0), ready=ready, stop=stop,
                                                config=config, on_start=live.append))
        await asyncio.wait_for(ready.wait(), timeout=5)
        daemon = live[0]
        good = _envelope(4)
        first = daemon.coop.receive(*good)
        # It waits for the beacon (#431), unless the 5 % spot check picked it.
        assert first.state == coop.RECEIVED or first.checked
        assert daemon.coop.receive(*good, force=True).state == coop.SAMPLED
        async with AsyncioP2PNode() as client:
            state = await client.query_record_state(daemon.address, canonical.cid(good[1]))
        assert state == {"state": "sampled", "risk_ppm": 0, "attesters": 0, "checked": True}
        stop.set()
        await task

        other = str(tmp_path / "x.cbor")
        cli.cmd_wallet_new(other, genesis=0)
        with pytest.raises(ValueError, match="witness set"):
            await cli.run_node(other, ("127.0.0.1", 0), config=config)

    asyncio.run(scenario())


@pytest.mark.interop
def test_daemons_exchange_beacon_shares_and_check_only_their_share():
    """#431: with the witness set as beacon committee, the epoch duty sends each daemon's beacon
    share; records seen in epoch 1 get their verifiers from the beacon of epoch 1 (complete at
    epoch 3) and are sampled one batch round later, each checked by its r verifiers only."""
    async def scenario():
        privs = [_priv(i) for i in range(4)]
        pubs = [crypto.public_from_private(p) for p in privs]
        nodes = []
        for p in privs:
            gadget = FinalityGadget(Checkpoint(0, None, "genesis"), pubs)
            verifier = CoopVerifier(p, pubs, CONFIG, gadget=gadget, committee=pubs)
            nodes.append(AsyncioP2PNode(account=AccountNode(p, crypto.public_from_private(p)),
                                        gadget=gadget, coop=verifier))
        async with nodes[0], nodes[1], nodes[2], nodes[3]:
            for n in nodes:
                n.checkpoint_peers = [m.address for m in nodes if m is not n]
            duties = [CheckpointDuty(n, genesis_ms=0, epoch_ms=100) for n in nodes]
            envs = [_envelope(100 + i) for i in range(12)]
            for t in range(0, 5):
                for duty in duties:
                    await duty.tick(t * 100 + 50)
                if t == 1:
                    for n in nodes:
                        for env in envs:
                            assert n.coop.receive(*env).state == coop.RECEIVED
                if t == 3:
                    assert len({n.coop.beacons[1] for n in nodes}) == 1
            for n in nodes:
                for env in envs:
                    assert n.coop.status(canonical.cid(env[1])).state == coop.SAMPLED
            checks = sum(n.coop.stats["record_checks"] for n in nodes)
            assert checks == len(envs) * CONFIG.replication

    asyncio.run(scenario())
