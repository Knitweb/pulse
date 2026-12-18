"""``pulse node`` persists before it acknowledges (#404).

Whatever the daemon acknowledges to another party is in the wallet (and escrow) file
before the reply leaves: a received Knit before ``knit-finalized``, a confirmation
before ``confirmed``, a released reward before ``released``, and an escrowed job before
``complete_job`` returns. Every daemon here runs with an hour-long autosave period, so
only the persist-before-ack path can put the state on disk. The sender nonces of
received Knits are part of the wallet, so a duplicate is still refused after a restart.
"""

import asyncio
import json

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.ledger.finality import DebitWitness
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work

FAR = 2**53
HOUR = 3600.0


async def _start(path, config=None):
    ready, stop, live = asyncio.Event(), asyncio.Event(), []
    task = asyncio.create_task(cli.run_node(
        path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=HOUR,
        config=config or NodeConfig(), on_start=live.append,
    ))
    await asyncio.wait_for(ready.wait(), timeout=5)
    return live[0], stop, task


async def _stop(stop, task):
    stop.set()
    await task


def _delegation_file(tmp_path, name, owner_priv, wallet_path):
    rec = delegation_record(owner_priv, store.load_node(wallet_path).pub,
                            not_before=0, expires=FAR)
    path = tmp_path / f"{name}.delegation.json"
    path.write_text(json.dumps(rec))
    return str(path)


def _owned_by(account, owner_priv):
    delegation = delegation_record(owner_priv, account.pub, not_before=0, expires=FAR)
    return profile_record(account.priv, delegation, created_at=1), delegation


@pytest.mark.interop
def test_received_knit_and_confirmation_are_on_disk_before_the_ack(tmp_path):
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    payer = cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path)
    witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis={payer.pub: {"PLS": 100}})
                 for _ in range(3)]
    config = NodeConfig(witnesses=tuple(w.pub for w in witnesses))

    async def scenario():
        node, stop, task = await _start(payee_path, config)
        try:
            knit_id = await cli.cmd_pay(payer_path, (node.host, node.port), payee.pub, 30,
                                        timestamp=1)
            # No sleep: the reply came after the write, not before the next autosave.
            assert knit_id in store.load_node(payee_path).pending
            knit = node.account.pending[knit_id]
            sender = AsyncioP2PNode()
            statuses = [await sender.send_attestation(node.address, w.attest_debit(knit))
                        for w in witnesses]
            assert statuses[-1] == "confirmed"
            on_disk = store.load_node(payee_path)
            assert (on_disk.balance("PLS"), on_disk.pending_balance("PLS")) == (30, 0)
        finally:
            await _stop(stop, task)

    asyncio.run(scenario())


@pytest.mark.interop
def test_escrowed_job_and_released_reward_are_on_disk_before_the_ack(tmp_path):
    hub_path, att_path = str(tmp_path / "hub.cbor"), str(tmp_path / "attester.cbor")
    cli.cmd_wallet_new(hub_path)
    cli.cmd_wallet_new(att_path)
    owner_1, owner_2, owner_3 = (crypto.generate_keypair()[0] for _ in range(3))
    hub_config = NodeConfig(delegation=_delegation_file(tmp_path, "hub", owner_1, hub_path))
    att_config = NodeConfig(delegation=_delegation_file(tmp_path, "att", owner_2, att_path))
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": 1, "originator": "org-1",
               "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
        originator_pub=pub,
    )
    proof = execute(job, priv)

    async def scenario():
        hub, hub_stop, hub_task = await _start(hub_path, hub_config)
        attester, att_stop, att_task = await _start(att_path, att_config)
        try:
            consumer = AccountNode(genesis_balances={NATIVE: 100})
            iss = cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1,
                                   consumer_owner=_owned_by(consumer, owner_3))
            on_disk = Treasury()
            store.load_escrow(cli._escrow_path(hub_path), on_disk, store.load_node(hub_path))
            assert iss.cid in on_disk.pending_rewards
            assert cli.cmd_balance(hub_path) == 10  # the settled escrow, too

            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"
            assert cli.cmd_balance(hub_path) == 10 + iss.amount
        finally:
            await _stop(att_stop, att_task)
            await _stop(hub_stop, hub_task)

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_finalized_sender_nonce_is_refused_after_a_restart(tmp_path):
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path)

    async def scenario():
        payer = store.load_node(payer_path)
        twin = AccountNode(payer.priv, payer.pub, genesis_balances={"PLS": 100})
        node, stop, task = await _start(payee_path)
        try:
            await AsyncioP2PNode(account=payer).send_knit(node.address, payee.pub, "PLS", 30, 1)
        finally:
            await _stop(stop, task)
        node, stop, task = await _start(payee_path)
        try:
            # Same sender nonce, another Knit: still a duplicate after the restart.
            with pytest.raises(P2PError, match="duplicate-nonce"):
                await AsyncioP2PNode(account=twin).send_knit(node.address, payee.pub, "PLS",
                                                             40, 2)
            assert node.account.pending_balance("PLS") == 30
        finally:
            await _stop(stop, task)

    asyncio.run(scenario())


@pytest.mark.interop
def test_no_ack_when_the_state_cannot_be_saved():
    payer = AccountNode(genesis_balances={"PLS": 100})
    payee = AccountNode()

    def broken_disk():
        raise OSError("disk full")

    async def scenario():
        node = AsyncioP2PNode(account=payee)
        node.persist = broken_disk
        await node.start()
        try:
            with pytest.raises(P2PError, match="persist-failed"):
                await AsyncioP2PNode(account=payer).send_knit(node.address, payee.pub, "PLS",
                                                              30, 1)
        finally:
            await node.stop()
        # Neither side moved: no pending credit, no debit, the nonce slot is free again.
        assert payee.pending == {} and payee.received_nonces == set()
        assert payer.balance("PLS") == 100 and payer.nonce == 0

    asyncio.run(scenario())


def test_wallet_snapshot_keeps_received_nonces(tmp_path):
    path = str(tmp_path / "w.cbor")
    payer = AccountNode(genesis_balances={"PLS": 100})
    payee = AccountNode()
    payer.transfer_to(payee, "PLS", 5, 1)
    assert payee.received_nonces == {(payer.pub, payer.network, 0)}
    store.save_node(payee, path)
    assert store.load_node(path).received_nonces == payee.received_nonces
