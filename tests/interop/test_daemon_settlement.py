"""Settlement on running ``pulse node`` daemons (``run_node`` with a :class:`NodeConfig`).

A daemon with a witness set confirms a received Knit once witness attestations arrive over
the wire. A daemon's treasury releases an escrowed reward once a daemon of another owner
attests the work. In both cases the result reaches the wallet file through the autosave.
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
from knitweb.p2p import AsyncioP2PNode
from knitweb.p2p.owner import delegation_record, did_key, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, attest_useful_work

FAR = 2**53  # delegation expiry, in ms


async def _start(path, config):
    """Start a daemon on an OS-assigned port; return (live node, stop event, task)."""
    ready, stop, live = asyncio.Event(), asyncio.Event(), []
    task = asyncio.create_task(cli.run_node(
        path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=0.01,
        config=config, on_start=live.append,
    ))
    await asyncio.wait_for(ready.wait(), timeout=5)
    return live[0], stop, task


async def _stop(stop, task):
    stop.set()
    await task


def _delegation_file(tmp_path, name, owner_priv, wallet_path):
    node = store.load_node(wallet_path)
    rec = delegation_record(owner_priv, node.pub, not_before=0, expires=FAR)
    path = tmp_path / f"{name}.delegation.json"
    path.write_text(json.dumps(rec))
    return str(path)


def _owned_by(account, owner_priv):
    """A node profile for ``account``'s key naming a delegation from ``owner_priv``."""
    delegation = delegation_record(owner_priv, account.pub, not_before=0, expires=FAR)
    return profile_record(account.priv, delegation, created_at=1), delegation


def _job():
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": 1, "originator": "org-1",
               "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
        originator_pub=pub,
    )
    return job, execute(job, priv)


@pytest.mark.interop
def test_daemon_with_witness_set_confirms_a_received_transfer(tmp_path):
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    payer = cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path, genesis=0)
    witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis={payer.pub: {"PLS": 100}})
                 for _ in range(3)]

    async def scenario():
        node, stop, task = await _start(
            payee_path, NodeConfig(witnesses=tuple(w.pub for w in witnesses)))
        try:
            knit_id = await cli.cmd_pay(payer_path, (node.host, node.port), payee.pub, 30,
                                        timestamp=1)
            knit = node.account.pending[knit_id]
            await asyncio.sleep(0.05)
            assert store.load_node(payee_path).pending_balance("PLS") == 30

            sender = AsyncioP2PNode()
            statuses = [await sender.send_attestation(node.address, w.attest_debit(knit))
                        for w in witnesses]
            assert statuses == ["pending", "pending", "confirmed"]
            await asyncio.sleep(0.05)
            # The autosave wrote the confirmed balance while the daemon runs.
            on_disk = store.load_node(payee_path)
            assert (on_disk.balance("PLS"), on_disk.pending_balance("PLS")) == (30, 0)
        finally:
            await _stop(stop, task)

    asyncio.run(scenario())
    assert cli.cmd_balance(payee_path) == 30 and cli.cmd_balance(payer_path) == 70


@pytest.mark.interop
def test_foreign_owner_daemon_releases_an_escrowed_reward(tmp_path):
    hub_path, att_path = str(tmp_path / "hub.cbor"), str(tmp_path / "attester.cbor")
    cli.cmd_wallet_new(hub_path)
    cli.cmd_wallet_new(att_path)
    owner_1, owner_2 = crypto.generate_keypair()[0], crypto.generate_keypair()[0]
    hub_config = NodeConfig(delegation=_delegation_file(tmp_path, "hub", owner_1, hub_path))
    att_config = NodeConfig(delegation=_delegation_file(tmp_path, "att", owner_2, att_path))

    async def scenario():
        hub, hub_stop, hub_task = await _start(hub_path, hub_config)
        attester, att_stop, att_task = await _start(att_path, att_config)
        try:
            # The hub's own wallet does a job for a consumer of a third owner.
            consumer = AccountNode(genesis_balances={NATIVE: 100})
            consumer_profile = _owned_by(consumer, crypto.generate_keypair()[0])
            assert hub.learn_owner(*consumer_profile)
            job, proof = _job()
            iss = hub.treasury.reward_verified_work(consumer, hub.account, 10, job, proof,
                                                    timestamp=1)
            assert iss.amount > 0 and iss.cid in hub.treasury.pending_rewards

            # A node of the hub's own owner re-executes: kept, nothing released.
            same_owner = AsyncioP2PNode(account=AccountNode())
            same_owner.profile, same_owner.delegation = _owned_by(same_owner.account, owner_1)
            att = attest_useful_work(job, proof, iss, same_owner.account.priv)
            assert await same_owner.send_attestation(hub.address, att) == "pending"
            assert iss.cid in hub.treasury.pending_rewards

            # The attester daemon (another owner) re-executes: released to the hub wallet.
            assert attester.delegation["owner"] == did_key(crypto.public_from_private(owner_2))
            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"
            await asyncio.sleep(0.05)
            assert store.load_node(hub_path).balance(NATIVE) == 10 + iss.amount
        finally:
            await _stop(att_stop, att_task)
            await _stop(hub_stop, hub_task)
        return iss

    iss = asyncio.run(scenario())
    assert cli.cmd_balance(hub_path) == 10 + iss.amount


@pytest.mark.interop
def test_unconfigured_daemon_keeps_received_credit_pending(tmp_path, monkeypatch):
    for name in ("PULSE_WITNESSES", "PULSE_WITNESS_QUORUM", "PULSE_ATTESTATIONS_REQUIRED",
                 "PULSE_DELEGATION"):
        monkeypatch.delenv(name, raising=False)
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path)

    async def scenario():
        node, stop, task = await _start(payee_path, None)  # config from the (empty) env
        try:
            assert node.account.finality is None and node.treasury.attestations_required == 1
            assert node.profile is None
            await cli.cmd_pay(payer_path, (node.host, node.port), payee.pub, 30, timestamp=1)
        finally:
            await _stop(stop, task)

    asyncio.run(scenario())
    assert cli.cmd_balance(payee_path) == 0
    assert store.load_node(payee_path).pending_balance("PLS") == 30


@pytest.mark.interop
def test_daemon_refuses_a_delegation_for_another_key(tmp_path):
    path = str(tmp_path / "w.cbor")
    cli.cmd_wallet_new(path)
    other = str(tmp_path / "other.cbor")
    cli.cmd_wallet_new(other)
    config = NodeConfig(delegation=_delegation_file(tmp_path, "other", crypto.generate_keypair()[0],
                                                    other))


    async def scenario():
        stop = asyncio.Event()
        stop.set()  # if it started anyway, return at once instead of running on
        await cli.run_node(path, ("127.0.0.1", 0), stop=stop, config=config)

    with pytest.raises(ValueError, match="not a valid owner delegation"):
        asyncio.run(scenario())


@pytest.mark.property
def test_node_config_defaults_and_env():
    assert NodeConfig.from_env({}) == NodeConfig()
    assert NodeConfig().finality() is None
    keys = [crypto.generate_keypair()[1] for _ in range(4)]
    env = {"PULSE_WITNESSES": " , ".join(keys), "PULSE_WITNESS_QUORUM": "2",
           "PULSE_ATTESTATIONS_REQUIRED": "3", "PULSE_DELEGATION": "/x/d.json"}
    cfg = NodeConfig.from_env(env)
    assert cfg.witnesses == tuple(keys) and cfg.finality().required == 2
    assert (cfg.attestations_required, cfg.delegation) == (3, "/x/d.json")
    assert NodeConfig(witnesses=tuple(keys)).finality().required == 3   # 2n/3 + 1
    # Flags override the environment; unset flags keep it.
    flagged = NodeConfig.from_env(env, witnesses=tuple(keys[:2]), witness_quorum=None,
                                  attestations_required=1)
    assert flagged.witnesses == tuple(keys[:2]) and flagged.attestations_required == 1
    assert flagged.finality().required == 2 and flagged.delegation == "/x/d.json"


@pytest.mark.property
@pytest.mark.parametrize("kwargs", [
    {"witnesses": ("02" + "AB" * 32,)},                  # not the canonical notation
    {"witnesses": ("zz",)},
    {"witness_quorum": 1},                               # quorum without witnesses
    {"witnesses": "W", "witness_quorum": 5},             # quorum out of range
    {"attestations_required": 0},
])
def test_node_config_rejects_invalid_values(kwargs):
    if kwargs.get("witnesses") == "W":
        kwargs = {**kwargs, "witnesses": (crypto.generate_keypair()[1],)}
    with pytest.raises(ValueError):
        NodeConfig(**kwargs)


@pytest.mark.property
def test_node_config_rejects_a_non_integer_env_value():
    with pytest.raises(ValueError, match="PULSE_WITNESS_QUORUM"):
        NodeConfig.from_env({"PULSE_WITNESS_QUORUM": "two"})
