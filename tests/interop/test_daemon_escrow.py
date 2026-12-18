"""Escrowed rewards survive a ``pulse node`` restart (``<wallet>.escrow``).

A finished job recorded with :func:`cli.complete_job` escrows its reward in the daemon's
treasury. The autosave writes it next to the wallet; a restarted daemon loads it again,
with the consumer's owner, and a daemon of another owner can then release it.
"""

import asyncio
import json

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work

FAR = 2**53  # delegation expiry, in ms


async def _start(path, config, on_start=None):
    ready, stop, live = asyncio.Event(), asyncio.Event(), []

    def started(p2p):
        live.append(p2p)
        if on_start is not None:
            on_start(p2p)

    task = asyncio.create_task(cli.run_node(
        path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=0.01,
        config=config, on_start=started,
    ))
    await asyncio.wait_for(ready.wait(), timeout=5)
    return live[0], stop, task


async def _stop(stop, task):
    stop.set()
    await task


def _owned_by(account, owner_priv):
    delegation = delegation_record(owner_priv, account.pub, not_before=0, expires=FAR)
    return profile_record(account.priv, delegation, created_at=1), delegation


def _delegation_file(tmp_path, name, owner_priv, wallet_path):
    rec = delegation_record(owner_priv, store.load_node(wallet_path).pub,
                            not_before=0, expires=FAR)
    path = tmp_path / f"{name}.delegation.json"
    path.write_text(json.dumps(rec))
    return str(path)


def _job(i=1):
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": i, "originator": f"org-{i}",
               "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}]},
        originator_pub=pub,
    )
    return job, execute(job, priv)


@pytest.mark.interop
def test_escrow_survives_a_daemon_restart_and_is_released_by_a_foreign_owner(tmp_path):
    hub_path, att_path = str(tmp_path / "hub.cbor"), str(tmp_path / "attester.cbor")
    consumer_path = str(tmp_path / "consumer.cbor")
    cli.cmd_wallet_new(hub_path)
    cli.cmd_wallet_new(att_path)
    cli.cmd_wallet_new(consumer_path, genesis=100)
    owner_1, owner_2, owner_3 = (crypto.generate_keypair()[0] for _ in range(3))
    hub_config = NodeConfig(delegation=_delegation_file(tmp_path, "hub", owner_1, hub_path))
    att_config = NodeConfig(delegation=_delegation_file(tmp_path, "att", owner_2, att_path))
    job, proof = _job()

    async def scenario():
        # First run: the hub's wallet finishes a job for a local consumer of owner 3.
        hub, stop, task = await _start(hub_path, hub_config)
        try:
            consumer = store.load_node(consumer_path)
            iss = cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1,
                                   consumer_owner=_owned_by(consumer, owner_3))
            store.save_node(consumer, consumer_path)
            assert iss.amount > 0 and iss.cid in hub.treasury.pending_rewards
            await asyncio.sleep(0.05)
        finally:
            await _stop(stop, task)

        # On disk: the wallet holds the settled escrow, the escrow file the reward.
        assert cli.cmd_balance(hub_path) == 10 and cli.cmd_balance(consumer_path) == 90
        on_disk = Treasury()
        owners = store.load_escrow(cli._escrow_path(hub_path), on_disk,
                                   store.load_node(hub_path))
        assert iss.cid in on_disk.pending_rewards and len(owners) == 2

        # Restart mid-escrow: the entry and the consumer's owner are back.
        hub, hub_stop, hub_task = await _start(hub_path, hub_config)
        attester, att_stop, att_task = await _start(att_path, att_config)
        try:
            assert hub.treasury.pending_rewards == {iss.cid: iss}
            assert hub.treasury.total_pending == iss.amount
            assert consumer.address in hub.owner_of
            # The same proof is not rewarded a second time.
            with pytest.raises(ValueError, match="already rewarded"):
                cli.complete_job(hub, store.load_node(consumer_path), job, proof,
                                 escrow=10, timestamp=2)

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
    after = Treasury()
    store.load_escrow(cli._escrow_path(hub_path), after, store.load_node(hub_path))
    assert after.pending_rewards == {} and after.total_pending == 0


@pytest.mark.interop
def test_complete_job_refuses_an_owner_record_for_another_key(tmp_path):
    hub_path = str(tmp_path / "hub.cbor")
    cli.cmd_wallet_new(hub_path)
    job, proof = _job()

    async def scenario():
        hub, stop, task = await _start(hub_path, NodeConfig())
        try:
            consumer = AccountNode(genesis_balances={NATIVE: 100})
            other = _owned_by(AccountNode(), crypto.generate_keypair()[0])
            with pytest.raises(ValueError, match="do not resolve"):
                cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1,
                                 consumer_owner=other)
            assert hub.treasury.pending_rewards == {}
        finally:
            await _stop(stop, task)

    asyncio.run(scenario())


def _escrowed(tmp_path):
    """A treasury with one escrowed reward for ``worker``, saved to a snapshot file."""
    t = Treasury()
    consumer, worker = AccountNode(genesis_balances={NATIVE: 100}), AccountNode()
    job, proof = _job()
    iss = t.reward_verified_work(consumer, worker, 10, job, proof, timestamp=1)
    path = str(tmp_path / "w.escrow")
    store.save_escrow(t, path)
    return t, worker, consumer, job, proof, iss, path


@pytest.mark.property
def test_restored_escrow_matches_and_refuses_a_replayed_proof(tmp_path):
    t, worker, consumer, job, proof, iss, path = _escrowed(tmp_path)
    restored = Treasury()
    assert store.load_escrow(path, restored, worker) == []
    assert restored.pending_rewards == {iss.cid: iss}
    assert (restored.total_pending, restored.total_minted) == (t.total_pending, t.total_minted)
    assert restored.reward_verified_work(consumer, worker, 10, job, proof, timestamp=2) is None
    assert store.load_escrow(str(tmp_path / "missing.escrow"), Treasury(), worker) == []


@pytest.mark.property
def test_entry_already_paid_is_dropped_on_load(tmp_path):
    t, worker, consumer, job, proof, iss, path = _escrowed(tmp_path)
    owners = {consumer.address: "c", worker.address: "w"}
    attester_priv, _ = crypto.generate_keypair()
    owners[crypto.address(crypto.public_from_private(attester_priv))] = "independent"
    assert t.release(iss.cid, [attest_useful_work(job, proof, iss, attester_priv)], owners)
    # The wallet was saved after the payout, the escrow file was not rewritten yet.
    restored = Treasury()
    store.load_escrow(path, restored, worker)
    assert restored.pending_rewards == {} and restored.total_pending == 0
    assert restored.total_minted == iss.amount


@pytest.mark.property
@pytest.mark.parametrize("change", ["amount", "cid", "kind", "foreign-worker", "not-fresh"])
def test_tampered_or_foreign_escrow_is_refused(tmp_path, change):
    t, worker, _consumer, _job_, _proof, iss, path = _escrowed(tmp_path)
    record = t.escrow_record()
    entry = record["escrow"][0]
    target, owner = Treasury(), worker
    if change == "amount":
        entry["issuance"]["amount"] += 1
    elif change == "cid":
        entry["cid"] = "bafy-other"
    elif change == "kind":
        record = {**record, "kind": "node-snapshot"}
    elif change == "foreign-worker":
        owner = AccountNode()
    else:
        target = t
    if change == "kind":
        store._write_atomic(path, record)
    else:
        store._write_atomic(path, {"kind": "escrow-snapshot", "v": 1, **record, "owners": []})
    with pytest.raises(store.StoreError):
        store.load_escrow(path, target, owner)


@pytest.mark.interop
def test_personhood_committee_survives_a_restart_and_a_member_releases(tmp_path):
    """``pulse node --personhood-scope ... --attester-committee 1`` (#411)."""
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location(
        "attester_committee_helpers",
        pathlib.Path(__file__).parents[1] / "property" / "test_attester_committee.py")
    h = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(h)

    hub_path, att_path = str(tmp_path / "hub.cbor"), str(tmp_path / "attester.cbor")
    consumer_path = str(tmp_path / "consumer.cbor")
    cli.cmd_wallet_new(hub_path)
    cli.cmd_wallet_new(att_path)
    cli.cmd_wallet_new(consumer_path, genesis=100)
    hub_p, att_p, cons_p = h.Person(), h.Person(), h.Person()

    def config(name, person, wallet_path):
        anchor = tmp_path / f"{name}.anchor.json"
        anchor.write_text(json.dumps(person.anchor))
        return NodeConfig(delegation=_delegation_file(tmp_path, name, person.priv, wallet_path),
                          anchor=str(anchor), personhood_scope=h.SCOPE,
                          personhood_verifiers=(h.VERIFIER,), attester_committee=1)

    hub_config, att_config = config("hub", hub_p, hub_path), config("att", att_p, att_path)
    job, proof = _job()

    async def scenario():
        hub, stop, task = await _start(hub_path, hub_config)
        try:
            assert hub.owner_of[hub.account.address] == hub_p.owner
            # The hub met the attester's person before (its records arrived with an earlier
            # attestation), so that person is in the pool when the job completes.
            att_node = store.load_node(att_path)
            assert hub.learn_owner(*att_p.node(att_node), anchor=att_p.anchor) == att_p.owner
            consumer = store.load_node(consumer_path)
            iss = cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1,
                                   consumer_owner=(*cons_p.node(consumer), cons_p.anchor))
            store.save_node(consumer, consumer_path)
            assert hub.treasury.committee(iss.cid) == (att_p.owner,)
            await asyncio.sleep(0.05)
        finally:
            await _stop(stop, task)

        hub, hub_stop, hub_task = await _start(hub_path, hub_config)
        attester, att_stop, att_task = await _start(att_path, att_config)
        try:
            assert hub.treasury.committee(iss.cid) == (att_p.owner,)
            assert hub.owner_of[consumer.address] == cons_p.owner  # anchor persisted
            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"
        finally:
            await _stop(att_stop, att_task)
            await _stop(hub_stop, hub_task)

    asyncio.run(scenario())


@pytest.mark.interop
def test_committee_mode_refuses_a_job_without_owners_and_draws_for_restored_escrow(tmp_path):
    hub_path, att_path = str(tmp_path / "hub.cbor"), str(tmp_path / "attester.cbor")
    consumer_path = str(tmp_path / "consumer.cbor")
    cli.cmd_wallet_new(hub_path)
    cli.cmd_wallet_new(att_path)
    cli.cmd_wallet_new(consumer_path, genesis=100)
    owner_1, owner_2, owner_3 = (crypto.generate_keypair()[0] for _ in range(3))
    delegation = _delegation_file(tmp_path, "hub", owner_1, hub_path)
    att_config = NodeConfig(delegation=_delegation_file(tmp_path, "att", owner_2, att_path))
    job, proof = _job()

    async def scenario():
        # Committee mode, consumer owner unknown: refused before anything settles.
        hub, stop, task = await _start(hub_path, NodeConfig(delegation=delegation,
                                                            attester_committee=1))
        try:
            consumer = store.load_node(consumer_path)
            with pytest.raises(ValueError, match="committee needs"):
                cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1)
            assert consumer.balance(NATIVE) == 100 and hub.treasury.pending_rewards == {}
        finally:
            await _stop(stop, task)

        # Escrowed without a committee, by a daemon that knows the attester's owner ...
        hub, stop, task = await _start(hub_path, NodeConfig(delegation=delegation))
        try:
            assert hub.learn_owner(*_owned_by(store.load_node(att_path), owner_2))
            consumer = store.load_node(consumer_path)
            iss = cli.complete_job(hub, consumer, job, proof, escrow=10, timestamp=1,
                                   consumer_owner=_owned_by(consumer, owner_3))
            assert hub.treasury.committee(iss.cid) is None
            await asyncio.sleep(0.05)
        finally:
            await _stop(stop, task)

        # ... gets one when the daemon restarts with --attester-committee, and pays out.
        hub, hub_stop, hub_task = await _start(hub_path, NodeConfig(delegation=delegation,
                                                                    attester_committee=1))
        attester, att_stop, att_task = await _start(att_path, att_config)
        try:
            assert hub.treasury.committee(iss.cid) == (hub.owner_of[attester.account.address],)
            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"
        finally:
            await _stop(att_stop, att_task)
            await _stop(hub_stop, hub_task)

    asyncio.run(scenario())
