"""Witnessed issuance across ``pulse node`` daemons (#410, R2).

Four daemons of four owners form one PLS web. Their wallet keys are its witness set, so each
daemon is also a witness. A job finished at the hub is released by the attester, credited by
the witness quorum, and then paid on to a third daemon, which confirms the payment with the
same witnesses. Before R2 the last step failed: no witness knew the minted PLS. The attester
fee (R4a) is paid from the credited reward and becomes final at the attester the same way.
"""

import asyncio
import json
import socket

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, attest_useful_work, attester_fee

FAR = 2**53


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


async def _until(cond, timeout=10.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


@pytest.mark.interop
def test_minted_pls_is_credited_by_the_witness_daemons_and_final_at_a_remote_payee(tmp_path):
    names = ["hub", "att", "payee", "w4"]
    paths = {n: str(tmp_path / f"{n}.cbor") for n in names}
    for n in names:
        cli.cmd_wallet_new(paths[n])
    pubs = {n: store.load_node(paths[n]).pub for n in names}
    owners = {n: crypto.generate_keypair()[0] for n in names + ["consumer"]}
    ports = dict(zip(names, _free_ports(len(names))))
    peers = tuple(f"127.0.0.1:{ports[n]}" for n in names)
    consumer = AccountNode(genesis_balances={NATIVE: 1000})
    genesis = {consumer.pub: 1000}

    def config(n):
        rec = delegation_record(owners[n], pubs[n], not_before=0, expires=FAR)
        dpath = tmp_path / f"{n}.delegation.json"
        dpath.write_text(json.dumps(rec))
        return NodeConfig(witnesses=tuple(pubs.values()), witness_peers=peers,
                          delegation=str(dpath))

    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": 1, "originator": "org-1",
               "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
        originator_pub=pub)
    proof = execute(job, priv)

    async def start(n):
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            paths[n], ("127.0.0.1", ports[n]), ready=ready, stop=stop, autosave_poll_s=0.05,
            config=config(n), on_start=live.append, witness_genesis=genesis,
            witness_poll_s=0.2))
        await asyncio.wait_for(ready.wait(), timeout=5)
        return live[0], stop, task

    async def scenario():
        nodes = {n: await start(n) for n in names}
        hub, att, payee = (nodes[n][0] for n in ("hub", "att", "payee"))
        try:
            assert hub.treasury.witnessed and all(nodes[n][0].debit_witness for n in names)
            delegation = delegation_record(owners["consumer"], consumer.pub, not_before=0,
                                           expires=FAR)
            iss = cli.complete_job(hub, consumer, job, proof, escrow=100, timestamp=1,
                                   consumer_owner=(profile_record(consumer.priv, delegation,
                                                                  created_at=1), delegation))
            assert hub.account.balance(NATIVE) == 100

            status = await att.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, att.account.priv))
            assert status == "released"
            await _until(lambda: not hub.treasury.awaiting_witness)
            await _until(lambda: not hub.treasury.fees_owed and hub._fee_task.done())
            fee = attester_fee(iss.amount, cli.DEFAULT_ATTESTER_FEE_BPS, 1)
            assert fee > 0 and hub.account.balance(NATIVE) == 100 + iss.amount - fee
            await _until(lambda: all(nodes[n][0].debit_witness.minted == iss.amount
                                     for n in names))
            # The fee is final at the attester: its witnesses know the minted PLS now.
            await _until(lambda: att.account.balance(NATIVE) == fee)

            send = 100 + iss.amount - fee - 20   # more than the escrow: it needs the mint
            await hub.send_knit(payee.address, payee.account.pub, NATIVE, send, 2)
            await _until(lambda: payee.account.balance(NATIVE) == send)
            assert payee.account.pending == {}
            for n in names:
                w = nodes[n][0].debit_witness
                await _until(lambda: w.balance(payee.account.pub) == send)
                assert w.balance(hub.account.pub) == 20
        finally:
            for n in names:
                nodes[n][1].set()
            for n in names:
                await nodes[n][2]
        return iss, send

    iss, send = asyncio.run(scenario())
    # The witness views are on disk: a restarted witness keeps the credit and the nonces.
    view = store.load_debit_witness(cli._debit_witness_path(paths["w4"]),
                                    store.load_node(paths["w4"]).priv)
    assert view.minted == iss.amount
    assert cli.cmd_balance(paths["payee"]) == send


@pytest.mark.interop
def test_witness_peers_need_the_witness_keys():
    with pytest.raises(ValueError, match="witness keys"):
        NodeConfig(witness_peers=("127.0.0.1:1",))
    key = crypto.generate_keypair()[1]
    with pytest.raises(ValueError):
        NodeConfig(witnesses=(key,), witness_peers=("not an address",))
    env = {"PULSE_WITNESSES": key, "PULSE_WITNESS_PEERS": "127.0.0.1:1, tcp://127.0.0.1:2"}
    assert NodeConfig.from_env(env).witness_peers == ("127.0.0.1:1", "tcp://127.0.0.1:2")
