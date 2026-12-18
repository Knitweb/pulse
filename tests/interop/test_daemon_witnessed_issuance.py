"""Witnessed issuance and attester bonds across ``pulse node`` daemons (#410 R2, #439).

Four daemons of four owners form one PLS web. Their wallet keys are its witness set, so each
daemon is also a witness, and they finalise checkpoints together. The attester locks a bond
with the witnesses first: under witnessed issuance only bonded attesters count toward k. A job
finished at the hub is released by the bonded attester, credited by the witness quorum, and
then paid on to a third daemon, which confirms the payment with the same witnesses. The
attester fee (R4a) is paid from the credited reward and becomes final at the attester the same
way. A bond comes back after its epochs; false work or an exposed key burns it.
"""

import asyncio
import json
import socket
import time

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.fabric.attest import attest
from knitweb.fabric.equivocation import prove_false_work
from knitweb.ledger.lock import exposure_record
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute, job_record_contradicts
from knitweb.token.mint import NATIVE, attest_useful_work, attester_fee

FAR = 2**53
EPOCH_MS = 150
NAMES = ["hub", "att", "payee", "w4"]


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


async def _until(cond, timeout=15.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


def _job(n=1):
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": n, "originator": f"org-{n}",
               "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{n}"}]},
        originator_pub=pub)
    return job, execute(job, priv)


class Web:
    """Four witness daemons with checkpoints; ``att`` holds PLS for a bond."""

    def __init__(self, tmp_path, *, att_funds=50, bond=10, bond_epochs=100):
        self.paths = {n: str(tmp_path / f"{n}.cbor") for n in NAMES}
        cli.cmd_wallet_new(self.paths["hub"])
        cli.cmd_wallet_new(self.paths["att"], genesis=att_funds)
        cli.cmd_wallet_new(self.paths["payee"])
        cli.cmd_wallet_new(self.paths["w4"])
        self.pubs = {n: store.load_node(self.paths[n]).pub for n in NAMES}
        self.owners = {n: crypto.generate_keypair()[0] for n in NAMES + ["consumer"]}
        self.ports = dict(zip(NAMES, _free_ports(len(NAMES))))
        self.consumer = AccountNode(genesis_balances={NATIVE: 1000})
        self.genesis = {self.consumer.pub: 1000, self.pubs["att"]: att_funds}
        self.bond, self.bond_epochs = bond, bond_epochs
        self.genesis_ms = time.time_ns() // 1_000_000
        self.tmp_path = tmp_path
        self.nodes = {}

    def config(self, n):
        rec = delegation_record(self.owners[n], self.pubs[n], not_before=0, expires=FAR)
        dpath = self.tmp_path / f"{n}.delegation.json"
        dpath.write_text(json.dumps(rec))
        peers = tuple(f"127.0.0.1:{self.ports[m]}" for m in NAMES)
        return NodeConfig(
            witnesses=tuple(self.pubs.values()), witness_peers=peers, delegation=str(dpath),
            checkpoints=True, epoch_ms=EPOCH_MS, checkpoint_genesis_ms=self.genesis_ms,
            checkpoint_peers=tuple(p for m, p in zip(NAMES, peers) if m != n),
            lock_bond=self.bond if n == "att" else 0, bond_epochs=self.bond_epochs)

    async def start(self, n):
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            self.paths[n], ("127.0.0.1", self.ports[n]), ready=ready, stop=stop,
            autosave_poll_s=0.05, config=self.config(n), on_start=live.append,
            witness_genesis=self.genesis, witness_poll_s=0.1))
        await asyncio.wait_for(ready.wait(), timeout=5)
        self.nodes[n] = (live[0], stop, task)
        return live[0]

    def __getitem__(self, n):
        return self.nodes[n][0]

    async def stop(self):
        for n in self.nodes:
            self.nodes[n][1].set()
        for n in self.nodes:
            await self.nodes[n][2]

    def complete(self, job, proof, escrow=100, ts=1):
        delegation = delegation_record(self.owners["consumer"], self.consumer.pub,
                                       not_before=0, expires=FAR)
        return cli.complete_job(self["hub"], self.consumer, job, proof, escrow=escrow,
                                timestamp=ts, consumer_owner=(profile_record(
                                    self.consumer.priv, delegation, created_at=1), delegation))

    def supplies(self):
        return [self[n].lock_book.supply() for n in NAMES]


@pytest.mark.interop
def test_a_bonded_attester_releases_minted_pls_that_is_final_at_a_remote_payee(tmp_path):
    web = Web(tmp_path)
    job, proof = _job()

    async def scenario():
        for n in NAMES:
            await web.start(n)
        hub, att, payee = web["hub"], web["att"], web["payee"]
        try:
            assert hub.treasury.witnessed and all(web[n].lock_book for n in NAMES)
            # The attester's bond: locked, debited by a witness quorum, proven.
            await _until(lambda: att.bonded(att.account.pub))
            assert att.account.balance(NATIVE) == 40
            await _until(lambda: all(web[n].lock_book.locked == 10 for n in NAMES))

            iss = web.complete(job, proof)
            assert hub.account.balance(NATIVE) == 100
            status = await att.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, att.account.priv))
            assert status == "released" and hub.bonded(att.account.pub)
            await _until(lambda: not hub.treasury.awaiting_witness)
            await _until(lambda: not hub.treasury.fees_owed and hub._fee_task.done())
            fee = attester_fee(iss.amount, cli.DEFAULT_ATTESTER_FEE_BPS, 1)
            assert fee > 0 and hub.account.balance(NATIVE) == 100 + iss.amount - fee
            await _until(lambda: all(web[n].debit_witness.minted == iss.amount for n in NAMES))
            # The fee is final at the attester: its witnesses know the minted PLS now.
            await _until(lambda: att.account.balance(NATIVE) == 40 + fee)

            send = 100 + iss.amount - fee - 20   # more than the escrow: it needs the mint
            await hub.send_knit(payee.address, payee.account.pub, NATIVE, send, 2)
            await _until(lambda: payee.account.balance(NATIVE) == send)
            assert payee.account.pending == {}
            for n in NAMES:
                w = web[n].debit_witness
                await _until(lambda: w.balance(payee.account.pub) == send)
                assert w.balance(hub.account.pub) == 20
            # genesis + minted = circulating + locked + burned at every witness
            for s in web.supplies():
                assert s.conserved and s.funded == 0
                assert (s.minted, s.locked, s.burned) == (iss.amount, 10, 0)
        finally:
            await web.stop()
        return iss, send

    iss, send = asyncio.run(scenario())
    # The witness views and lock books are on disk.
    priv = store.load_node(web.paths["w4"]).priv
    dpath = cli._debit_witness_path(web.paths["w4"])
    view = store.load_debit_witness(dpath, priv)
    book = store.load_lock_book(dpath, view)
    assert view.minted == iss.amount and book.locked == 10 and book.supply().conserved
    assert book.supply().genesis == 1050
    assert cli.cmd_balance(web.paths["payee"]) == send


@pytest.mark.interop
def test_an_unbonded_attester_does_not_count_until_it_bonds(tmp_path):
    web = Web(tmp_path, bond=0)
    job, proof = _job(2)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        hub, att = web["hub"], web["att"]
        try:
            iss = web.complete(job, proof)
            work = attest_useful_work(job, proof, iss, att.account.priv)
            status = await att.send_attestation(hub.address, work)
            assert status == "pending"   # kept, but it does not count: no bond
            assert iss.cid in hub.treasury.pending_rewards
            assert not hub.treasury.awaiting_witness
            # Once bonded, the same attestation counts: the proof rides along this time.
            await att.lock_bond(10, until=1_000)
            await _until(lambda: att.bonded(att.account.pub))
            assert await att.send_attestation(hub.address, work) == "released"
            await _until(lambda: not hub.treasury.awaiting_witness)
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_bond_comes_back_after_its_epochs_and_is_renewed(tmp_path):
    web = Web(tmp_path, bond_epochs=3)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        att = web["att"]
        try:
            await _until(lambda: att.bonded(att.account.pub))
            first = next(iter(att.own_locks))
            await _until(lambda: att.own_locks[first].released, timeout=30)
            # Released by every witness, and a new bond took its place.
            await _until(lambda: all(web[n].lock_book.state.get(first) == "released"
                                     for n in NAMES))
            await _until(lambda: len(att.own_locks) >= 2 and att.bonded(att.account.pub),
                         timeout=30)
            assert att.account.balance(NATIVE) + 10 * sum(
                not o.released for o in att.own_locks.values()) == 50
            assert all(s.conserved and s.burned == 0 for s in web.supplies())
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_false_work_and_an_exposed_key_burn_bonds_at_the_witness_daemons(tmp_path):
    web = Web(tmp_path)
    job, proof = _job(3)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        hub, att, payee = web["hub"], web["att"], web["payee"]
        try:
            await _until(lambda: att.bonded(att.account.pub))
            await _until(lambda: all(web[n].lock_book.locked == 10 for n in NAMES))
            # Every daemon learns the bond when the attester's work attestation reaches it.
            iss = web.complete(job, proof)
            await att.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, att.account.priv))
            for n in NAMES:
                web[n].learn_bonds(att.bonds.proofs_of(att.account.pub, 0))

            # A false `useful` attestation, proven by re-execution, burns the bond.
            record = {"kind": "pls-work-attestation", "issuance": "iss-cid", "job": job.cid,
                      "job_digest": "00" * 32, "verdict": "useful",
                      "attester": att.account.address}
            lie = attest(record, att.account.priv, author_field="attester")
            ev = prove_false_work(lie, job.to_record(), "r", work_check=job_record_contradicts)
            for n in ("hub", "payee", "w4"):
                assert await att.gossip_slashing_evidence(web[n].address, ev)
            for n in ("hub", "payee", "w4"):
                lock_book = web[n].lock_book
                assert lock_book.burned_locks == 10 and lock_book.locked == 0
                assert lock_book.supply().conserved
                assert not web[n].bonded(att.account.pub)

            # An exposed key: its PLS is burned and no witness attests a debit from it.
            acks = await payee.report_exposure(exposure_record(att.account.priv))
            assert acks == 3
            for n in NAMES:
                w = web[n].debit_witness
                assert att.account.pub in w.frozen and web[n].lock_book.supply().conserved
            await att.send_knit(payee.address, payee.account.pub, NATIVE, 1, 5)
            await asyncio.sleep(0.5)   # a few witness rounds
            assert payee.account.balance(NATIVE) == 0 and payee.account.pending
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_witness_peers_need_the_witness_keys_and_checkpoints():
    with pytest.raises(ValueError, match="witness keys"):
        NodeConfig(witness_peers=("127.0.0.1:1",))
    key = crypto.generate_keypair()[1]
    with pytest.raises(ValueError):
        NodeConfig(witnesses=(key,), witness_peers=("not an address",))
    with pytest.raises(ValueError, match="checkpoints"):
        NodeConfig(witnesses=(key,), witness_peers=("127.0.0.1:1",))
    cp = dict(witnesses=(key,), checkpoints=True, checkpoint_genesis_ms=0)
    with pytest.raises(ValueError, match="witness peers"):
        NodeConfig(lock_bond=5, **cp)
    with pytest.raises(ValueError, match="below"):
        NodeConfig(witness_peers=("127.0.0.1:1",), lock_bond=5, attester_bond=6, **cp)
    for bad in (dict(attester_bond=0), dict(lock_bond=-1), dict(bond_epochs=0)):
        with pytest.raises(ValueError):
            NodeConfig(**bad)
    env = {"PULSE_WITNESSES": key, "PULSE_WITNESS_PEERS": "127.0.0.1:1, tcp://127.0.0.1:2",
           "PULSE_CHECKPOINTS": "1", "PULSE_CHECKPOINT_GENESIS_MS": "0",
           "PULSE_ATTESTER_BOND": "7", "PULSE_LOCK_BOND": "9", "PULSE_BOND_EPOCHS": "4"}
    config = NodeConfig.from_env(env)
    assert config.witness_peers == ("127.0.0.1:1", "tcp://127.0.0.1:2")
    assert (config.attester_bond, config.lock_bond, config.bond_epochs) == (7, 9, 4)
