"""Attesters are owed a share of each released reward (#412, R4a).

``Treasury(attester_fee_bps=...)`` owes each of the k counted owners one equal fee, keyed by
its attesting key; the worker's wallet is credited the whole reward and pays the fees as PLS
Knits (``AsyncioP2PNode.pay_attester_fees``). Same-owner jobs still earn, with no cap per
owner, after attestation by other owners.
"""
from __future__ import annotations

import asyncio
import random

import pytest

from knitweb.app.cli import DEFAULT_ATTESTER_FEE_BPS, NodeConfig
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work, attester_fee

FAR = 2**53


def _escrow(t: Treasury, escrow: int = 1_000):
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10**9}), AccountNode()
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 1, "originator": "org-1",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/1"}]},
                             originator_pub=pub)
    proof = execute(job, priv)
    return consumer, worker, job, proof, t.reward_verified_work(
        consumer, worker, escrow, job, proof, timestamp=1)


@pytest.mark.property
def test_fees_never_exceed_their_share_and_the_worker_keeps_the_rest():
    rng = random.Random(412)
    for _ in range(2_000):
        amount, bps, k = rng.randrange(10**12), rng.randrange(10_001), rng.randint(1, 9)
        fee = attester_fee(amount, bps, k)
        assert 0 <= k * fee <= amount * bps // 10_000 <= amount
        assert (amount - k * fee) + k * fee == amount


@pytest.mark.property
@pytest.mark.parametrize("committee", [None, 4])
def test_release_owes_one_fee_to_each_of_k_owners(committee):
    k = 2
    t = Treasury(attestations_required=k, committee_size=committee, attester_fee_bps=1_000)
    consumer, worker, job, proof, iss = _escrow(t)
    owner_of = {consumer.address: "c", worker.address: "w"}
    atts = []
    for i in range(6):  # owner o{i} runs two nodes
        for _ in range(2):
            acct = AccountNode()
            owner_of[acct.address] = f"o{i}"
            atts.append((f"o{i}", acct, attest_useful_work(job, proof, iss, acct.priv)))
    members = set(t.draw_committee(iss.cid, owner_of) or {f"o{i}" for i in range(6)})
    before = worker.balance(NATIVE)
    assert t.release(iss.cid, [a for _, _, a in atts], owner_of) is not None
    fee = attester_fee(iss.amount, 1_000, k)
    assert fee > 0 and worker.balance(NATIVE) == before + iss.amount
    assert sorted(t.fees_owed.values()) == [fee] * k
    expected = sorted(members)[:k]
    for owner in expected:  # the smallest attesting key of each counted owner
        assert min(a.author_pub for o, _, a in atts if o == owner) in t.fees_owed


@pytest.mark.property
def test_fees_owed_survive_a_restart_and_bad_records_are_refused():
    t = Treasury(attester_fee_bps=2_500)
    consumer, worker, job, proof, iss = _escrow(t)
    acct = AccountNode()
    owners = {consumer.address: "c", worker.address: "w", acct.address: "a"}
    assert t.release(iss.cid, [attest_useful_work(job, proof, iss, acct.priv)], owners)
    restored = Treasury(attester_fee_bps=2_500)
    restored.restore_escrow(t.escrow_record(), worker)
    assert restored.fees_owed == t.fees_owed == {acct.pub: iss.amount // 4}
    bad = dict(t.escrow_record(), fees_owed=[[acct.pub, -1]])
    with pytest.raises(ValueError):
        Treasury().restore_escrow(bad, worker)
    assert "fees_owed" not in Treasury().escrow_record()


@pytest.mark.property
def test_fee_settings_are_validated():
    assert Treasury().attester_fee_bps == 0
    for bad, exc in ((-1, ValueError), (10_001, ValueError), (True, TypeError)):
        with pytest.raises(exc):
            Treasury(attester_fee_bps=bad)
    assert NodeConfig().attester_fee_bps == DEFAULT_ATTESTER_FEE_BPS == 1_000
    assert NodeConfig.from_env({"PULSE_ATTESTER_FEE_BPS": "0"}).attester_fee_bps == 0
    with pytest.raises(ValueError):
        NodeConfig(attester_fee_bps=10_001)


@pytest.mark.property
def test_the_daemon_pays_the_fee_to_the_attesters_pay_to_address():
    async def scenario():
        t = Treasury(attester_fee_bps=1_000)
        consumer, worker, job, proof, iss = _escrow(t)
        hub = AsyncioP2PNode(account=worker, treasury=t)
        for acct in (consumer, worker):
            delegation = delegation_record(crypto.generate_keypair()[0], acct.pub,
                                           not_before=0, expires=FAR)
            assert hub.learn_owner(profile_record(acct.priv, delegation, created_at=1),
                                   delegation)
        attester = AsyncioP2PNode(account=AccountNode())
        delegation = delegation_record(crypto.generate_keypair()[0], attester.account.pub,
                                       not_before=0, expires=FAR)
        attester.profile = profile_record(attester.account.priv, delegation, created_at=1)
        attester.delegation = delegation
        async with hub, attester:
            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"
            await hub._fee_task
        fee = attester_fee(iss.amount, 1_000, 1)
        assert fee > 0 and t.fees_owed == {}
        assert attester.account.pending_balance(NATIVE) == fee  # pending until witnessed (G6)
        assert worker.balance(NATIVE) == 1_000 + iss.amount - fee

    asyncio.run(scenario())
