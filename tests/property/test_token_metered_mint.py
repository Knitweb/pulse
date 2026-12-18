"""The mint follows the metered work, not the escrow (#409).

With ``EmissionPolicy.unit_price`` set, a verified job mints at most
``rate * min(escrow, metered_units * unit_price)``. Same-owner jobs still earn, with no cap per
owner, and payout still needs independent attestation; only the base changes.
"""
from __future__ import annotations

import random

import pytest

from knitweb.app.cli import DEFAULT_MINT_UNIT_PRICE, NodeConfig
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p.standing import PeerStanding
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.synaptic.origintrail import resolve_asset
from knitweb.synaptic import bytecode as _bc
from knitweb.token.mint import NATIVE, EmissionPolicy, Treasury, attest_useful_work, metered_units
from knitweb.token.par import ObservationTreasury


def _job(i: int, sources: int = 1):
    priv, pub = crypto.generate_keypair()
    asset = {"origintrail_id": i, "originator": f"org-{i}",
             "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}/{j}"}
                                for j in range(sources)]}
    job = SynapticCompileJob(asset=asset, originator_pub=pub)
    return job, execute(job, priv)


@pytest.mark.property
def test_metered_units_is_what_reexecution_reproduces():
    for sources in (1, 3, 12):
        job, proof = _job(sources, sources)
        assert metered_units(proof) == len(_bc.compile_bundle(*resolve_asset(job.asset))) > 0


@pytest.mark.property
def test_mint_never_exceeds_rate_times_metered_work_or_escrow():
    rng = random.Random(409)
    for i in range(40):
        rate = rng.choice([(1, 2), (1, 1), (3, 2), (0, 1)])
        price = rng.choice([0, 1, 3, 50])
        policy = EmissionPolicy(rate_num=rate[0], rate_den=rate[1], unit_price=price)
        escrow = rng.choice([1, 10, 1_000, 10**9])
        consumer, worker = AccountNode(genesis_balances={NATIVE: 10**9}), AccountNode()
        standing = PeerStanding()
        for _ in range(rng.randint(0, 60)):
            standing.credit(worker.address)
        job, proof = _job(i, rng.randint(1, 6))
        iss = Treasury(policy).reward_verified_work(consumer, worker, escrow, job, proof,
                                                     timestamp=i, standing=standing)
        bound = min(escrow, metered_units(proof) * price)
        assert 0 <= iss.amount <= bound
        assert iss.amount <= bound * rate[0] // rate[1] * 5 // 4  # at most +25% standing


@pytest.mark.property
def test_a_larger_escrow_does_not_raise_the_mint():
    job, proof = _job(1)
    units = metered_units(proof)
    amounts = []
    for escrow in (units, 10 * units, 10**9):
        consumer, worker = AccountNode(genesis_balances={NATIVE: 10**9}), AccountNode()
        iss = Treasury(EmissionPolicy(unit_price=1)).reward_verified_work(
            consumer, worker, escrow, job, proof, timestamp=1)
        amounts.append(iss.amount)
    assert amounts == [units // 2] * 3


@pytest.mark.property
def test_more_output_mints_more():
    small, big = _job(1, 1), _job(2, 12)
    mints = []
    for job, proof in (small, big):
        consumer, worker = AccountNode(genesis_balances={NATIVE: 10**9}), AccountNode()
        mints.append(Treasury(EmissionPolicy(unit_price=1)).reward_verified_work(
            consumer, worker, 10**6, job, proof, timestamp=1).amount)
    assert 0 < mints[0] < mints[1]


@pytest.mark.property
def test_self_dealing_grows_linearly_not_geometrically():
    """The loop that turned 1,000 into 57,654 under the escrow base (docs/PLS_ECONOMICS.md)."""
    def loop(policy):
        t = Treasury(policy)
        a, b = AccountNode(genesis_balances={NATIVE: 1_000}), AccountNode()
        att_priv = crypto.generate_keypair()[0]
        att = crypto.address(crypto.public_from_private(att_priv))
        owners = {a.address: "owner", b.address: "owner", att: "other-owner"}
        minted = []
        for i in range(10):
            consumer, worker = (a, b) if a.balance(NATIVE) >= b.balance(NATIVE) else (b, a)
            job, proof = _job(i)
            iss = t.reward_verified_work(consumer, worker, consumer.balance(NATIVE), job, proof,
                                         timestamp=i)
            assert t.release(iss.cid, [attest_useful_work(job, proof, iss, att_priv)], owners)
            minted.append((iss.amount, metered_units(proof)))
        return a.balance(NATIVE) + b.balance(NATIVE), minted

    escrow_total, _ = loop(EmissionPolicy())
    metered_total, minted = loop(EmissionPolicy(unit_price=1))
    assert escrow_total == 57_654
    # Same-owner jobs still earn (no cap, after independent attestation), but only for
    # the output they produced: each mint is half its metered bytes.
    assert all(amount == units // 2 > 0 for amount, units in minted)
    assert metered_total == 1_000 + sum(amount for amount, _ in minted) < 2_000


@pytest.mark.property
def test_padded_output_buys_a_bigger_mint_per_byte():
    """The job poster controls the output size: padding the asset raises the base byte for byte.

    So the metered rule does not make self-dealing unprofitable by itself. It makes every
    minted PLS-wei cost ``1 / (rate * unit_price)`` bytes of verified output, and whether that
    bites depends on ``unit_price`` against the real compute cost per byte.
    """
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10**9}), AccountNode()
    job, proof = _job(7, 400)
    units = metered_units(proof)
    iss = Treasury(EmissionPolicy(unit_price=1)).reward_verified_work(
        consumer, worker, 10**6, job, proof, timestamp=1)
    assert units > 10_000 and iss.amount == units // 2


@pytest.mark.property
def test_observation_treasury_refuses_a_metered_policy():
    with pytest.raises(ValueError):
        ObservationTreasury(EmissionPolicy(unit_price=1))


@pytest.mark.property
def test_metered_policy_needs_work_units():
    policy = EmissionPolicy(unit_price=1)
    with pytest.raises(TypeError):
        policy.reward(100, 0)
    with pytest.raises(ValueError):
        policy.mint_bound(100, -1)
    assert EmissionPolicy().reward(100, 0) == 50  # unmetered: the escrow is the base
    with pytest.raises(ValueError):
        EmissionPolicy(unit_price=-1)
    with pytest.raises(TypeError):
        EmissionPolicy(unit_price=True)


@pytest.mark.property
def test_node_config_mint_unit_price():
    assert NodeConfig().mint_unit_price == DEFAULT_MINT_UNIT_PRICE == 1
    assert NodeConfig.from_env({"PULSE_MINT_UNIT_PRICE": "7"}).mint_unit_price == 7
    assert NodeConfig.from_env({"PULSE_MINT_UNIT_PRICE": "7"}, mint_unit_price=3).mint_unit_price == 3
    with pytest.raises(ValueError):
        NodeConfig(mint_unit_price=-1)
    with pytest.raises(ValueError):
        NodeConfig.from_env({"PULSE_MINT_UNIT_PRICE": "lots"})
