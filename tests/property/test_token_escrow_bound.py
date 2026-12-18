"""The mint never exceeds the escrow, at any emission rate and any standing (#413).

The standing bonus scales the policy reward by up to +25%. Before #413 it was clamped again to
the supply and epoch caps only, so at a rate above 8/10 a worker with full standing was minted
more than the escrow its consumer spent (1,250 for an escrow of 1,000 at rate 1/1).
"""
from __future__ import annotations

import random

import pytest

from knitweb.core import crypto
from knitweb.fabric.observation import FieldObservation, attest_observation
from knitweb.ledger.node import AccountNode
from knitweb.p2p.standing import PeerStanding
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, EmissionPolicy, Treasury
from knitweb.token.par import ObservationBounty, ObservationTreasury

RATES = [(0, 1), (1, 2), (4, 5), (9, 10), (1, 1), (3, 2), (5, 1)]
STREAKS = [0, 1, 26, 52, 80]


def _job(i: int):
    priv, pub = crypto.generate_keypair()
    asset = {"origintrail_id": i, "originator": f"org-{i}",
             "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}]}
    job = SynapticCompileJob(asset=asset, originator_pub=pub)
    return job, execute(job, priv)


def _standing(address: str, streak: int) -> PeerStanding:
    standing = PeerStanding()
    for _ in range(streak):
        standing.credit(address)
    return standing


@pytest.mark.property
@pytest.mark.parametrize("rate", RATES)
def test_work_mint_never_exceeds_escrow(rate):
    for i, (streak, escrow) in enumerate((s, e) for s in STREAKS for e in (1, 7, 1_000)):
        consumer, worker = AccountNode(genesis_balances={NATIVE: 10_000}), AccountNode()
        t = Treasury(EmissionPolicy(rate_num=rate[0], rate_den=rate[1]))
        job, proof = _job(i)
        iss = t.reward_verified_work(consumer, worker, escrow, job, proof, timestamp=i,
                                     standing=_standing(worker.address, streak))
        assert 0 <= iss.amount <= escrow
        assert t.total_minted == iss.amount


@pytest.mark.property
def test_full_standing_at_rate_one_mints_exactly_the_escrow():
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10_000}), AccountNode()
    t = Treasury(EmissionPolicy(rate_num=1, rate_den=1))
    job, proof = _job(1)
    iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1,
                                 standing=_standing(worker.address, 60))
    assert iss.amount == 1_000  # was 1,250


@pytest.mark.property
def test_bonus_still_applies_below_the_escrow_bound():
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10_000}), AccountNode()
    t = Treasury(EmissionPolicy())  # rate 1/2: 500 at par, 625 with full standing
    job, proof = _job(1)
    iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1,
                                 standing=_standing(worker.address, 60))
    assert iss.amount == 625


@pytest.mark.property
@pytest.mark.parametrize("rate", RATES)
def test_observation_mint_never_exceeds_escrow(rate):
    for streak in STREAKS:
        consumer, observer = AccountNode(genesis_balances={NATIVE: 10_000}), AccountNode()
        bounty = ObservationBounty(consumer=consumer.address, geohash_prefix="u173",
                                   label="hydrant", escrow=1_000, beat_open=0, beat_close=100)
        obs = FieldObservation(geohash="u173zq", alt_band=0, label="hydrant",
                               backend="scene_semantic", confidence_milli=1000,
                               target="bafy-target-node", observer=observer.address, beat=50)
        att = attest_observation(obs, observer.priv)
        t = ObservationTreasury(EmissionPolicy(rate_num=rate[0], rate_den=rate[1]))
        iss = t.reward_verified_observation(consumer, observer, bounty, obs, att, timestamp=1,
                                            standing=_standing(observer.address, streak))
        assert iss is not None and 0 <= iss.amount <= bounty.escrow


@pytest.mark.property
def test_clamp_respects_every_bound():
    rng = random.Random(413)
    for _ in range(2_000):
        policy = EmissionPolicy(rate_num=rng.randint(0, 5), rate_den=rng.randint(1, 5),
                                max_supply=rng.choice([None, rng.randint(0, 10_000)]))
        amount, escrow = rng.randint(0, 20_000), rng.randint(-5, 10_000)
        minted = rng.randint(0, 12_000)
        remaining = rng.choice([None, rng.randint(-100, 10_000)])
        got = policy.clamp(amount, escrow, minted, remaining)
        assert 0 <= got <= min(amount, max(0, escrow))
        if policy.max_supply is not None:
            assert got <= max(0, policy.max_supply - minted)
        if remaining is not None:
            assert got <= max(0, remaining)
        assert policy.reward(escrow, minted, remaining) == (
            0 if escrow <= 0 else policy.clamp(escrow * policy.rate_num // policy.rate_den,
                                               escrow, minted, remaining))
