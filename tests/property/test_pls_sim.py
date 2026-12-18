"""The PLS economics simulation (tools/pls_sim.py) is deterministic, keeps its invariants, and
uses the reward rule of token/mint.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p.standing import PeerStanding
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, EmissionPolicy, Treasury, attest_useful_work

_PATH = Path(__file__).resolve().parents[2] / "tools" / "pls_sim.py"
_spec = importlib.util.spec_from_file_location("pls_sim", _PATH)
sim = importlib.util.module_from_spec(_spec)
sys.modules["pls_sim"] = sim  # dataclasses resolve their module by name
_spec.loader.exec_module(sim)

SMALL = sim.Params(epochs=12, dealers=1, rings=1, exposure_ppm=20_000)


def _job(i: int):
    priv, pub = crypto.generate_keypair()
    asset = {"origintrail_id": i, "originator": f"org-{i}",
             "linked_sources": [{"type": "IFRS_File", "url": f"https://x.example/{i}"}]}
    job = SynapticCompileJob(asset=asset, originator_pub=pub)
    return job, execute(job, priv)


@pytest.mark.property
def test_same_seed_same_bytes_other_seed_other_run():
    a = json.dumps(sim.run(SMALL), sort_keys=True)
    assert a == json.dumps(sim.run(SMALL), sort_keys=True)
    assert a != json.dumps(sim.run(replace(SMALL, seed=SMALL.seed + 1)), sort_keys=True)


@pytest.mark.property
@pytest.mark.parametrize("k", [1, 3])
@pytest.mark.parametrize("personhood", [False, True])
@pytest.mark.parametrize("selection", ["solicited", "committee"])
def test_no_payout_without_k_foreign_owners(k, personhood, selection):
    s = sim.Sim(replace(SMALL, k=k, personhood=personhood, selection=selection))
    s.run()
    assert s.releases
    for rel in s.releases:
        assert len(rel["owners"]) >= k
        assert not set(rel["owners"]) & set(rel["parties"])


@pytest.mark.property
@pytest.mark.parametrize("m", [None, 5])
def test_committee_is_drawn_once_without_the_parties_and_only_it_counts(m):
    """The model of ``Treasury(committee_size=m)`` with personhood-bound owners (#411)."""
    s = sim.Sim(replace(SMALL, k=3, personhood=True, selection="committee", committee_size=m))
    drawn = {}
    original = s.candidates

    def watch(r):
        committee = original(r)
        assert drawn.setdefault(r.seq, list(committee)) == committee  # drawn once
        return committee

    s.candidates = watch
    s.run()
    assert s.releases
    for rel in s.releases:
        members = {s.owner(a.wallet) for a in drawn[rel["seq"]]}
        assert len(members) == len(drawn[rel["seq"]]) <= (m or 3)  # one seat per person
        assert not members & set(rel["parties"])
        assert set(rel["owners"]) <= members
    with pytest.raises(ValueError):
        sim.Params(k=3, committee_size=2)


@pytest.mark.property
def test_nothing_is_paid_out_when_nobody_attests():
    res = sim.run(sim.Params(epochs=8, altruism_bps=0))
    assert res["summary"]["released"] == 0
    assert res["summary"]["supply_final"] == res["summary"]["supply_initial"]
    assert max(res["series"]["pending"]) > 0  # work was done and escrowed, never paid


@pytest.mark.property
def test_burn_on_exposure_reduces_supply_by_the_balance():
    s = sim.Sim(sim.Params(epochs=3))
    s.run()
    w = max(s.wallets, key=lambda x: (x.balance, -x.wid))
    before, balance = s.circulating(), w.balance
    assert balance > 0
    assert s.expose(w) == balance
    assert s.circulating() == before - balance
    assert w.balance == 0


@pytest.mark.property
def test_supply_identity_holds_every_epoch_with_exposures():
    res = sim.run(SMALL)
    series, initial = res["series"], res["summary"]["supply_initial"]
    assert res["summary"]["burned"] > 0
    for circ, rel, burned in zip(series["circulating"], series["released"], series["burned"]):
        assert circ == initial + rel - burned
    assert series["burned"] == sorted(series["burned"])


@pytest.mark.property
def test_policy_reward_is_emission_policy_reward():
    for rate in ((1, 2), (1, 1), (3, 4), (0, 1), (5, 3)):
        for max_supply in (None, 0, 700, 10**6):
            policy = EmissionPolicy(rate_num=rate[0], rate_den=rate[1], max_supply=max_supply)
            for escrow in (0, 1, 2, 999, 1_000, 123_457):
                for minted in (0, 500, 10**6):
                    for remaining in (None, -5, 0, 300, 10**9):
                        assert sim.policy_reward(
                            escrow, minted, rate_num=rate[0], rate_den=rate[1],
                            max_supply=max_supply, epoch_remaining=remaining,
                        ) == policy.reward(escrow, minted, remaining)


@pytest.mark.property
def test_standing_reward_is_treasury_mint_with_full_standing():
    standing = PeerStanding()
    worker = AccountNode()
    for _ in range(standing.max_streak + 5):
        standing.credit(worker.address)
    consumer = AccountNode(genesis_balances={NATIVE: 10_000})
    job, proof = _job(1)
    t = Treasury(EmissionPolicy(rate_num=1, rate_den=1))
    iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1, standing=standing)
    weight = standing.apply_weight(worker.address, sim.BPS)
    assert iss.amount == sim.standing_reward(1_000, weight, rate_num=1, rate_den=1) == 1_000


@pytest.mark.property
def test_self_dealing_loop_matches_the_real_treasury():
    rounds, capital = 10, 1_000
    t = Treasury(EmissionPolicy())  # the daemon default
    a, b = AccountNode(genesis_balances={NATIVE: capital}), AccountNode()
    att_priv = crypto.generate_keypair()[0]
    att = crypto.address(crypto.public_from_private(att_priv))
    owners = {a.address: "dealer", b.address: "dealer", att: "dealer-sybil"}
    for i in range(rounds):
        consumer, worker = (a, b) if a.balance(NATIVE) >= b.balance(NATIVE) else (b, a)
        job, proof = _job(i)
        iss = t.reward_verified_work(consumer, worker, consumer.balance(NATIVE), job, proof,
                                     timestamp=i)
        assert t.release(iss.cid, [attest_useful_work(job, proof, iss, att_priv)], owners) is iss
    real = a.balance(NATIVE) + b.balance(NATIVE)

    s = sim.Sim(sim.Params(epochs=rounds, consumers=0, workers=0, attesters=0, dealers=1,
                           attack_jobs=1, attacker_capital=capital))
    s.run()
    assert real == s.circulating() == 57_654


@pytest.mark.property
def test_attester_bond_rows():
    min_attester_bond, BPS = sim.min_attester_bond, sim.BPS
    assert min_attester_bond(500, BPS) == 500
    assert min_attester_bond(500, 500) == 10_000
    assert min_attester_bond(1, 3) == 3_334  # rounded up
    rep = sim.report(epochs=4)
    assert "### Attester bond (R4b)" in rep
    assert "| the whole mint, to an accomplice (5000) | 0 | 5000 | 10000 | 100000 |" in rep


@pytest.mark.property
def test_r2_rows_match_the_witness_measurement():
    """The R2 table: one set per web raises the double spend from 0 to 2q - n corrupt witnesses.

    ``tests/property/test_witnessed_issuance.py`` measures the same numbers on ``DebitWitness``.
    """
    rows = {what: (before, after) for what, before, after in sim.r2_witness_rows(7)}
    assert rows["corrupt witnesses for a double spend between two receivers"] == \
        ("0 / 0 (half overlap / disjoint)", "3")
    assert rows["corrupt witnesses to issue one piece of work twice"][1] == "3"
    assert rows["corrupt witnesses for credit that does not exist"] == ("5", "5")


@pytest.mark.property
@pytest.mark.parametrize("split", [{}, dict(query_origin_bps=2_000, query_attester_bps=1_000)])
def test_self_generated_query_volume_yields_zero_net_new_supply(split):
    """#453: query fees are transfers from the requester's escrow and never mint PLS."""
    base = replace(SMALL, dealers=1, rings=0, attack_jobs=0)
    ref = sim.run(base)["summary"]
    s = sim.run(replace(base, query_volume=200, **split))["summary"]
    assert s["query_fees"] > 0 and s["query_minted"] == 0
    assert s["supply_final"] == ref["supply_final"]
    assert s["released"] == ref["released"]


@pytest.mark.property
def test_query_burn_and_the_counterfactual_mint():
    base = replace(SMALL, dealers=1, rings=0, attack_jobs=0, query_volume=200)
    ref = sim.run(replace(base, query_volume=0))["summary"]["supply_final"]
    burned = sim.run(replace(base, query_burn_bps=1_000))["summary"]
    assert burned["query_burned"] > 0
    assert burned["supply_final"] == ref - burned["query_burned"]
    minted = sim.run(replace(base, query_mints=True))["summary"]
    assert minted["query_minted"] > 0 and minted["supply_final"] == ref + minted["query_minted"]
    rep = sim.report(epochs=4)
    assert "### Query fees (#453)" in rep
    assert "| self-generated query volume |" in rep and "| 0 | 0 | 0 |" in rep
