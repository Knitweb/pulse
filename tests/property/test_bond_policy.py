"""The dynamic attester bond (KIP-0004): a pure fold of finalised-epoch stats into terms.

Properties: no float anywhere, the exact detection probability against a brute-force count,
determinism (same stats, same terms, in any order and in any chunks), the hard bounds, the rate
limit, the clamp order, grandfathering of locks, and the Lock record staying byte-identical when it
carries no ``terms_epoch``.
"""

from __future__ import annotations

import importlib.util
import itertools
import random
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from knitweb.core import canonical, crypto
from knitweb.ledger.finality import DebitWitness, FinalityError, FinalityPolicy
from knitweb.ledger.lock import (
    ATTESTER_BOND,
    BondView,
    Lock,
    LockBook,
    bond_proof,
    counted_bond,
)
from knitweb.ledger.node import AccountNode
from knitweb.p2p.node import BOND_MARGIN, AsyncioP2PNode
from knitweb.token import bond_policy as bp
from knitweb.token.mint import NATIVE

TS = 1_700_000_000_000


def _stats(rng, epoch):
    return bp.EpochStats(epoch, job_escrow=rng.randrange(0, 10**7),
                         query_fees=rng.randrange(0, 10**4),
                         reward_at_risk=rng.choice([0, rng.randrange(0, 10**6)]),
                         latency_p95=rng.choice([None, rng.randrange(0, 40)]))


def _stream(seed, n):
    rng = random.Random(seed)
    return [_stats(rng, e) for e in range(1, n + 1)]


# -- the exact detection probability ------------------------------------------------------------


@pytest.mark.property
@pytest.mark.parametrize("n,bad,s,k", [(6, 1, 1, 1), (6, 2, 2, 2), (7, 3, 2, 3), (5, 5, 3, 2),
                                       (6, 1, 6, 2), (8, 2, 3, 1)])
def test_p_detect_matches_a_brute_force_enumeration(n, bad, s, k):
    """Every way k attesters can draw s of n units: count those that hit one of the bad units."""
    draws = list(itertools.combinations(range(n), s))
    hits = sum(1 for combo in itertools.product(draws, repeat=k)
               if any(set(d) & set(range(bad)) for d in combo))
    exact = Fraction(hits, len(draws) ** k)
    assert bp.p_detect_ppm(n, bad, s, k) == int(bp.PPM * exact)


@pytest.mark.property
def test_p_detect_is_the_452_table_value_and_rounds_down():
    assert bp.p_detect_ppm(64, 1, 2, 3) == 90_850          # 9.1% in the #452 table (s=2, k=3)
    assert bp.p_detect_ppm(64, 7, 2, 3) == 503_833         # 50.4%
    assert bp.p_detect_ppm(64, 1, 64, 1) == bp.PPM         # re-executing everything catches it
    with pytest.raises(ValueError):
        bp.p_detect_ppm(64, 0, 2, 3)                       # no lie: nothing to detect
    with pytest.raises(ValueError):
        bp.BondParams(ref_units=10**9, sample_size=1, attesters=1)   # rounds to 0 ppm


# -- integers only ------------------------------------------------------------------------------


@pytest.mark.property
def test_nothing_in_the_fold_is_a_float():
    sched = bp.BondSchedule()
    for st in _stream(1, 60):
        t = sched.step(st)
        for value in (*t.to_record().values(), sched._demand, sched._risk, sched._latency,
                      sched._bond, sched._lock):
            assert not isinstance(value, float)
        canonical.encode(t.to_record())      # canonical CBOR refuses a float
    canonical.encode(sched.to_record())
    with pytest.raises(ValueError):
        bp.BondParams(c_num=2.5)             # a float constant is refused, not truncated
    with pytest.raises(ValueError):
        bp.EpochStats(1, job_escrow=1.5)


@pytest.mark.property
@pytest.mark.parametrize("window", [1, 3, 8, 40])
def test_the_ema_moves_towards_the_sample_and_never_past_it(window):
    rng = random.Random(window)
    prev = None
    for _ in range(300):
        x = rng.randrange(0, 10**9)
        new = bp.ema_step(prev, x, window)
        if prev is not None:
            lo, hi = sorted((prev, x * bp.SCALE))
            assert lo <= new <= hi
        prev = new
    assert bp.ema_step(5 * bp.SCALE, 5, window) == 5 * bp.SCALE   # a constant input is a fixed point


@pytest.mark.property
def test_p95_is_the_nearest_rank():
    assert bp.p95([5]) == 5
    assert bp.p95(range(1, 101)) == 95
    assert bp.p95([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) == 10   # ceil(0.95 * 10) = 10th smallest
    with pytest.raises(ValueError):
        bp.p95([])


# -- bounds, rate limit and clamp order ---------------------------------------------------------


@pytest.mark.property
@pytest.mark.parametrize("seed", range(6))
def test_the_bounds_and_the_rate_limit_always_hold(seed):
    p = bp.BondParams(floor=500, cap=2_000_000, max_step_bps=1_000, lock_min=2, lock_max=30)
    sched = bp.BondSchedule(p)
    prev_bond, prev_lock = sched.current.required_bond, sched.current.lock_epochs
    assert prev_bond == p.floor and prev_lock == p.lock_min
    for st in _stream(seed, 150):
        t = sched.step(st)
        assert p.floor <= t.required_bond <= p.cap          # a floor above zero, and a cap
        assert p.lock_min <= t.lock_epochs <= p.lock_max
        assert abs(t.required_bond - prev_bond) <= max(1, prev_bond * p.max_step_bps // bp.BPS)
        assert abs(t.lock_epochs - prev_lock) <= max(1, prev_lock * p.max_step_bps // bp.BPS)
        prev_bond, prev_lock = t.required_bond, t.lock_epochs


@pytest.mark.property
def test_the_rate_limit_comes_first_and_the_bounds_have_the_last_word():
    p = bp.BondParams(floor=1_000, cap=1_050, max_step_bps=1_000)
    sched = bp.BondSchedule(p)
    huge = bp.EpochStats(1, job_escrow=10**9, reward_at_risk=10**9, latency_p95=5)
    # the unclamped target is enormous; the rate limit alone would give 1,100; the cap wins
    assert sched.step(huge).required_bond == 1_050
    assert sched.step(bp.EpochStats(2, reward_at_risk=10**9)).required_bond == 1_050
    quiet = bp.BondSchedule(p)
    for e in range(1, 400):
        assert quiet.step(bp.EpochStats(e)).required_bond == 1_000   # never below the floor
    # a small value still moves: at least one unit per epoch
    assert bp.rate_limited(5, 100, 1_000) == 6 and bp.rate_limited(5, 0, 1_000) == 4
    assert bp.rate_limited(1_000_000, 0, 1_000) == 900_000


@pytest.mark.property
def test_a_ten_fold_demand_shock_is_followed_at_the_rate_limit():
    p = bp.BondParams()
    sched = bp.BondSchedule(p)
    for e in range(1, 81):
        sched.step(bp.EpochStats(e, job_escrow=200_000, reward_at_risk=5_000, latency_p95=2))
    base = sched.current.required_bond
    assert base == p.target_bond(5_000 * bp.SCALE)           # converged: c * R / p_detect
    history = [base]
    for e in range(81, 140):
        history.append(sched.step(
            bp.EpochStats(e, job_escrow=2_000_000, reward_at_risk=50_000, latency_p95=2)
        ).required_bond)
    assert all(b >= a for a, b in zip(history, history[1:]))   # rises, never falls
    assert all(b * 10 <= a * 11 for a, b in zip(history, history[1:]))   # at most 10% per epoch
    new = p.target_bond(50_000 * bp.SCALE)
    follow = next(i for i, b in enumerate(history) if b * 10 >= new * 9)
    assert 20 <= follow <= 30          # ln(10) / ln(1.1) = 24 epochs, plus the EMA lag
    assert history[-1] == new


# -- determinism across nodes -------------------------------------------------------------------


@pytest.mark.property
@pytest.mark.parametrize("seed", range(4))
def test_two_nodes_fed_the_same_finalised_stats_compute_the_same_terms(seed):
    stats = _stream(seed, 90)
    a = bp.BondSchedule()
    for st in stats:                       # one epoch at a time, as the epoch loop does
        a.step(st)
    b = bp.BondSchedule()
    shuffled = stats[:]
    random.Random(seed + 100).shuffle(shuffled)
    b.fold(shuffled)                       # all at once, handed over in any order
    c = bp.BondSchedule()
    for i in range(0, 90, 7):              # in chunks
        c.fold(stats[i:i + 7])
    assert a.current == b.current == c.current
    assert a.to_record() == b.to_record() == c.to_record()
    assert canonical.cid(a.current.to_record()) == canonical.cid(c.current.to_record())


@pytest.mark.property
def test_a_node_that_saw_the_events_in_another_order_computes_the_same_terms():
    """The statistics ledger buckets what a witness saw; arrival order does not matter."""
    rng = random.Random(7)
    events = [(rng.randrange(1, 40), f"iss-{i}", rng.randrange(1, 10**6), rng.randrange(1, 10**5),
               rng.randrange(0, 6)) for i in range(400)]
    fees = [(rng.randrange(1, 40), f"rcpt-{i}", rng.randrange(1, 10**4)) for i in range(60)]
    terms = []
    for order in range(3):
        ledger = bp.StatsLedger()
        evs, fs = events[:], fees[:]
        random.Random(order).shuffle(evs)
        random.Random(order + 9).shuffle(fs)
        for e, cid, escrow, reward, lat in evs:
            ledger.add_job(e, cid, escrow, reward, lat)
            ledger.add_job(e, cid, escrow * 2, reward, lat)      # a resent claim counts once
        for e, cid, amount in fs:
            ledger.add_query_fee(e, cid, amount)
        sched = bp.BondSchedule()
        for through in (10, 25, 39):                              # folded as epochs close
            sched.advance_to(through, ledger)
        terms.append(sched.current.to_record())
    assert terms[0] == terms[1] == terms[2]


@pytest.mark.property
def test_a_gap_is_a_quiet_epoch_and_a_repeat_is_refused():
    one = bp.BondSchedule()
    one.fold([bp.EpochStats(1, reward_at_risk=10**6), bp.EpochStats(5, reward_at_risk=10**6)])
    two = bp.BondSchedule()
    for e in range(1, 6):
        two.step(bp.EpochStats(e, reward_at_risk=10**6 if e in (1, 5) else 0))
    assert one.current == two.current
    with pytest.raises(ValueError):
        one.fold([bp.EpochStats(3)])                  # already folded
    with pytest.raises(ValueError):
        bp.BondSchedule().fold([bp.EpochStats(1), bp.EpochStats(1)])
    with pytest.raises(ValueError):
        bp.BondSchedule().step(bp.EpochStats(2))      # epochs go one at a time
    with pytest.raises(ValueError):
        bp.BondSchedule().step(bp.EpochStats(0))


@pytest.mark.property
def test_only_settled_escrow_and_query_fees_are_demand():
    st = bp.EpochStats(1, job_escrow=70, query_fees=5)
    assert st.settled_volume == 75 and not hasattr(st, "transfers")   # a plain Knit has no field
    ledger = bp.StatsLedger()
    for i in range(1_000):                    # a thousand empty jobs: requests, not settled PLS
        ledger.add_job(1, f"spam-{i}", 0, 0)
    assert ledger.stats_through(1)[0].settled_volume == 0
    assert ledger.add_job(2, "a", 5, 1) and not ledger.add_job(3, "a", 5, 1)   # once per issuance
    assert ledger.add_query_fee(2, "r", 7) and not ledger.add_query_fee(2, "r", 7)
    only = ledger.stats_through(2, after=1)
    assert [(s.epoch, s.job_escrow, s.query_fees) for s in only] == [(2, 5, 7)]


@pytest.mark.property
def test_the_schedule_and_the_ledger_survive_a_restart_and_a_change_of_constants_does_not():
    sched, ledger = bp.BondSchedule(), bp.StatsLedger()
    for st in _stream(3, 30):
        sched.step(st)
    ledger.add_job(31, "x", 10**18, 5 * 10**17, 2)   # past 2**64 once scaled: stored as text
    record = canonical.decode(canonical.encode(sched.to_record()))
    again = bp.BondSchedule.from_record(record, sched.params)
    assert again.to_record() == sched.to_record() and again.current == sched.current
    ledger_again = bp.StatsLedger.from_record(canonical.decode(canonical.encode(ledger.to_record())))
    assert ledger_again.stats_through(31) == ledger.stats_through(31)
    with pytest.raises(ValueError):
        bp.BondSchedule.from_record(record, bp.BondParams(floor=2_000))


@pytest.mark.property
def test_the_constants_are_validated():
    for bad in (dict(floor=0), dict(floor=10, cap=9), dict(c_num=1, c_den=2), dict(max_step_bps=0),
                dict(max_step_bps=10_001), dict(lock_min=1), dict(lock_max=1),
                dict(ref_bad=0), dict(sample_size=0), dict(attesters=0), dict(demand_window=0),
                dict(activation_epoch=0), dict(terms_tolerance=-1)):
        with pytest.raises(ValueError):
            bp.BondParams(**bad)
    assert bp.BondParams().activation_epoch is None     # off unless an epoch is set


# -- grandfathering -----------------------------------------------------------------------------


def _risen_schedule():
    """Terms that rise from epoch 4: the requirement at epoch 3 is lower than at epoch 9."""
    sched = bp.BondSchedule(bp.BondParams(activation_epoch=1, floor=1_000, cap=10**9))
    for e in range(1, 10):
        sched.step(bp.EpochStats(e, reward_at_risk=0 if e < 4 else 10**6, latency_p95=2))
    return sched


@pytest.mark.property
def test_a_lock_keeps_the_terms_it_was_made_under():
    sched = _risen_schedule()
    low, high = sched.required_at(3), sched.required_at(9)
    assert low < high
    assert sched.qualifies(low, 3)                     # met the requirement of its own epoch
    assert sched.qualifies(low, 3) and sched.required_at(9) > low   # ...which later rose: still counts
    assert not sched.qualifies(low, 9)                 # but it cannot claim the later terms
    assert not sched.qualifies(low - 1, 3)
    assert not sched.qualifies(high, 99)               # an epoch not folded has no terms
    terms = sched.current
    assert terms.effective_lock_epochs(BOND_MARGIN) == terms.lock_epochs + 2 * BOND_MARGIN


@pytest.mark.property
def test_a_terms_bond_counts_by_its_amount_because_the_witnesses_checked_it_at_lock_time():
    sched = _risen_schedule()
    low, high = sched.required_at(3), sched.required_at(9)
    mk = lambda amount, te: Lock("o", amount, ATTESTER_BOND, 50, 0, TS, terms_epoch=te)  # noqa: E731
    assert counted_bond([mk(low, 3), mk(high, 9)], sched, 1) == low + high
    assert counted_bond([mk(1, 9)], sched, 1) == 1           # admission was the check, not this
    assert sched.qualifies(low, 3) and not sched.qualifies(1, 9)   # the rule the witnesses apply
    legacy = Lock("o", 5, ATTESTER_BOND, 50, 0, TS)            # no terms: the static rule
    assert counted_bond([legacy], sched, 5) == 5 and counted_bond([legacy], sched, 6) == 0
    assert counted_bond([legacy, mk(low, 3)], sched, 6) == 5 + low
    assert counted_bond([mk(1, 9)], None, 1) == 1              # dynamic off: a plain amount
    behind = bp.BondSchedule(bp.BondParams(activation_epoch=1))   # a node that folded nothing
    assert behind.terms_at(9) is None and counted_bond([mk(low, 9)], behind, 1) == low


@pytest.mark.property
def test_a_static_bond_is_grandfathered_for_lock_max_epochs_after_the_activation_and_no_longer():
    sched = bp.BondSchedule(bp.BondParams(activation_epoch=10, lock_max=20))
    legacy = Lock("o", 5, ATTESTER_BOND, 10**6, 0, TS)         # a static bond that runs "for ever"
    assert all(counted_bond([legacy], sched, 5, epoch=e) == 5 for e in (0, 9, 10, 29))
    assert counted_bond([legacy], sched, 5, epoch=30) == 0     # activation + lock_max
    assert sched.legacy_counts(29) and not sched.legacy_counts(30)
    assert bp.BondSchedule(bp.BondParams()).legacy_counts(10**9)   # never activated: always
    view = BondView(1, min_bond=5)
    view.schedule = sched
    view._locks["o"] = [legacy]
    assert view.bonded("o", 29) and not view.bonded("o", 30)


class _Web:
    """Witnesses with lock books under one schedule, and one attester with funds."""

    def __init__(self, schedule, epoch, n=4, funds=10**9):
        self.attester = AccountNode(genesis_balances={NATIVE: funds})
        genesis = {self.attester.pub: {NATIVE: funds}}
        self.witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis=genesis)
                          for _ in range(n)]
        self.books = [LockBook(w) for w in self.witnesses]
        self.epoch = epoch
        for book in self.books:
            book.schedule, book.epoch = schedule, lambda: self.epoch
        self.policy = FinalityPolicy(frozenset(w.pub for w in self.witnesses))
        self.attester.finality = self.policy
        self.nonce = 0   # the witnesses' next nonce for the attester: a refused lock keeps it

    def lock(self, amount, until, terms_epoch):
        """Sign a lock for the witnesses' next nonce (without touching the attester's braid, so
        that a refusal leaves nothing behind) and have every book debit it."""
        unsigned = Lock(self.attester.pub, amount, ATTESTER_BOND, until, self.nonce, TS,
                        self.attester.network, terms_epoch=terms_epoch)
        lock = Lock(**{**unsigned.__dict__, "sig": crypto.sign(
            self.attester.priv, canonical.encode(unsigned.to_record()))})
        debits = [book.lock(lock) for book in self.books]
        self.nonce += 1
        return lock, debits


@pytest.mark.property
def test_witnesses_check_the_terms_of_a_new_bond_and_a_grandfathered_one_still_counts():
    sched = _risen_schedule()                      # folded through epoch 9
    low, high = sched.required_at(3), sched.required_at(9)
    life = sched.terms_at(9).lock_epochs
    web = _Web(sched, epoch=11)
    # a lock of the old requirement under the old terms is stale now (older than the tolerance)
    with pytest.raises(FinalityError, match="older"):
        web.lock(low, 40, 3)
    with pytest.raises(FinalityError, match="below the required"):
        web.lock(high - 1, 40, 9)
    with pytest.raises(FinalityError, match="not folded here yet"):
        web.lock(high, 40, 10)
    with pytest.raises(FinalityError, match="terms_epoch"):
        web.lock(high, 40, None)                   # active: a bond needs its terms
    with pytest.raises(FinalityError, match="runs to epoch"):
        web.lock(high, 9 + life - 1, 9)
    lock, debits = web.lock(high, 9 + life, 9)
    view = BondView(web.attester.network, min_bond=1)
    view.schedule = sched
    assert view.add(bond_proof(lock, debits), web.policy) is not None
    assert view.bonded(web.attester.pub, 10)
    # the requirement rises again; the lock made under the epoch-9 terms keeps counting
    for e in range(10, 25):
        sched.step(bp.EpochStats(e, reward_at_risk=10**8, latency_p95=2))
    assert sched.required_at(24) > high
    assert view.bonded(web.attester.pub, 10)
    # ...and a new bond of the same amount is no longer enough
    web.epoch = 25
    with pytest.raises(FinalityError, match="below the required"):
        web.lock(high, 60, 24)


@pytest.mark.property
def test_before_activation_the_static_rule_stays_and_terms_are_refused():
    sched = bp.BondSchedule(bp.BondParams(activation_epoch=20))
    for e in range(1, 6):
        sched.step(bp.EpochStats(e, reward_at_risk=10**6))
    web = _Web(sched, epoch=6)
    web.lock(1, 50, None)                          # legacy: accepted, as before
    with pytest.raises(FinalityError, match="not active yet"):
        web.lock(1, 50, 5)
    for e in range(6, 21):
        sched.step(bp.EpochStats(e, reward_at_risk=10**6))
    web.epoch = 21
    with pytest.raises(FinalityError, match="terms_epoch"):
        web.lock(1, 50, None)                      # active now: the static rule is closed
    assert sched.terms_at(5) is None               # nothing is kept from before the activation


@pytest.mark.property
def test_a_lock_without_terms_is_the_record_it_always_was():
    base = dict(owner="03" + "ab" * 32, amount=7, purpose=ATTESTER_BOND, until=9, from_nonce=2,
                timestamp=TS, network=1)
    plain = Lock(**base)
    assert set(plain.to_record()) == {"kind", "owner", "amount", "purpose", "until", "from_nonce",
                                      "network", "timestamp"}
    assert plain.cid == canonical.cid({"kind": "pls-lock", **base})   # unchanged CID
    assert "terms_epoch" not in plain.to_wire()
    termed = Lock(**base, terms_epoch=4)
    assert termed.to_record()["terms_epoch"] == 4 and termed.cid != plain.cid
    assert Lock.from_wire({**termed.to_wire(), "sig": None}).terms_epoch == 4
    assert Lock.from_wire({**plain.to_wire(), "sig": None}).terms_epoch is None   # both accepted
    with pytest.raises(ValueError):
        Lock.from_wire({**plain.to_wire(), "sig": None, "extra": 1})
    assert not Lock(**base, terms_epoch=-1).verify() and not Lock(**base, terms_epoch=True).verify()


# -- the node status ----------------------------------------------------------------------------


@pytest.mark.property
def test_node_status_reports_the_static_rules_by_default_and_the_terms_when_dynamic():
    p2p = AsyncioP2PNode(account=AccountNode())
    status = p2p._route("node-status", {})
    assert status["kind"] == "node-status-reply" and status["finalised_epoch"] == 0
    assert status["bond"]["mode"] == "static" and not status["bond"]["active"]
    assert status["bond"]["required_bond"] == 1 and status["bond"]["lock_epochs"] == 100
    canonical.encode(status)
    p2p.bonds = BondView(p2p.account.network, min_bond=3)
    p2p.enable_dynamic_bond(bp.BondParams(activation_epoch=1))
    dyn = p2p.status_record()["bond"]
    assert dyn["mode"] == "dynamic" and not dyn["active"] and dyn["required_bond"] == 3
    p2p.bond_schedule.fold([bp.EpochStats(1, job_escrow=10, reward_at_risk=5, latency_p95=3)])
    assert p2p.bonds.schedule is p2p.bond_schedule
    assert p2p.status_record()["bond"]["as_of_epoch"] == 1
    assert p2p.status_record()["bond"]["terms_cid"] == canonical.cid(p2p.bond_schedule.current.to_record())


# -- the simulation (tools/pls_sim.py) ----------------------------------------------------------

_PATH = Path(__file__).resolve().parents[2] / "tools" / "pls_sim.py"
_spec = importlib.util.spec_from_file_location("pls_sim_bond", _PATH)
sim = importlib.util.module_from_spec(_spec)
sys.modules["pls_sim_bond"] = sim  # dataclasses resolve their module by name
_spec.loader.exec_module(sim)


def _row(lines, start):
    return next(line for line in lines if line.startswith(start)).strip("|").split("|")


@pytest.mark.property
def test_the_simulation_policy_is_the_library_policy():
    """The tool loads the policy by path; it must be the code of the library, not a copy."""
    src = Path(bp.__file__).read_text(encoding="utf-8")
    assert Path(sim.bp.__file__).read_text(encoding="utf-8") == src
    assert sim.bp.BondParams() is not None and sim.bp.BondParams().floor == bp.BondParams().floor


@pytest.mark.property
def test_the_dynamic_bond_deters_at_the_baseline_and_a_static_bond_of_one_does_not():
    rows = sim.bond_run(bp.BondParams(), lambda n: {}, 1)
    assert rows[0]["deter"] >= 2                       # c = 2: the bond is twice the expected gain
    assert rows[0]["static_deter"] < Fraction(1, 10_000)   # bond 1 against 55,000
    table = sim.bond_cheat_rows()
    static, dynamic = (_row(table, "| static")[3], _row(table, "| dynamic")[3])
    assert float(static) < 1e-4 and float(dynamic) >= 2.0


@pytest.mark.property
def test_a_tenfold_shock_is_followed_at_the_rate_limit_and_the_lag_is_reported():
    table = sim.bond_shock_rows()
    up10, up25 = _row(table, "| demand shock up, 10x | 10%"), _row(table, "| demand shock up, 10x | 25%")
    assert int(up10[2]) == 24 and int(up25[2]) == 10      # ln(10)/ln(1 + step), plus the EMA lag
    assert float(up10[4]) < 1 and int(up10[5]) > 0        # the lag window is real, and stated
    assert float(up10[6]) >= 2.0                          # and closed: back to deterrence c
    down = _row(table, "| demand collapse, 10x down | 10%")
    assert int(down[5]) == 0                              # a collapse never leaves a bond too small


@pytest.mark.property
def test_self_dealing_cannot_move_the_requirement_faster_than_the_rate_limit():
    econ = sim.BondEconomy()
    base = sim.bond_run(bp.BondParams(), lambda n: {}, 1, econ)[0]["bond"]
    for n in (5, 10, 20, 40):
        rows = sim.bond_run(
            bp.BondParams(),
            lambda k, n=n: {"extra_escrow": 400 * econ.price, "extra_units": 400}
            if 1 < k <= n + 1 else {}, n + 60, econ)
        for t, row in enumerate(rows):                    # t epochs after the warm-up, from 0
            assert row["bond"] <= base * 1.1 ** t * 1.001 + t   # never past (1 + step)^t
        assert max(r["bond"] for r in rows) <= bp.BondParams().cap
    # pushing plain transfers or empty escrow through moves nothing: only metered reward counts
    for extra in ({"extra_escrow": 10**12}, {"extra_escrow": 10**12, "extra_units": 1}):
        rows = sim.bond_run(bp.BondParams(), lambda k, e=extra: e if 1 < k <= 21 else {}, 40, econ)
        assert max(r["bond"] for r in rows) <= base * 11 // 10


@pytest.mark.property
def test_the_bond_scenarios_are_deterministic_and_leave_the_old_ones_alone():
    assert sim.bond_rows() == sim.bond_rows()
    text = sim.report(epochs=4)
    assert "Dynamic attester bond (KIP-0004)" in text
    assert text.index("Query fees (#453)") < text.index("Dynamic attester bond (KIP-0004)")
