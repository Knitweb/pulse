#!/usr/bin/env python3
"""Deterministic agent-based simulation of PLS issuance, escrow, attestation and burn.

``docs/PLS_ECONOMICS.md`` is the specification; this tool produces its measured tables
(``python3 tools/pls_sim.py`` prints them, ``--json`` emits the raw runs).

What the model mirrors from the code (``main`` at 8af2f14):

* the reward rule ``token.mint.EmissionPolicy.reward`` (:func:`policy_reward`; the test checks
  that both agree on a grid), and the standing bonus path of ``Treasury.reward_verified_work``
  (:func:`standing_reward`);
* the escrow lifecycle: the consumer's escrow settles to the worker, the bounded reward is minted
  into escrow, ``Treasury.release`` pays it out once ``k`` distinct known owners other than the
  consumer's and the worker's owner have attested, ``expire_pending`` drops it otherwise;
* the reward rule of ``pulse node`` (``app/cli.py::run_node``): rate 1/2, no ``max_supply``, no
  ``epoch_cap``, and since #409 a metered base ``min(escrow, units * unit_price)``
  (``mint_base="metered"``). ``mint_base="escrow"`` is the rule before #409, which
  ``EmissionPolicy()`` without a ``unit_price`` still applies;
* attesters recompile the whole job (``pouw.job.verify``), so one honest attestation costs as
  much compute as the work itself (``reexec_bps = 10000``). An attester that colludes signs the
  record without re-executing: ``Treasury.release`` checks the signature and the fields only;
* attesters are whoever the worker asks (``selection="solicited"``): ``release`` counts any
  foreign-owner attestation, and the owner is the ``did:key`` in a self-signed delegation.

What the model assumes (not in the code):

* a ``useful`` label per job. Jobs posted by an independent consumer and the own jobs of honest
  workers are useful; attack jobs are not. The protocol cannot see this label: it only checks
  that the work reproduces. Attack jobs reproduce, so honest attesters attest them.
* burn on exposure (owner decision, not implemented): an exposed wallet's balance is burned, its
  escrowed rewards are forfeited and its owner continues under a new key.
* a bootstrap balance for consumers. The code has no bootstrap: genesis balances are dev/test
  only, and with zero supply every escrow, and so every mint, is zero.
* the variants behind the recommendations: ``selection="committee"`` (since #411
  ``Treasury(committee_size=m)``: m owners drawn once per reward, parties excluded, only they
  count), ``personhood`` (since #411 ``p2p.owner.resolve_person``: owner = person, one seat per
  person), and ``attester_fee_bps`` paid at release (since #412
  ``Treasury(attester_fee_bps=...)``). The model's draw cannot be ground; the code's seed can
  until a checkpoint seeds it (docs/PLS_ECONOMICS.md). The model's work unit is abstract: ``unit_price`` is set to the market
  ``price`` per unit, where pulse meters bytes of verified output.

Stdlib only, integer PLS-wei for every amount, one seeded ``random.Random`` per run.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import random
import sys
from dataclasses import asdict, dataclass, field, replace
from fractions import Fraction
from math import comb
from pathlib import Path

BPS = 10_000
PPM = 1_000_000


# --------------------------------------------------------------------------- reward rules


def policy_reward(
    escrow: int,
    already_minted: int,
    *,
    rate_num: int = 1,
    rate_den: int = 2,
    max_supply: int | None = None,
    epoch_remaining: int | None = None,
) -> int:
    """``EmissionPolicy(rate_num, rate_den, max_supply).reward(escrow, already_minted, epoch_remaining)``."""
    if escrow <= 0:
        return 0
    r = (escrow * rate_num) // rate_den
    r = min(r, escrow)
    if max_supply is not None:
        r = min(r, max(0, max_supply - already_minted))
    if epoch_remaining is not None:
        r = min(r, max(0, epoch_remaining))
    return r


def standing_reward(escrow: int, weight_bps: int, *, rate_num: int = 1, rate_den: int = 2) -> int:
    """The mint of ``reward_verified_work`` with a ``standing`` weight and no caps.

    The code scales the policy reward by the weight, then clamps it again to the escrow, the
    supply cap and the epoch cap (``EmissionPolicy.clamp``, #413).
    """
    base = policy_reward(escrow, 0, rate_num=rate_num, rate_den=rate_den)
    return min(base * weight_bps // BPS, escrow) if base > 0 else 0


# --------------------------------------------------------------------------- witness quorum


def sample_draw(salt: bytes, n: int, k: int) -> list[int]:
    """``pouw.challenge.sample_indices``, the draw of a sampled attester (#448), in the stdlib."""
    out: list[int] = []
    counter = 0
    while len(out) < min(k, n):
        h = hashlib.sha256(salt + counter.to_bytes(8, "big")).digest()
        idx = int.from_bytes(h[:8], "big") % n
        counter += 1
        if idx not in out:
            out.append(idx)
    return out


def detection_predicted(n: int, bad: int, s: int, k: int) -> Fraction:
    """Chance that at least one of ``k`` attesters, each drawing its own ``s`` of ``n`` units,
    draws one of ``bad`` false units: ``1 - (C(n - bad, s) / C(n, s)) ** k``."""
    s = min(s, n)
    return 1 - Fraction(comb(n - bad, s), comb(n, s)) ** k


def detection_measured(n: int, bad: int, s: int, k: int, trials: int, seed: int) -> Fraction:
    """The same, drawn: each trial places ``bad`` false units at random and gives each attester
    its own salt, as ``pouw.units.unit_sample`` does with the beacon seed and its key."""
    rng = random.Random(seed)
    hits = 0
    for _ in range(trials):
        false_units = set(rng.sample(range(n), bad))
        if any(false_units.intersection(sample_draw(rng.randbytes(32), n, s))
               for _ in range(k)):
            hits += 1
    return Fraction(hits, trials)


def bft_quorum(n: int) -> int:
    """``FinalityPolicy.required`` with no explicit quorum: ``floor(2n/3) + 1``."""
    return 2 * n // 3 + 1


def min_corrupt_double_spend(n: int, q: int, overlap: int) -> int:
    """Fewest corrupt witnesses that let two Knits for one sender nonce both reach quorum.

    Two receivers each trust ``n`` witnesses with quorum ``q``; ``overlap`` witnesses are in both
    sets. An honest witness attests at most one Knit per nonce (``DebitWitness``); a corrupt one
    attests both. Witnesses outside the overlap see only the Knit sent to their receiver.
    """
    return max(0, 2 * q - 2 * n + overlap)


def min_attester_bond(gain: int, proven_bps: int) -> int:
    """Smallest bond (PLS-wei) at which false ``useful`` attestations do not pay (R4b, #412).

    Each false attestation gains ``gain`` and is proven false (re-executed by someone, and the
    evidence published) with chance ``proven_bps``. The bond burns at the first proof, so the
    attester expects ``BPS / proven_bps`` false attestations before it loses the bond. The
    bond must exceed what they gain: ``gain * BPS / proven_bps``, rounded up.
    """
    return -(-gain * BPS // proven_bps)


def r2_witness_rows(n: int) -> list[tuple[str, str, str]]:
    """Before and after R2 (#410): a witness set per receiver versus one set per PLS web.

    Exact, like :func:`min_corrupt_double_spend`. Before R2 each node mints alone and no witness
    sees minted PLS; after R2 the web's one set credits each issuance once per job digest, so
    issuing one piece of work twice is a double spend of the digest. ``tests/property/
    test_witnessed_issuance.py`` measures the double spend on the real ``DebitWitness``.
    """
    q = bft_quorum(n)
    one_set = min_corrupt_double_spend(n, q, n)
    before = " / ".join(str(min_corrupt_double_spend(n, q, ov)) for ov in ((n + 1) // 2, 0))
    return [
        ("released PLS final at a remote receiver", "no (no witness sees the mint)",
         f"yes, after {q} witness credits"),
        ("corrupt witnesses for a double spend between two receivers",
         f"{before} (half overlap / disjoint)", str(one_set)),
        ("corrupt witnesses to issue one piece of work twice", "0 (each node mints alone)",
         str(one_set)),
        ("corrupt witnesses for credit that does not exist", str(q), str(q)),
    ]


def confirm_probability(n: int, q: int, offline_bps: int) -> Fraction:
    """Probability that at least ``q`` of ``n`` witnesses are online (independent outages)."""
    p_off = Fraction(offline_bps, BPS)
    p_on = 1 - p_off
    return sum((comb(n, j) * p_on**j * p_off ** (n - j) for j in range(q, n + 1)), Fraction(0))


# --------------------------------------------------------------------------- the agent model


@dataclass(frozen=True)
class Params:
    seed: int = 400
    epochs: int = 52
    # honest economy
    consumers: int = 20
    consumer_balance: int = 1_000_000  # PLS-wei each; bootstrap assumption (see module doc)
    jobs_per_consumer: int = 2
    workers: int = 30
    max_units: int = 10  # work units per honest job, uniform 1..max_units
    price: int = 1_000  # PLS-wei per work unit paid by consumers
    compute_cost: int = 800  # PLS-wei-equivalent cost of one unit of compute (accounting only)
    resale_bps: int = 5_000  # share of a worker's balance sold back to consumers each epoch
    self_job_bps: int = 2_000  # chance per epoch that an honest worker runs a useful own job
    # attesters
    attesters: int = 20
    attester_capacity: int = 200  # work units an honest attester re-executes per epoch
    altruism_bps: int = 3_000  # chance an honest attester re-executes a job it is not paid for
    solicit: int = 4  # attesters a worker asks per pending reward per epoch
    reexec_bps: int = BPS  # share of the job an attester re-executes (pouw.job.verify: all)
    sample_blocks: int | None = None  # sampled re-execution (#448): blocks per attester per job
    blocks_per_unit: int = 16  # output blocks (pouw.units) per work unit, for sample_blocks
    attester_fee_bps: int = 0  # share of each released mint paid to the k counted attesters
    # protocol parameters
    k: int = 1  # Treasury(attestations_required=k)
    personhood: bool = False  # owner = person (one seat per person) instead of did:key
    selection: str = "solicited"  # "solicited" or "committee" (Treasury(committee_size=m), #411)
    committee_size: int | None = None  # m: owners drawn once per reward (None: m = k)
    mint_base: str = "escrow"  # "escrow" (before #409) or "metered": min(escrow, units * unit_price)
    unit_price: int = 1_000  # PLS-wei of mint base per work unit when metered
    rate_num: int = 1
    rate_den: int = 2
    max_supply: int | None = None
    epoch_cap: int | None = None
    expire_epochs: int = 4
    # adversaries
    dealers: int = 0  # persons that self-deal and attest with their own sybil owner DIDs
    sybils_per_dealer: int = 5
    rings: int = 0  # groups of distinct persons that self-deal and attest each other
    ring_size: int = 2
    attacker_capital: int = 200_000  # PLS-wei per attacking person
    attack_jobs: int = 4  # attack jobs per attacking person per epoch
    attack_units: int = 40  # compute units an attacking person spends on its jobs per epoch
    # key exposure (owner decision, modelled)
    exposure_ppm: int = 0  # chance per wallet per epoch that its key is exposed
    # query fees (#453, token/query_fees.py): self-generated query volume
    query_volume: int = 0  # final answers each attacking person buys from itself per epoch
    query_fee: int = 1_000  # PLS-wei per final answer (QueryPricing's default)
    query_origin_bps: int = 0  # FeeSplit: the origin's share, here the person's other wallet
    query_attester_bps: int = 1_000  # FeeSplit: the attesters' share (R4a), here its sybils
    query_burn_bps: int = 0  # FeeSplit: the burn share (open owner decision, default 0)
    query_mints: bool = False  # counterfactual: serving queries counted as R1 metered work

    def __post_init__(self) -> None:
        if self.selection not in ("solicited", "committee"):
            raise ValueError("selection must be 'solicited' or 'committee'")
        if self.mint_base not in ("escrow", "metered"):
            raise ValueError("mint_base must be 'escrow' or 'metered'")
        if self.k < 1:
            raise ValueError("k must be >= 1")
        if self.committee_size is not None and self.committee_size < self.k:
            raise ValueError("committee_size must be >= k")


@dataclass
class Wallet:
    wid: int
    did: str  # the owner DID that owner_of resolves today
    person: str  # the person behind it (what a personhood gate resolves)
    group: str | None = None  # attack group, None for honest wallets
    balance: int = 0
    gen: int = 0  # key generation; bumped when an exposed key is replaced


@dataclass
class Attester:
    wallet: Wallet
    honest: bool
    ally: str | None = None  # attack group this attester always attests for
    used: int = 0  # units re-executed this epoch


@dataclass
class Reward:
    seq: int
    consumer: Wallet
    worker: Wallet
    amount: int
    units: int
    useful: bool
    group: str | None
    born: int
    attested: dict = field(default_factory=dict)  # attester wid -> Attester
    committee: list | None = None  # drawn once, at the first attestation round
    members: frozenset = frozenset()  # the committee's owners


class Sim:
    def __init__(self, p: Params) -> None:
        self.p = p
        self.rng = random.Random(p.seed)
        self.wallets: list[Wallet] = []
        self.pending: list[Reward] = []
        self.releases: list[dict] = []  # audit trail for the invariant test
        self.m = {
            "minted": 0, "released": 0, "released_nonuseful": 0, "expired": 0, "burned": 0,
            "forfeited": 0, "exposures": 0, "unmet_demand": 0, "fees_paid": 0, "fees_to_attackers": 0,
            "honest_rewards": 0, "honest_released": 0, "attack_rewards": 0, "attack_released": 0,
            "dealer_released": 0, "dealer_rewards": 0, "ring_released": 0, "ring_rewards": 0,
            "attack_compute": 0, "attack_gain": 0, "honest_attest_cost": 0,
            "honest_attest_cost_nonuseful": 0, "released_useful": 0,
            "query_fees": 0, "query_minted": 0, "query_burned": 0,
        }
        self._seq = 0
        self.epoch = 0
        self.epoch_minted = 0
        self.series: dict[str, list[int]] = {k: [] for k in (
            "circulating", "pending", "released", "released_nonuseful", "burned")}
        self._build()
        self.initial = self.circulating()

    # -- setup ----------------------------------------------------------------

    def _wallet(self, did: str, person: str, group: str | None = None, balance: int = 0) -> Wallet:
        w = Wallet(len(self.wallets), did, person, group, balance)
        self.wallets.append(w)
        return w

    def _build(self) -> None:
        p = self.p
        self.consumers = [self._wallet(f"c{i}", f"c{i}", balance=p.consumer_balance)
                          for i in range(p.consumers)]
        # an honest worker owner runs two wallets, so it can post its own jobs
        self.workers = [(self._wallet(f"w{i}", f"w{i}"), self._wallet(f"w{i}", f"w{i}"))
                        for i in range(p.workers)]
        self.attesters = [Attester(self._wallet(f"a{i}", f"a{i}"), honest=True)
                          for i in range(p.attesters)]
        self.attack_people: list[tuple[str, str, Wallet, Wallet]] = []  # (kind, group, w1, w2)
        for d in range(p.dealers):
            g, person = f"dealer{d}", f"dealer{d}"
            self.attack_people.append(("dealer", g, self._wallet(g, person, g, p.attacker_capital),
                                       self._wallet(g, person, g)))
            for s in range(p.sybils_per_dealer):  # sybil owners: a fresh did:key each, same person
                self.attesters.append(Attester(self._wallet(f"{g}-sybil{s}", person, g),
                                               honest=False, ally=g))
        for r in range(p.rings):
            g = f"ring{r}"
            for i in range(p.ring_size):
                did = f"{g}-m{i}"  # a distinct person per member
                w1 = self._wallet(did, did, g, p.attacker_capital)
                self.attack_people.append(("ring", g, w1, self._wallet(did, did, g)))
                self.attesters.append(Attester(w1, honest=False, ally=g))

    # -- helpers --------------------------------------------------------------

    def owner(self, w: Wallet) -> str:
        return w.person if self.p.personhood else w.did

    def circulating(self) -> int:
        return sum(w.balance for w in self.wallets)

    def qualifying(self, r: Reward) -> set[str]:
        """Distinct attesting owners that count for ``Treasury.release``."""
        parties = {self.owner(r.consumer), self.owner(r.worker)}
        counted = {self.owner(a.wallet) for a in r.attested.values()} - parties
        return counted & r.members if self.p.selection == "committee" else counted

    def expose(self, w: Wallet) -> int:
        """Burn on exposure: burn the balance, forfeit escrowed rewards, continue on a new key."""
        burned = w.balance
        w.balance = 0
        w.gen += 1
        self.m["burned"] += burned
        self.m["exposures"] += 1
        keep = []
        for r in self.pending:
            if r.worker is w:
                self.m["forfeited"] += r.amount
                self.m["minted"] -= r.amount
            else:
                keep.append(r)
        self.pending = keep
        return burned

    # -- one job: Treasury.reward_verified_work -------------------------------

    def job(self, consumer: Wallet, worker: Wallet, escrow: int, units: int, useful: bool,
            group: str | None) -> None:
        p = self.p
        consumer.balance -= escrow  # settle: a conservation-preserving Knit transfer
        worker.balance += escrow
        base = escrow if p.mint_base == "escrow" else min(escrow, units * p.unit_price)
        remaining = None if p.epoch_cap is None else p.epoch_cap - self.epoch_minted
        amount = policy_reward(base, self.m["minted"], rate_num=p.rate_num, rate_den=p.rate_den,
                               max_supply=p.max_supply, epoch_remaining=remaining)
        if group is not None:
            self.m["attack_compute"] += units * p.compute_cost
        if amount <= 0:
            return
        self._seq += 1
        self.pending.append(Reward(self._seq, consumer, worker, amount, units, useful, group,
                                   self.epoch))
        self.m["minted"] += amount
        self.epoch_minted += amount
        kind = "honest" if group is None else "attack"
        self.m[f"{kind}_rewards"] += 1
        if group is not None:
            self.m[f"{group.rstrip('0123456789')}_rewards"] += 1

    # -- query fees: token.query_fees, settled once per epoch ------------------

    def self_queries(self, group: str, w1: Wallet, w2: Wallet) -> None:
        """One owner is client, server, origin and attesters: it pays itself for its own queries.

        The settlement is one transfer from the client's escrow to the server, split as
        ``FeeSplit``: the origin share to the person's other wallet, the attester share to its
        sybils, the burn share out of circulation. Nothing is minted unless ``query_mints``
        models the rule ``token.query_fees`` forbids: serving queries counted as metered work.
        """
        p = self.p
        client, server = (w1, w2) if w1.balance >= w2.balance else (w2, w1)
        answers = min(p.query_volume, client.balance // p.query_fee)
        amount = answers * p.query_fee
        if amount <= 0:
            return
        client.balance -= amount  # the one settlement Knit
        server.balance += amount
        origin = amount * p.query_origin_bps // BPS
        allies = [a for a in self.attesters if a.ally == group][:p.k]
        each = amount * p.query_attester_bps // BPS // len(allies) if allies else 0
        burn = amount * p.query_burn_bps // BPS
        server.balance -= origin + each * len(allies) + burn
        client.balance += origin  # the origin is the same person
        for a in allies:
            a.wallet.balance += each
        self.m["burned"] += burn
        self.m["query_burned"] += burn
        self.m["query_fees"] += amount
        if p.query_mints:  # counterfactual: what #406 found for escrow-based mint
            base = min(amount, answers * p.unit_price) if p.mint_base == "metered" else amount
            mint = policy_reward(base, self.m["minted"], rate_num=p.rate_num,
                                 rate_den=p.rate_den, max_supply=p.max_supply)
            server.balance += mint
            self.m["minted"] += mint
            self.m["released"] += mint
            self.m["query_minted"] += mint

    # -- attestation: who is asked, who answers -------------------------------

    def candidates(self, r: Reward) -> list[Attester]:
        p = self.p
        if p.selection == "committee":
            if r.committee is None:  # one seat per owner, parties excluded, drawn once
                parties = {self.owner(r.consumer), self.owner(r.worker)}
                seats: dict[str, Attester] = {}
                for a in self.attesters:
                    seats.setdefault(self.owner(a.wallet), a)
                pool = sorted(o for o in seats if o not in parties)
                drawn = self.rng.sample(pool, min(p.committee_size or p.k, len(pool)))
                r.committee = [seats[o] for o in drawn]
                r.members = frozenset(drawn)
            return r.committee
        allies = [a for a in self.attesters if r.group is not None and a.ally == r.group]
        public = [a for a in self.attesters if a.ally is None or a.ally != r.group]
        return allies + self.rng.sample(public, min(p.solicit, len(public)))

    def will_attest(self, a: Attester, r: Reward) -> bool:
        p = self.p
        if a.ally is not None and a.ally == r.group:
            return True  # an ally signs without re-executing
        if p.sample_blocks is not None:  # #448: s of the job's blocks, all of a smaller one
            cost = min(p.sample_blocks, r.units * p.blocks_per_unit) * p.compute_cost \
                // p.blocks_per_unit
        else:
            cost = r.units * p.compute_cost * p.reexec_bps // BPS  # PLS-wei-equivalent
        paid = (r.amount * p.attester_fee_bps // BPS) // p.k >= cost
        if not a.honest:
            if paid:  # an attacker's attester farms fees on other jobs
                self.m["attack_compute"] += cost
            return paid
        if a.used + cost > p.attester_capacity * p.compute_cost:
            return False
        if not (paid or self.rng.randrange(BPS) < p.altruism_bps):
            return False
        a.used += cost
        self.m["honest_attest_cost"] += cost
        if not r.useful:
            self.m["honest_attest_cost_nonuseful"] += cost
        return True

    def release(self, r: Reward) -> None:
        p = self.p
        counted = self.qualifying(r)
        assert len(counted) >= p.k  # no payout without k foreign owners
        fee = r.amount * p.attester_fee_bps // BPS // p.k
        paid_to: set[str] = set()
        fees = 0
        for a in r.attested.values():  # one fee per counted owner
            o = self.owner(a.wallet)
            if fee and o in counted and o not in paid_to and len(paid_to) < p.k:
                paid_to.add(o)
                a.wallet.balance += fee
                fees += fee
                if not a.honest:
                    self.m["fees_to_attackers"] += fee
        r.worker.balance += r.amount - fees
        self.m["fees_paid"] += fees
        self.m["released"] += r.amount
        if r.useful:
            self.m["released_useful"] += r.amount
        else:
            self.m["released_nonuseful"] += r.amount
        if r.group is None:
            self.m["honest_released"] += 1
        else:
            self.m["attack_released"] += 1
            self.m[f"{r.group.rstrip('0123456789')}_released"] += 1
            ally_fees = sum(fee for a in r.attested.values() if a.ally == r.group
                            and self.owner(a.wallet) in paid_to)
            self.m["attack_gain"] += r.amount - fees + ally_fees
        self.releases.append({"seq": r.seq, "k": p.k, "owners": sorted(counted),
                              "parties": sorted({self.owner(r.consumer), self.owner(r.worker)})})

    # -- one epoch --------------------------------------------------------------

    def step(self) -> None:
        p, rng = self.p, self.rng
        self.epoch += 1
        self.epoch_minted = 0
        for a in self.attesters:
            a.used = 0
        # 1. key exposure
        if p.exposure_ppm:
            for w in self.wallets:
                if rng.randrange(PPM) < p.exposure_ppm:
                    self.expose(w)
        # 2. workers sell part of their balance to consumers (the market closing the loop)
        for i, pair in enumerate(self.workers):
            for w in pair:
                amt = w.balance * p.resale_bps // BPS
                w.balance -= amt
                self.consumers[i % len(self.consumers)].balance += amt
        # 3. job intents, in random order
        intents: list[tuple] = []
        for c in self.consumers:
            intents += [("demand", c)] * p.jobs_per_consumer
        for pair in self.workers:
            if rng.randrange(BPS) < p.self_job_bps:
                intents.append(("self", pair))
        for person in self.attack_people:
            intents += [("attack", person)] * p.attack_jobs
        rng.shuffle(intents)
        for kind, who in intents:
            if kind == "demand":
                worker = rng.choice(self.workers)[0]
                units = rng.randint(1, p.max_units)
                escrow = units * p.price
                if who.balance < escrow:
                    self.m["unmet_demand"] += 1
                    continue
                self.job(who, worker, escrow, units, True, None)
            elif kind == "self":
                payer, payee = sorted(who, key=lambda w: (-w.balance, w.wid))
                units = rng.randint(1, p.max_units)
                escrow = units * p.price
                if payer.balance >= escrow:
                    self.job(payer, payee, escrow, units, True, None)
            else:
                _, group, w1, w2 = who
                payer, payee = (w1, w2) if w1.balance >= w2.balance else (w2, w1)
                units = max(1, p.attack_units // p.attack_jobs)
                if payer.balance > 0:  # all-in escrow: the mint scales with it
                    self.job(payer, payee, payer.balance, units, False, group)
        # 3b. self-generated query volume (no randomness, so other runs are unchanged)
        if p.query_volume:
            for _, group, w1, w2 in self.attack_people:
                self.self_queries(group, w1, w2)
        # 4. attestation and release
        order = list(self.pending)
        rng.shuffle(order)
        released = set()
        for r in order:
            if len(self.qualifying(r)) < p.k:
                for a in self.candidates(r):
                    if a.wallet.wid in r.attested or not self.will_attest(a, r):
                        continue
                    r.attested[a.wallet.wid] = a
                    if len(self.qualifying(r)) >= p.k:
                        break
            if len(self.qualifying(r)) >= p.k:
                self.release(r)
                released.add(r.seq)
        # 5. expiry (Treasury.expire_pending)
        keep = []
        for r in self.pending:
            if r.seq in released:
                continue
            if self.epoch - r.born >= p.expire_epochs:
                self.m["expired"] += r.amount
                self.m["minted"] -= r.amount
            else:
                keep.append(r)
        self.pending = keep
        # 6. record, and check the supply identity
        circ = self.circulating()
        assert circ == self.initial + self.m["released"] - self.m["burned"], "supply identity"
        assert self.m["minted"] == self.m["released"] + sum(r.amount for r in self.pending)
        self.series["circulating"].append(circ)
        self.series["pending"].append(sum(r.amount for r in self.pending))
        self.series["released"].append(self.m["released"])
        self.series["released_nonuseful"].append(self.m["released_nonuseful"])
        self.series["burned"].append(self.m["burned"])

    def run(self) -> dict:
        for _ in range(self.p.epochs):
            self.step()
        return self.result()

    def result(self) -> dict:
        m, p = self.m, self.p

        def bps(num: int, den: int) -> int:
            return num * BPS // den if den else 0

        honest_done = m["honest_released"] + _expired_count(self, honest=True)
        persons = p.dealers + p.rings * p.ring_size
        summary = {
            "supply_initial": self.initial,
            "supply_final": self.series["circulating"][-1] if self.series["circulating"] else self.initial,
            "released": m["released"],
            "nonuseful_share_bps": bps(m["released_nonuseful"], m["released"]),
            "honest_release_bps": bps(m["honest_released"], honest_done),
            "dealer_release_bps": bps(m["dealer_released"], m["dealer_rewards"]),
            "ring_release_bps": bps(m["ring_released"], m["ring_rewards"]),
            "attacker_persons": persons,
            "released_useful": m["released_useful"],
            "attack_compute_cost": m["attack_compute"],
            "attack_gain": m["attack_gain"],
            "attack_gain_per_cost_bps": bps(m["attack_gain"], m["attack_compute"]),
            "attack_profit": m["attack_gain"] - m["attack_compute"],
            "honest_attest_on_nonuseful_bps": bps(m["honest_attest_cost_nonuseful"],
                                                  m["honest_attest_cost"]),
            "fees_paid": m["fees_paid"],
            "fees_to_attackers_bps": bps(m["fees_to_attackers"], m["fees_paid"]),
            "burned": m["burned"],
            "forfeited": m["forfeited"],
            "exposures": m["exposures"],
            "unmet_demand": m["unmet_demand"],
            "query_fees": m["query_fees"],
            "query_minted": m["query_minted"],
            "query_burned": m["query_burned"],
        }
        return {"params": asdict(p), "summary": summary, "series": self.series}


def _expired_count(sim: Sim, *, honest: bool) -> int:
    kind = "honest" if honest else "attack"
    return sim.m[f"{kind}_rewards"] - sim.m[f"{kind}_released"] - sum(
        1 for r in sim.pending if (r.group is None) == honest)


def run(p: Params) -> dict:
    return Sim(p).run()


# --------------------------------------------------------------------------- the report

ATTACK = dict(dealers=1, rings=1)  # one self-dealer with sybil owners, one colluding pair

SCENARIOS: dict[str, dict] = {
    "honest": {},
    "honest+exposure": dict(exposure_ppm=5_000),
    "attack": ATTACK,
    "attack k=3": dict(ATTACK, k=3),
    "attack personhood": dict(ATTACK, personhood=True),
    "attack personhood k=3": dict(ATTACK, personhood=True, k=3),
    "attack epoch_cap": dict(ATTACK, epoch_cap=100_000),
    "attack metered": dict(ATTACK, mint_base="metered"),
    "attack metered+committee+fee+personhood": dict(
        ATTACK, mint_base="metered", selection="committee", personhood=True, k=3,
        reexec_bps=500, attester_fee_bps=2_500),
}


def _pct(v: int) -> str:
    return f"{v / 100:.1f}%"


def _x(num: int, den: int) -> str:
    r = num / den if den else 0.0
    return f"{r:.2f}x" if r < 1e4 else f"{r:.1e}x"


def report(seed: int = 400, epochs: int = 52) -> str:
    base = Params(seed=seed, epochs=epochs)
    out = [f"seed {seed}, {epochs} epochs; defaults in `tools/pls_sim.py::Params`", ""]

    runs = {name: run(replace(base, **kw)) for name, kw in SCENARIOS.items()}
    useful_ref = runs["honest"]["summary"]["released_useful"]
    out += ["### Scenarios", "",
            "| scenario | supply after the run | non-useful share of released mint "
            "| useful mint vs. honest run | honest rewards released | self-dealer released "
            "| pair released | burned (PLS-wei) |",
            "|---|---|---|---|---|---|---|---|"]
    for name, res in runs.items():
        s = res["summary"]
        att = s["attacker_persons"] > 0
        out.append(
            f"| {name} | {_x(s['supply_final'], s['supply_initial'])} "
            f"| {_pct(s['nonuseful_share_bps'])} | {_pct(s['released_useful'] * BPS // useful_ref)} "
            f"| {_pct(s['honest_release_bps'])} | {_pct(s['dealer_release_bps']) if att else '-'} "
            f"| {_pct(s['ring_release_bps']) if att else '-'} | {s['burned']} |")

    out += ["", "### Supply over time (circulating PLS-wei)", "",
            "| epoch | honest | attack | attack metered |", "|---|---|---|---|"]
    for t in sorted({1, epochs // 4, epochs // 2, 3 * epochs // 4, epochs}):
        row = [runs[n]["series"]["circulating"][t - 1] for n in ("honest", "attack", "attack metered")]
        out.append(f"| {t} | {row[0]} | {row[1]:.3e} | {row[2]} |")

    out += ["", "### k and the personhood gate (attack mix)", "",
            "| k | personhood | non-useful share | honest released | self-dealer released "
            "| pair released |", "|---|---|---|---|---|---|"]
    for k in (1, 2, 3, 5):
        for ph in (False, True):
            s = run(replace(base, **ATTACK, k=k, personhood=ph))["summary"]
            out.append(f"| {k} | {'on' if ph else 'off'} | {_pct(s['nonuseful_share_bps'])} "
                       f"| {_pct(s['honest_release_bps'])} | {_pct(s['dealer_release_bps'])} "
                       f"| {_pct(s['ring_release_bps'])} |")

    out += ["", "### Drawn committees and personhood (attack mix, metered mint)", "",
            "| k | attesters | owners | non-useful share | honest released "
            "| self-dealer released | pair released |", "|---|---|---|---|---|---|---|"]
    for k in (1, 3, 5):
        for sel, ph, m in (("solicited", False, None), ("committee", True, k),
                           ("committee", True, k + 2)):
            s = run(replace(base, **ATTACK, mint_base="metered", k=k, selection=sel,
                            personhood=ph, committee_size=m))["summary"]
            who = "asked by the worker" if sel == "solicited" else f"committee of m={m}"
            out.append(f"| {k} | {who} | {'person' if ph else 'did:key'} "
                       f"| {_pct(s['nonuseful_share_bps'])} | {_pct(s['honest_release_bps'])} "
                       f"| {_pct(s['dealer_release_bps'])} | {_pct(s['ring_release_bps'])} |")

    out += ["", "### Cost of collusion", "",
            "| attack | persons | k | mint base | rate | compute spent | mint gained "
            "| mint / compute cost | profit after compute | supply after the run |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    cases = [(label, kw, mb, (1, 2)) for label, kw in (
        ("self-dealer with 5 sybil owners", dict(dealers=1)),
        ("colluding pair", dict(rings=1)),
        ("colluding ring of 4", dict(rings=1, ring_size=4, k=3))) for mb in ("escrow", "metered")]
    cases.append(("self-dealer with 5 sybil owners", dict(dealers=1), "metered", (1, 1)))
    for label, kw, mb, (rn, rd) in cases:
        q = replace(base, **kw, mint_base=mb, rate_num=rn, rate_den=rd)
        s = run(q)["summary"]
        out.append(f"| {label} | {s['attacker_persons']} | {q.k} | {mb} | {rn}/{rd} "
                   f"| {s['attack_compute_cost']:.3e} | {s['attack_gain']:.3e} "
                   f"| {_x(s['attack_gain'], s['attack_compute_cost'])} "
                   f"| {s['attack_profit']:.3e} | {_x(s['supply_final'], s['supply_initial'])} |")
    out.append(f"\nAmounts in PLS-wei; compute is valued at {base.compute_cost} PLS-wei per unit. "
               f"An honest worker earns {base.price} (escrow) + "
               f"{base.price * base.rate_num // base.rate_den} (mint) per unit, "
               f"{_x(base.price + base.price * base.rate_num // base.rate_den, base.compute_cost)} "
               "its compute cost.")

    out += ["", "### Attester participation (honest economy)", "",
            "| re-execution | attester fee (share of mint) | altruism | honest released | fees paid |",
            "|---|---|---|---|---|"]
    for reexec, fee, alt in ((BPS, 0, 3_000), (BPS, 0, 0), (BPS, 200, 0), (BPS, 1_000, 0),
                             (500, 200, 0), (500, 1_000, 0)):
        s = run(replace(base, reexec_bps=reexec, attester_fee_bps=fee, altruism_bps=alt))["summary"]
        out.append(f"| {_pct(reexec)} | {_pct(fee)} | {_pct(alt)} | {_pct(s['honest_release_bps'])} "
                   f"| {s['fees_paid']} |")

    n_units, sizes = 64, (1, 2, 4, 8, 16, 64)
    out += ["", f"### Sampled re-execution (#448): detection of false units in a {n_units}-unit job",
            "", "Chance that a false `units` claim is caught, predicted "
            "`1 - (C(n - bad, s) / C(n, s)) ** k` (measured over 4000 draws with the protocol's "
            "draw, `pouw.challenge.sample_indices`). One false unit is the smallest lie; 7 false "
            "units inflate the job by about 10%.", "",
            "| units re-executed per attester s | compute per attester | 1 false unit, k = 1 "
            "| 1 false unit, k = 3 | 7 false units, k = 1 | 7 false units, k = 3 |",
            "|---|---|---|---|---|---|"]
    for s_ in sizes:
        cells = []
        for bad, k_ in ((1, 1), (1, 3), (7, 1), (7, 3)):
            pred = detection_predicted(n_units, bad, s_, k_)
            meas = detection_measured(n_units, bad, s_, k_, 4000, seed + 31 * s_ + bad + k_)
            cells.append(f"{float(pred) * 100:.1f}% ({float(meas) * 100:.1f}%)")
        out.append(f"| {s_} | {_pct(min(s_, n_units) * BPS // n_units)} | " + " | ".join(cells)
                   + " |")
    bpu = base.blocks_per_unit
    out += ["", "### Sampled re-execution (#448): honest rewards released at a 10% attester fee",
            "", f"Honest economy, k = {base.k}, no altruism. A job of u work units has {bpu}·u "
            f"blocks ({bpu}–{bpu * base.max_units}); an attester re-executes s of them, all of a "
            "smaller job, and attests when the fee covers that compute.", "",
            "| blocks re-executed per attester s | honest released | fees paid |",
            "|---|---|---|"]
    for label, kw in (("all", {}), ("16", dict(sample_blocks=16)), ("8", dict(sample_blocks=8)),
                      ("4", dict(sample_blocks=4)), ("2", dict(sample_blocks=2)),
                      ("1", dict(sample_blocks=1))):
        s = run(replace(base, attester_fee_bps=1_000, altruism_bps=0, **kw))["summary"]
        out.append(f"| {label} | {_pct(s['honest_release_bps'])} | {s['fees_paid']} |")

    out += ["", "### Attester fees captured by sybil owners "
            "(metered mint, committee, k=1, fee 10%, 5% re-execution)", "",
            "| personhood | fees to the self-dealer's attesters |", "|---|---|"]
    for ph in (False, True):
        s = run(replace(base, dealers=1, selection="committee", attester_fee_bps=1_000,
                        reexec_bps=500, mint_base="metered", personhood=ph))["summary"]
        out.append(f"| {'on' if ph else 'off'} | {_pct(s['fees_to_attackers_bps'])} |")

    n = 7
    out += ["", f"### Witness quorum (n = {n} witnesses per receiver)", "",
            "| quorum q | corrupt witnesses for a double spend: same set / half overlap / disjoint "
            "| corrupt witnesses for credit that does not exist | confirms with 10% of witnesses offline |",
            "|---|---|---|---|"]
    for q in (1, n // 2 + 1, bft_quorum(n), n):
        ds = " / ".join(str(min_corrupt_double_spend(n, q, ov)) for ov in (n, (n + 1) // 2, 0))
        out.append(f"| {q} | {ds} | {q} | {_pct(int(confirm_probability(n, q, 1_000) * BPS))} |")

    out += ["", f"### One witness set per PLS web (R2, n = {n}, q = {bft_quorum(n)})", "",
            "| | before R2: a set per receiver | after R2: one set per PLS web |",
            "|---|---|---|"]
    out += [f"| {what} | {before} | {after} |" for what, before, after in r2_witness_rows(n)]

    out += ["", "### Standing bonus versus the escrow bound", "",
            "| rate | escrow | mint at par | mint at full standing (+25%) |", "|---|---|---|---|"]
    for rn, rd in ((1, 2), (4, 5), (1, 1)):
        out.append(f"| {rn}/{rd} | 1000 | {standing_reward(1000, BPS, rate_num=rn, rate_den=rd)} "
                   f"| {standing_reward(1000, 12_500, rate_num=rn, rate_den=rd)} |")

    units = base.max_units
    escrow = units * base.price
    mint = escrow * base.rate_num // base.rate_den
    fee = mint * 1_000 // BPS
    proven = (BPS, 5_000, 500)
    out += ["", f"### Attester bond (R4b): smallest bond at which a false `useful` attestation "
            f"does not pay ({units}-unit job, escrow {escrow}, mint {mint}, k = 1)", "",
            "| gain per false attestation | before R4b: bond lost | "
            + " | ".join(f"bond needed, {_pct(p)} of false attestations proven" for p in proven)
            + " |", "|---|---|" + "---|" * len(proven)]
    for label, gain in ((f"the 10% attester fee ({fee})", fee),
                        (f"the whole mint, to an accomplice ({mint})", mint)):
        out.append(f"| {label} | 0 | "
                   + " | ".join(f"{min_attester_bond(gain, p)}" for p in proven) + " |")

    out += [""] + query_rows(base)
    out += [""] + bond_rows()
    return "\n".join(out)


def query_rows(base: Params) -> list[str]:
    """Self-generated query volume (#453): one owner buys its own final answers every epoch.

    The honest economy runs alongside, plus one person who only queries itself (no attack jobs).
    Net new supply compares each run with the same run without queries.
    """
    who = dict(dealers=1, attack_jobs=0)
    ref = run(replace(base, **who))["summary"]["supply_final"]
    rows = [("self-generated query volume", {}),
            ("the same, with a 10% burn share (open owner decision)", dict(query_burn_bps=1_000)),
            ("counterfactual: serving queries counted as R1 metered work", dict(query_mints=True))]
    volume = 200
    out = [f"### Query fees (#453): self-generated query volume ({volume} final answers "
           f"per epoch at {base.query_fee} PLS-wei, split 10% to attesters)", "",
           "| run | query fees moved | minted from queries | burned from query fees "
           "| net new supply vs. no queries |", "|---|---|---|---|---|"]
    for label, kw in rows:
        s = run(replace(base, **who, query_volume=volume, **kw))["summary"]
        out.append(f"| {label} | {s['query_fees']} | {s['query_minted']} | {s['query_burned']} "
                   f"| {s['supply_final'] - ref} |")
    return out


# --------------------------------------------------------------------------- dynamic bond (KIP-0004)
#
# The policy itself is ``src/knitweb/token/bond_policy.py`` (pure integers, stdlib only). It is
# loaded by path so that ``python3 tools/pls_sim.py`` keeps working without installing the package.
# The scenarios below are deterministic: no random number is drawn, so they cannot move the pinned
# output of the scenarios above.


def _bond_policy():
    path = Path(__file__).resolve().parents[1] / "src" / "knitweb" / "token" / "bond_policy.py"
    spec = importlib.util.spec_from_file_location("knitweb_bond_policy_sim", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module   # dataclasses resolve their module by name
    spec.loader.exec_module(module)
    return module


bp = _bond_policy()


@dataclass(frozen=True)
class BondEconomy:
    """The honest economy that feeds the bond statistics, with the constants of the first table.

    ``jobs`` jobs of ``units`` work units settle per epoch at ``price`` PLS-wei per unit, and the
    metered mint pays ``rate_num / rate_den`` of that (``mint_base="metered"``). The reward at risk of
    an epoch is the largest single reward, so a job twice as big doubles it. ``latency`` is the p95
    of the epochs between an issuance and its witnessed credit. ``warmup`` epochs of the baseline
    run before a scenario starts, because a bond starts at its floor and needs about 48 epochs at
    10% per epoch to reach the baseline requirement.
    """

    jobs: int = 20
    units: int = 10
    price: int = 1_000
    rate_num: int = 1
    rate_den: int = 2
    compute_cost: int = 800
    latency: int = 2
    warmup: int = 80

    def reward(self, units: int) -> int:
        return units * self.price * self.rate_num // self.rate_den

    def stats(self, epoch: int, units: int | None = None, *, extra_escrow: int = 0,
              extra_units: int = 0) -> "bp.EpochStats":
        """The stats of an epoch of ``jobs`` jobs of ``units`` units, plus one extra self-dealt
        job that settles ``extra_escrow`` and is metered at ``extra_units`` units."""
        units = self.units if units is None else units
        escrow = self.jobs * units * self.price + extra_escrow
        risk = max(self.reward(units),
                   self.reward(min(extra_units, extra_escrow // self.price)) if extra_escrow else 0)
        return bp.EpochStats(epoch, job_escrow=escrow, reward_at_risk=risk, latency_p95=self.latency)


def bond_run(params, profile, epochs: int, econ: BondEconomy = BondEconomy()) -> list[dict]:
    """Fold ``epochs`` epochs after the warm-up, one row each. ``profile(n)`` gives the keyword
    arguments of :meth:`BondEconomy.stats` for the n-th epoch after the warm-up (n from 1).

    ``target`` is the requirement that the epoch's own reward at risk would give with no lag,
    ``deter`` is ``bond / (reward / p_detect)``: the bond over what an attester that lies on
    every attestation expects to gain before its first proof. From 1 up, lying does not pay.
    """
    sched = bp.BondSchedule(params)
    for e in range(1, econ.warmup + 1):
        sched.step(econ.stats(e))
    p = Fraction(params.p_detect_ppm, bp.PPM)
    rows = []
    for n in range(1, epochs + 1):
        st = econ.stats(econ.warmup + n, **profile(n))
        t = sched.step(st)
        target = min(params.cap, max(params.floor, params.target_bond(st.reward_at_risk * bp.SCALE)))
        gain = Fraction(st.reward_at_risk) / p
        rows.append({"epoch": n, "stats": st, "bond": t.required_bond,
                     "lock": t.lock_epochs, "target": target,
                     "deter": Fraction(t.required_bond) / gain if gain else Fraction(10 ** 9),
                     "static_deter": Fraction(1) / gain if gain else Fraction(10 ** 9)})
    return rows


def _first(rows: list[dict], test) -> int | None:
    return next((r["epoch"] for r in rows if test(r)), None)


def bond_shock_rows(econ: BondEconomy = BondEconomy()) -> list[str]:
    out = ["### Dynamic attester bond (KIP-0004): following a demand shock", "",
           "The honest economy settles 20 jobs of 10 units per epoch (reward at risk 5000, required "
           f"bond about {bp.BondParams().target_bond(econ.reward(econ.units) * bp.SCALE)}) for "
           f"{econ.warmup} epochs. Then the jobs get 10x bigger (up), or 10x smaller (down). "
           "*Follow* is the number of epochs from the shock until the requirement is within 10% of "
           "its new level. *Deterrence* is bond / (reward at risk / p_detect): 1 and above means "
           "lying on every attestation loses in expectation. *Epochs below 1* counts the epochs "
           "after the shock in which a bond made under the then current terms did not deter.", "",
           "| scenario | max step per epoch | follow (epochs) | deterrence before | lowest deterrence "
           "after | epochs below 1 | deterrence at the end | static bond of 1 at the end |",
           "|---|---|---|---|---|---|---|---|"]
    horizon = 120
    for label, up in (("demand shock up, 10x", True), ("demand collapse, 10x down", False)):
        for step in (1_000, 2_500):
            params = bp.BondParams(max_step_bps=step)
            units = econ.units * 10 if up else max(1, econ.units // 10)
            rows = bond_run(params, lambda n, units=units: {"units": units} if n > 1 else {},
                            horizon, econ)
            before, after = rows[0], rows[1:]   # row 1 is the last epoch before the shock
            if up:
                follow = _first(after, lambda r: r["bond"] * 10 >= r["target"] * 9)
            else:
                follow = _first(after, lambda r: r["bond"] * 10 <= r["target"] * 11)
            lowest = min(r["deter"] for r in after)
            out.append(
                f"| {label} | {step // 100}% | "
                f"{follow - 1 if follow else 'more than ' + str(horizon)} "
                f"| {float(before['deter']):.2f} | {float(lowest):.2f} "
                f"| {sum(1 for r in after if r['deter'] < 1)} | {float(rows[-1]['deter']):.2f} "
                f"| {float(rows[-1]['static_deter']):.1e} |")
    return out


def bond_inflation_rows(econ: BondEconomy = BondEconomy()) -> list[str]:
    params = bp.BondParams()
    base_rows = bond_run(params, lambda n: {}, 1, econ)
    base_bond = base_rows[0]["bond"]
    cap_units = 400   # the most own-job work a self-dealer gets through per epoch (a rate limit)
    out = ["", "### Dynamic attester bond (KIP-0004): volume inflated by self-dealing", "",
           "One owner tries to raise the requirement (to price honest attesters out, or to profit "
           f"from a high bond). Baseline requirement {base_bond}. Per epoch it can push at most "
           f"{cap_units} units of its own work through (a per-epoch input cap: the daemon's rate "
           "limit). Compute costs 800 PLS-wei a unit, the metered mint pays 500 and an attester fee "
           "of 10% of the mint goes to others, so each unit costs the attacker 350. "
           "Escrow of a self-dealt job returns to its owner and costs nothing, so *demand* can be "
           "inflated for free, but the requirement follows the metered reward, not the escrow.", "",
           "| attack | epochs sustained | peak requirement vs baseline | epochs from the start to "
           "the peak | bound `(1 + x)^t` at the peak | attacker's net cost (PLS-wei) "
           "| epochs from the peak to fall back within 10% |",
           "|---|---|---|---|---|---|---|"]
    fee = econ.reward(1) // 10
    unit_cost = econ.compute_cost - econ.reward(1) + fee

    def attack(n, units, escrow):
        def profile(k):   # the attack runs in epochs 2 .. n + 1 after the warm-up
            return ({"extra_escrow": escrow, "extra_units": units} if 1 < k <= n + 1 else {})
        rows = bond_run(params, profile, n + 160, econ)
        peak = max(r["bond"] for r in rows)
        at = _first(rows, lambda r: r["bond"] == peak)
        back = _first(rows[at:], lambda r: r["bond"] * 10 <= base_bond * 11)
        # t counts the epochs of the attack folded so far; the attack starts in epoch 2
        return peak, at - 1, (back - at if back else None)

    for label, units, escrow in (
            ("plain transfers between its wallets", 0, 0),
            ("self-dealt jobs, escrow 1,000,000x the work", 1, 10 ** 9),
            (f"self-dealt jobs, {cap_units} metered units a epoch".replace("a epoch", "an epoch"),
             cap_units, cap_units * econ.price)):
        for n in ((5, 10, 20, 40) if units == cap_units else (20,)):
            peak, t, back = attack(n, units, escrow)
            cost = n * units * unit_cost
            moved = peak * 10 > base_bond * 11
            out.append(f"| {label} | {n} | {peak / base_bond:.2f}x | {t if moved else '-'} "
                       f"| {f'{1.1 ** t:.2f}x' if moved else '-'} | {cost} "
                       f"| {(back if back is not None else 'more than 160') if moved else '-'} |")
    return out


def bond_cheat_rows(econ: BondEconomy = BondEconomy()) -> list[str]:
    params = bp.BondParams()
    p = Fraction(params.p_detect_ppm, bp.PPM)
    rows = bond_run(params, lambda n: {}, 1, econ)
    bond = rows[0]["bond"]
    gain = econ.reward(econ.units)           # one false attestation of the largest job: its whole reward
    lies = 1 / p                             # expected false attestations before the first proof
    out = ["", "### Dynamic attester bond (KIP-0004): a cheating attester", "",
           "An attester signs a false `useful` attestation on every job it is asked about and keeps "
           "the reward share it gains (the whole reward at risk, to an accomplice). Sampled "
           f"re-execution (n = {params.ref_units} units, s = {params.sample_size}, k = "
           f"{params.attesters}, one false unit) proves it with probability "
           f"{float(p) * 100:.2f}% per attestation, so it expects {float(lies):.1f} lies before the "
           "first proof, and its bond burns at that proof.", "",
           "| bond | bond (PLS-wei) | expected gain G/p | bond / expected gain | expected net |",
           "|---|---|---|---|---|"]
    for label, b in (("static default `--attester-bond 1`", 1),
                     (f"dynamic, c = {params.c_num // params.c_den}, at the baseline", bond)):
        eg = Fraction(gain) / p
        out.append(f"| {label} | {b} | {float(eg):.0f} | {float(Fraction(b) / eg):.2e} "
                   f"| {float(eg - b):+.0f} |")
    return out


def bond_rows(econ: BondEconomy = BondEconomy()) -> list[str]:
    """The three tables of the dynamic bond: shock, inflation, cheating attester."""
    return bond_shock_rows(econ) + bond_inflation_rows(econ) + bond_cheat_rows(econ)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=400)
    ap.add_argument("--epochs", type=int, default=52)
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), help="run one scenario")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of markdown")
    args = ap.parse_args(argv)
    if args.scenario:
        res = run(Params(seed=args.seed, epochs=args.epochs, **SCENARIOS[args.scenario]))
        print(json.dumps(res, sort_keys=True) if args.json else json.dumps(res["summary"], indent=2))
        return 0
    if args.json:
        base = Params(seed=args.seed, epochs=args.epochs)
        print(json.dumps({n: run(replace(base, **kw)) for n, kw in SCENARIOS.items()},
                         sort_keys=True))
        return 0
    print(report(args.seed, args.epochs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
