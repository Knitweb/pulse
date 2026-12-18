"""Dynamic attester bond and lock duration: a pure function of finalised-epoch statistics.

``docs/kip/KIP-0004-dynamic-attester-bond.md`` is the specification. This module is the
deterministic reference for it. It holds **integers only**: amounts are PLS-wei, rates are basis
points or parts per million, and averages are fixed point. No float and no random number enters,
so two nodes that fold the same statistics in the same epoch order compute the same
:class:`BondTerms`, byte for byte.

**What it computes.** For every finalised epoch, from :class:`EpochStats`:

* *demand*: an exponential moving average (EMA) of the PLS settled per epoch. Only settled job
  escrow and settled query-fee transfers count; a plain Knit does not, and neither does a request
  count, so cheap spam does not move it. It is reported, and it bounds nothing by itself: the
  bond follows the reward at risk, which demand drives;
* *required bond* = ``clamp(floor, cap, c * EMA(reward at risk) / p_detect)``. ``reward at risk`` is
  the largest single reward released on one attestation in the epoch. ``p_detect`` is the chance
  that sampled re-execution catches a false units claim (#452), exact in
  :func:`p_detect_ppm`. An attester that lies on every attestation expects ``1 / p_detect`` lies
  before the first proof, so a bond of ``c * reward / p_detect`` with ``c > 1`` makes lying a
  loss in expectation (``docs/PLS_ECONOMICS.md`` §8.2, "Attester bond (R4b)");
* *lock duration* = ``clamp(lock_min, lock_max, 2 * EMA(p95 latency))`` finalised epochs.

**Safety rails.** The value moves at most ``max_step_bps`` per epoch (at least one unit, so a small
value can still move); the rate limit is applied **first**, then the hard floor and cap, so the
bounds always hold; the floor is above zero so there is always something to burn; and a lock keeps
the terms it was created with (``Lock.terms_epoch``, :meth:`BondSchedule.qualifies`).

**What is not here.** The statistics are not committed in a finalised checkpoint today (the epoch
``state`` is a payload-free marker), so nothing yet makes two nodes agree on them. Until that
commitment exists, the fold is the reference and :meth:`BondTerms.to_record` is what operators
compare; KIP-0004 marks the gap OPEN.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from fractions import Fraction
from math import comb
from typing import Iterable, Optional

__all__ = [
    "BPS",
    "PPM",
    "SCALE",
    "BondParams",
    "BondSchedule",
    "BondTerms",
    "EpochStats",
    "StatsLedger",
    "ema_step",
    "p95",
    "p_detect_ppm",
    "rate_limited",
]

BPS = 10_000
PPM = 1_000_000
SCALE = 1 << 16        # fixed point of the averages: 16 fractional bits

_MAX_SAMPLES = 1024    # latency samples kept per epoch by a :class:`StatsLedger`


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def p_detect_ppm(n: int, bad: int, s: int, k: int) -> int:
    """Chance, in ppm and rounded down, that sampled re-execution catches a false units claim.

    ``k`` attesters each re-execute their own ``s`` of the ``n`` units, and ``bad`` units are
    false: ``1 - (C(n - bad, s) / C(n, s)) ** k`` (#452, ``tools/pls_sim.py::detection_predicted``).
    Exact: it is computed with :class:`~fractions.Fraction`, and only the last step rounds.
    """
    if not (_int(n) and _int(bad) and _int(s) and _int(k)):
        raise TypeError("n, bad, s and k must be integers")
    if not (1 <= bad <= n and 1 <= s <= n and k >= 1):
        raise ValueError("need 1 <= bad <= n, 1 <= s <= n and k >= 1")
    miss = Fraction(comb(n - bad, s), comb(n, s))   # comb is 0 when fewer than s units are true
    return int(PPM * (1 - miss ** k))               # floor: the number is never above the truth


def ema_step(prev: Optional[int], x: int, window: int) -> int:
    """One step of an EMA in fixed point (:data:`SCALE`) with ``alpha = 2 / (window + 1)``.

    ``prev`` is the average so far (scaled), ``None`` for the first sample, which seeds it. The
    result never undershoots ``x`` when the average falls, and never overshoots it when it rises.
    """
    xs = x * SCALE
    if prev is None:
        return xs
    return prev + (xs - prev) * 2 // (window + 1)


def rate_limited(prev: int, target: int, step_bps: int) -> int:
    """Move ``prev`` towards ``target`` by at most ``step_bps`` of ``prev``, and by at least 1 unit
    when they differ, so that a small value can still move."""
    step = max(1, prev * step_bps // BPS)
    return max(prev - step, min(prev + step, target))


def p95(samples: Iterable[int]) -> int:
    """The nearest-rank 95th percentile of integer ``samples`` (``ceil(0.95 * n)``-th smallest)."""
    ordered = sorted(samples)
    if not ordered:
        raise ValueError("no samples")
    return ordered[max(0, -(-95 * len(ordered) // 100) - 1)]


@dataclass(frozen=True)
class BondParams:
    """The constants of the policy. Placeholders, chosen so that ``tools/pls_sim.py`` is stable.

    The owner delegated size and duration to the implementer (2026-12-18); every value below can
    be changed in the node configuration (``docs/FINALITY.md``), and a PLS web uses one set.

    * ``c_num / c_den`` (*c*, default 2): the safety factor. Lying breaks even at ``c = 1``.
    * ``demand_window``, ``risk_window``, ``latency_window`` (default 8 epochs each): the EMA
      windows of settled volume, reward at risk and the p95 latency.
    * ``floor`` (default 1,000 PLS-wei) and ``cap`` (default 100,000,000 PLS-wei): the hard bounds
      of the required bond. The floor is above zero, so a bond can always burn something.
    * ``max_step_bps`` (*x*, default 1,000: 10%): the most the bond and the duration change per
      epoch.
    * ``lock_min`` (default 4) and ``lock_max`` (*E_max*, default 100): bounds of the lock
      duration in finalised epochs: how long a bond counts. A daemon locks it for that plus twice
      the node's ``BOND_MARGIN`` (:meth:`BondTerms.effective_lock_epochs`): workers stop counting a
      bond ``BOND_MARGIN`` epochs before it ends, and the next bond is locked an epoch before that.
    * ``sample_size`` (*s*, default 2), ``attesters`` (*k*, default 3), ``ref_units`` (*n*, default
      64) and ``ref_bad`` (default 1): the sampled re-execution that prices detection, the row
      ``s = 2, k = 3`` of the #452 table. One false unit is the smallest lie, so it has the lowest
      detection of any lie and is the conservative choice. The bond is sized as if that lie
      gained the whole reward at risk.
    * ``terms_tolerance`` (default 2): how many finalised epochs older than the witness's own a
      lock's ``terms_epoch`` may be.
    * ``activation_epoch`` (default ``None``: never): the finalised epoch from which attester
      bonds need ``terms_epoch``. Before it, and without it, the static ``--attester-bond`` rules.
    """

    c_num: int = 2
    c_den: int = 1
    demand_window: int = 8
    risk_window: int = 8
    latency_window: int = 8
    floor: int = 1_000
    cap: int = 100_000_000
    max_step_bps: int = 1_000
    lock_min: int = 4
    lock_max: int = 100
    sample_size: int = 2
    attesters: int = 3
    ref_units: int = 64
    ref_bad: int = 1
    terms_tolerance: int = 2
    activation_epoch: Optional[int] = None

    def __post_init__(self) -> None:
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name == "activation_epoch" and value is None:
                continue
            if not _int(value):
                raise ValueError(f"{f.name} must be an integer")
        if self.c_num < 1 or self.c_den < 1 or self.c_num < self.c_den:
            raise ValueError("c must be at least 1: at c < 1 lying pays")
        for name in ("demand_window", "risk_window", "latency_window"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.floor < 1:
            raise ValueError("floor must be at least 1: there must always be something to burn")
        if self.cap < self.floor:
            raise ValueError("cap must be at least the floor")
        if not 1 <= self.max_step_bps <= BPS:
            raise ValueError("max_step_bps must be in [1, 10000]")
        if self.lock_min < 2:
            raise ValueError("lock_min must be at least 2 finalised epochs")
        if self.lock_max < self.lock_min:
            raise ValueError("lock_max must be at least lock_min")
        if self.terms_tolerance < 0:
            raise ValueError("terms_tolerance must not be negative")
        if self.activation_epoch is not None and self.activation_epoch < 1:
            raise ValueError("activation_epoch must be at least 1")
        if not (1 <= self.ref_bad <= self.ref_units and 1 <= self.sample_size <= self.ref_units
                and self.attesters >= 1):
            raise ValueError("need 1 <= ref_bad <= ref_units, 1 <= sample_size <= ref_units and "
                             "attesters >= 1")
        if self.p_detect_ppm < 1:
            raise ValueError("these sampling constants detect nothing: p_detect rounds to 0 ppm")

    @property
    def p_detect_ppm(self) -> int:
        return p_detect_ppm(self.ref_units, self.ref_bad, self.sample_size, self.attesters)

    def target_bond(self, risk_scaled: int) -> int:
        """``ceil(c * risk / p_detect)`` for a reward at risk given as a scaled EMA, before the
        rails. Exact integer arithmetic."""
        num = self.c_num * risk_scaled * PPM
        den = self.c_den * SCALE * self.p_detect_ppm
        return -(-num // den)

    def target_lock(self, latency_scaled: int) -> int:
        """``ceil(2 * latency)`` epochs for a p95 latency given as a scaled EMA, before the rails."""
        return -(-2 * latency_scaled // SCALE)


@dataclass(frozen=True)
class EpochStats:
    """What one finalised epoch contributes (PLS-wei, and epochs for the latency).

    ``job_escrow`` is the escrow of jobs settled to a worker and ``query_fees`` the query-fee
    transfers settled (#453). A plain Knit is neither, so it is not counted. ``reward_at_risk`` is
    the largest single reward released on one attestation. ``latency_p95`` is the 95th percentile
    of the epochs between an issuance and its witnessed credit, ``None`` when none was observed.
    """

    epoch: int
    job_escrow: int = 0
    query_fees: int = 0
    reward_at_risk: int = 0
    latency_p95: Optional[int] = None

    def __post_init__(self) -> None:
        for name in ("epoch", "job_escrow", "query_fees", "reward_at_risk"):
            v = getattr(self, name)
            if not _int(v) or v < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.latency_p95 is not None and (not _int(self.latency_p95) or self.latency_p95 < 0):
            raise ValueError("latency_p95 must be a non-negative integer or None")

    @property
    def settled_volume(self) -> int:
        return self.job_escrow + self.query_fees


@dataclass(frozen=True)
class BondTerms:
    """The terms in force after the stats of ``as_of_epoch`` were folded.

    ``required_bond`` and ``lock_epochs`` are what an attester bond made at this epoch must meet.
    ``demand``, ``reward_at_risk`` and ``p_detect_ppm`` are the inputs, for observability.
    """

    as_of_epoch: int
    required_bond: int
    lock_epochs: int
    demand: int
    reward_at_risk: int
    p_detect_ppm: int

    def effective_lock_epochs(self, margin: int) -> int:
        """The term a daemon locks: the epochs the bond counts, plus ``margin`` twice. Workers stop
        counting a bond ``margin`` epochs before its ``until``, and the renewal is locked ``margin``
        epochs before that, so a bond counts for ``lock_epochs`` and the next one overlaps it."""
        return self.lock_epochs + 2 * margin

    def to_record(self) -> dict:
        """A canonical-encodable map that operators can compare across nodes. ``demand`` is a
        decimal string: it sums many escrows and can pass the 64 bits canonical CBOR allows."""
        return {"kind": "bond-terms", "as_of_epoch": self.as_of_epoch,
                "required_bond": self.required_bond, "lock_epochs": self.lock_epochs,
                "demand": str(self.demand), "reward_at_risk": self.reward_at_risk,
                "p_detect_ppm": self.p_detect_ppm}

    @classmethod
    def from_record(cls, record) -> "BondTerms":
        if not isinstance(record, dict) or record.get("kind") != "bond-terms":
            raise ValueError("not a bond terms record")
        return cls(as_of_epoch=record["as_of_epoch"], required_bond=record["required_bond"],
                   lock_epochs=record["lock_epochs"], demand=int(record["demand"]),
                   reward_at_risk=record["reward_at_risk"], p_detect_ppm=record["p_detect_ppm"])


class BondSchedule:
    """The deterministic fold of finalised-epoch stats into :class:`BondTerms`.

    Stats are applied in epoch order, one epoch at a time (:meth:`step`); :meth:`fold` fills an
    epoch that has no stats with a quiet one (nothing settled, no latency), so the result never
    depends on which epochs a node happened to have an entry for. The first epoch is 1: epoch 0 is
    the genesis checkpoint. Before any stats the terms are the floor and ``lock_min``.

    The history of terms is kept for ``lock_max + 64`` epochs, enough to look up the terms a live
    lock was made under (:meth:`terms_at`).
    """

    def __init__(self, params: BondParams = BondParams()) -> None:
        self.params = params
        self._demand: Optional[int] = None
        self._risk: Optional[int] = None
        self._latency: Optional[int] = None
        self._bond = params.floor
        self._lock = params.lock_min
        self.as_of = 0
        self._history: dict[int, BondTerms] = {}
        self._retain = params.lock_max + 64
        self._remember()

    # -- the fold -------------------------------------------------------------------------

    def step(self, stats: EpochStats) -> BondTerms:
        """Fold the next epoch (``as_of + 1``). Raises ``ValueError`` for any other epoch."""
        if stats.epoch != self.as_of + 1:
            raise ValueError(f"expected the stats of epoch {self.as_of + 1}, got {stats.epoch}")
        p = self.params
        self._demand = ema_step(self._demand, stats.settled_volume, p.demand_window)
        self._risk = ema_step(self._risk, stats.reward_at_risk, p.risk_window)
        if stats.latency_p95 is not None:
            self._latency = ema_step(self._latency, stats.latency_p95, p.latency_window)
        # The rate limit comes first, then the hard bounds: the floor and the cap always hold.
        bond = rate_limited(self._bond, p.target_bond(self._risk), p.max_step_bps)
        self._bond = min(p.cap, max(p.floor, bond))
        if self._latency is not None:
            lock = rate_limited(self._lock, p.target_lock(self._latency), p.max_step_bps)
            self._lock = min(p.lock_max, max(p.lock_min, lock))
        self.as_of = stats.epoch
        self._remember()
        return self.current

    def fold(self, stats: Iterable[EpochStats]) -> BondTerms:
        """Fold ``stats`` in epoch order, with quiet epochs in the gaps. Equal stats give equal
        terms whatever order ``stats`` arrives in; two entries for one epoch raise ``ValueError``."""
        by_epoch: dict[int, EpochStats] = {}
        for s in stats:
            if s.epoch in by_epoch:
                raise ValueError(f"two entries for epoch {s.epoch}")
            by_epoch[s.epoch] = s
        for epoch in sorted(by_epoch):
            if epoch <= self.as_of:
                raise ValueError(f"epoch {epoch} is already folded")
            while self.as_of + 1 < epoch:
                self.step(EpochStats(self.as_of + 1))
            self.step(by_epoch[epoch])
        return self.current

    def advance_to(self, epoch: int, ledger: "StatsLedger") -> BondTerms:
        """Fold every epoch up to ``epoch`` (inclusive) from ``ledger`` and drop what was folded."""
        if epoch > self.as_of:
            self.fold(ledger.stats_through(epoch, after=self.as_of))
            while self.as_of < epoch:
                self.step(EpochStats(self.as_of + 1))
            ledger.drop_through(epoch)
        return self.current

    # -- the terms ------------------------------------------------------------------------

    def _remember(self) -> None:
        d, r = self._demand, self._risk
        self._history[self.as_of] = BondTerms(
            as_of_epoch=self.as_of, required_bond=self._bond, lock_epochs=self._lock,
            demand=0 if d is None else d // SCALE, reward_at_risk=0 if r is None else r // SCALE,
            p_detect_ppm=self.params.p_detect_ppm)
        for old in [e for e in self._history if e < self.as_of - self._retain]:
            del self._history[old]

    @property
    def current(self) -> BondTerms:
        return self._history[self.as_of]

    # -- persistence ----------------------------------------------------------------------

    def to_record(self) -> dict:
        """The fold's state as a canonical-encodable map. The averages are decimal strings."""
        text = lambda v: None if v is None else str(v)   # noqa: E731 - scaled values pass 64 bits
        return {"kind": "bond-schedule",
                "params": {f.name: getattr(self.params, f.name) for f in fields(self.params)},
                "as_of": self.as_of, "demand": text(self._demand), "risk": text(self._risk),
                "latency": text(self._latency), "bond": str(self._bond), "lock": self._lock,
                "history": [self._history[e].to_record() for e in sorted(self._history)]}

    @classmethod
    def from_record(cls, record, params: "BondParams") -> "BondSchedule":
        """Restore :meth:`to_record` output. A record made under other ``params`` is refused
        (``ValueError``): the constants are one set per PLS web, and the schedule is a fold of them."""
        if not isinstance(record, dict) or record.get("kind") != "bond-schedule":
            raise ValueError("not a bond schedule record")
        if record.get("params") != {f.name: getattr(params, f.name) for f in fields(params)}:
            raise ValueError("the bond schedule was folded under other constants")
        sched = cls(params)
        num = lambda v: None if v is None else int(v)   # noqa: E731
        sched.as_of = record["as_of"]
        sched._demand, sched._risk = num(record["demand"]), num(record["risk"])
        sched._latency, sched._bond, sched._lock = num(record["latency"]), int(record["bond"]), \
            record["lock"]
        sched._history = {t.as_of_epoch: t for t in map(BondTerms.from_record, record["history"])}
        if sched.as_of not in sched._history:
            raise ValueError("the bond schedule has no terms for its last epoch")
        return sched

    def terms_at(self, epoch: int) -> Optional[BondTerms]:
        """The terms folded through ``epoch``, or ``None``: not folded yet, too old to be
        kept, or before the activation epoch."""
        a = self.params.activation_epoch
        if a is None or epoch < a:
            return None
        return self._history.get(epoch)

    def active(self, finalised_epoch: int) -> bool:
        """True iff the dynamic terms apply at this finalised epoch."""
        a = self.params.activation_epoch
        return a is not None and finalised_epoch >= a

    def legacy_counts(self, epoch: int) -> bool:
        """True iff a bond without ``terms_epoch`` (the static rule) still counts at ``epoch``.

        Such a bond is grandfathered for ``lock_max`` epochs after the activation, the longest
        term a dynamic bond can have, and no longer: a static bond made for a very long time
        would otherwise keep a 1-unit bond alive for ever.
        """
        a = self.params.activation_epoch
        return a is None or epoch < a + self.params.lock_max

    def required_at(self, epoch: int) -> Optional[int]:
        t = self.terms_at(epoch)
        return None if t is None else t.required_bond

    def qualifies(self, amount: int, terms_epoch: int) -> bool:
        """Grandfathering: a bond of ``amount`` made under the terms of ``terms_epoch`` counts iff
        it met the requirement of **that** epoch. A later change of the requirement never
        un-bonds it, and an earlier one never bonds it."""
        required = self.required_at(terms_epoch)
        return required is not None and amount >= required

    def check_lock(self, *, amount: int, until: int, terms_epoch: Optional[int],
                   finalised_epoch: int, folded: Optional[BondTerms] = None) -> Optional[str]:
        """Why a witness at ``finalised_epoch`` refuses a new attester bond, or ``None`` to accept.

        Terms are folded through ``finalised_epoch - 1`` (an epoch's stats close when the next
        one is finalised), so a daemon locks under the latest folded epoch. A witness accepts a
        ``terms_epoch`` that it has folded and that is at most ``terms_tolerance`` epochs old.
        ``folded`` is for a daemon that is not a witness: the terms that a witness quorum
        reported, which it checks in place of its own (it folds no statistics).
        """
        if not self.active(finalised_epoch):
            return None if terms_epoch is None else "dynamic bond terms are not active yet"
        if terms_epoch is None:
            return "an attester bond needs terms_epoch since the dynamic bond activated"
        if terms_epoch > finalised_epoch or (folded is None and terms_epoch > self.as_of):
            return f"terms epoch {terms_epoch} is not folded here yet"
        if finalised_epoch - terms_epoch > self.params.terms_tolerance:
            return f"terms epoch {terms_epoch} is older than {self.params.terms_tolerance} epochs"
        terms = folded if folded is not None else self.terms_at(terms_epoch)
        if terms is None:
            return f"no terms are kept for epoch {terms_epoch}"
        if amount < terms.required_bond:
            return f"a bond of {amount} is below the required {terms.required_bond}"
        if until < terms_epoch + terms.lock_epochs:
            return f"the bond runs to epoch {until}, below {terms_epoch + terms.lock_epochs}"
        return None


class StatsLedger:
    """What one node saw settle, bucketed by epoch, until the epoch closes and is folded.

    Every add is idempotent per id (an issuance CID, a receipt id), so a claim that arrives twice
    counts once. Latency samples are capped per epoch.
    """

    def __init__(self) -> None:
        self._jobs: dict[int, dict[str, tuple[int, int]]] = {}
        self._fees: dict[int, dict[str, int]] = {}
        self._latency: dict[int, list[int]] = {}
        self._seen: set[str] = set()

    def add_job(self, epoch: int, issuance: str, escrow: int, reward: int,
                latency: Optional[int] = None) -> bool:
        """Count one witnessed job settlement. False if this issuance was counted before."""
        if issuance in self._seen:
            return False
        self._seen.add(issuance)
        self._jobs.setdefault(epoch, {})[issuance] = (escrow, reward)
        if latency is not None:
            samples = self._latency.setdefault(epoch, [])
            if len(samples) < _MAX_SAMPLES:
                samples.append(max(0, latency))
        return True

    def add_query_fee(self, epoch: int, receipt: str, amount: int) -> bool:
        """Count one settled query-fee transfer. False if this receipt was counted before."""
        if receipt in self._seen:
            return False
        self._seen.add(receipt)
        self._fees.setdefault(epoch, {})[receipt] = amount
        return True

    def stats_through(self, epoch: int, after: int = 0) -> list[EpochStats]:
        """The stats of every epoch in ``(after, epoch]`` that has data, in epoch order."""
        epochs = sorted(e for e in {*self._jobs, *self._fees, *self._latency}
                        if after < e <= epoch)
        out = []
        for e in epochs:
            jobs, fees, lat = self._jobs.get(e, {}), self._fees.get(e, {}), self._latency.get(e)
            out.append(EpochStats(
                epoch=e, job_escrow=sum(x for x, _ in jobs.values()), query_fees=sum(fees.values()),
                reward_at_risk=max((r for _, r in jobs.values()), default=0),
                latency_p95=p95(lat) if lat else None))
        return out

    def to_record(self) -> dict:
        """The unfolded buckets as a canonical-encodable map (amounts as decimal strings)."""
        return {"kind": "bond-stats",
                "jobs": [[e, c, str(x), str(r)] for e, b in sorted(self._jobs.items())
                         for c, (x, r) in sorted(b.items())],
                "fees": [[e, c, str(a)] for e, b in sorted(self._fees.items())
                         for c, a in sorted(b.items())],
                "latency": [[e, list(v)] for e, v in sorted(self._latency.items())]}

    @classmethod
    def from_record(cls, record) -> "StatsLedger":
        if not isinstance(record, dict) or record.get("kind") != "bond-stats":
            raise ValueError("not a bond stats record")
        ledger = cls()
        for e, cid, escrow, reward in record["jobs"]:
            ledger.add_job(e, cid, int(escrow), int(reward))
        for e, cid, amount in record["fees"]:
            ledger.add_query_fee(e, cid, int(amount))
        for e, samples in record["latency"]:
            ledger._latency[e] = [int(x) for x in samples][:_MAX_SAMPLES]
        return ledger

    def drop_through(self, epoch: int) -> None:
        """Forget the buckets up to ``epoch``. Ids stay seen, so a late duplicate is not recounted."""
        for table in (self._jobs, self._fees, self._latency):
            for e in [e for e in table if e <= epoch]:
                del table[e]
