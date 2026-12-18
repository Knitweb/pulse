"""PLS issuance — demand-gated, bounded minting via proof-of-useful-work.

This closes the open question the PoUW layer deferred (`pouw/escrow.py`,
`pouw/job.py`): how new PLS comes into existence. The rules, all integer and
provable:

  * **No premine, no admin mint.** Native PLS is created *only* as a reward for
    verified useful work. A fresh :class:`Treasury` has minted nothing.
  * **Demand-gated.** Issuance happens only when a PoUW proof verifies (sampled
    re-execution, `pouw.job.verify`). A fraudulent proof settles nothing and mints
    nothing (and is slashable).
  * **Bounded.** The minted reward never exceeds the escrow the consumer actually
    spent (mint ≤ proven economic demand), and total native issuance never exceeds
    an optional hard ``max_supply`` cap.
  * **Metered.** With :attr:`EmissionPolicy.unit_price` set, as ``pulse node`` sets it, the
    mint is also bounded by the work done: ``min(escrow, metered_units * unit_price)``,
    where :func:`metered_units` is the size of the output re-execution reproduces. An
    escrow the consumer chooses (for example its own, on a same-owner job) then no longer
    raises the mint beyond the data the job produced.
  * **Conserved + auditable.** Each mint is a *coinbase* Fiber appended to the
    worker's Braid, tagged with the issuance CID — so the Braid's existing
    spent-knit guard makes a given issuance un-replayable (no double-mint), and the
    :class:`Treasury` tracks cumulative supply for audit.
  * **Escrowed until independently attested.** A minted reward is held in escrow
    (:attr:`Treasury.total_pending`). It is paid out only by :meth:`Treasury.release`,
    once at least ``attestations_required`` (default 1) nodes have attested that the job
    produced useful data — they re-executed it (:func:`attest_useful_work`) — and each
    of those nodes has a known owner different from both the consumer's and the worker's
    owner. Jobs where consumer and worker share an owner are eligible like any other;
    only the payout depends on other nodes. Unattested escrow never pays out
    (:meth:`Treasury.expire_pending` can return it to the cap headroom).
  * **Drawn attesters (opt-in).** With ``Treasury(committee_size=m)``, the worker no longer
    chooses who attests: :meth:`Treasury.draw_committee` draws m owners per reward from a
    seed (:func:`committee_seed`), and only they count. With personhood-bound owners
    (:func:`knitweb.p2p.owner.resolve_person`) each person holds one seat.
  * **Witnessed (opt-in, #410).** With ``Treasury(witnessed=True)`` a released reward is not
    credited at once. It waits until a quorum of the PLS web's witnesses has checked its
    release claim (:mod:`knitweb.token.issuance`) and credited it in their views
    (:meth:`Treasury.confirm_issuance`). Only then is it spendable, and final at a remote
    receiver.

The full economic loop is :meth:`Treasury.reward_verified_work`: verify → settle the
consumer's escrow to the worker (conservation-preserving) → mint the bounded reward into
escrow; then :meth:`Treasury.release` pays it out on independent attestation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from ..core import canonical, crypto
from ..core.pulse import Pulse
from ..fabric.attest import Attestation, attest
from ..ledger import blob
from ..ledger.fiber import Fiber
from ..ledger.finality import count_issuance_confirmations
from ..ledger.knit import Knit
from ..ledger.node import AccountNode
from ..p2p.standing import BASE_WEIGHT_BPS, PeerStanding
from ..p2p.wire import (
    attestation_from_record,
    attestation_to_record,
    knit_from_record,
    knit_to_record,
)
from ..pouw.committee import select_committee
from ..pouw.job import SynapticCompileJob, WorkProof, verify

__all__ = [
    "NATIVE",
    "WORK_ATTESTATION_KIND",
    "EmissionPolicy",
    "Issuance",
    "Treasury",
    "attest_useful_work",
    "attest_sampled_work",
    "metered_units",
    "committee_seed",
    "attester_fee",
    "counted_attestations",
]

NATIVE = "PLS"
WORK_ATTESTATION_KIND = "pls-work-attestation"
USEFUL = "useful"  # the verdict of a work attestation: re-execution reproduced the result


@dataclass(frozen=True)
class EmissionPolicy:
    """Bounded, demand-gated emission schedule (integer-only).

    The reward for a verified job is ``escrow * rate_num // rate_den``, then clamped
    so it never exceeds the escrow itself (mint ≤ proven demand), nor pushes cumulative
    issuance past ``max_supply``, nor exceeds the remaining ``epoch_cap`` for the Pulse
    epoch the mint falls in. ``rate_num/rate_den`` defaults to a 1/2 work subsidy.

    ``epoch_cap`` is the per-epoch supply ceiling (PLS-wei minted within one Pulse
    epoch). ``None`` (default) means epoch issuance is unbounded — behaviour is then
    identical to the pre-epoch policy. Binding a cap to the heartbeat is how the
    Pulse governs the money supply: activity (Beats) gates issuance rate.

    ``unit_price`` (PLS-wei per metered work unit) bases the mint on measured work: the
    mint base is :meth:`mint_bound` ``= min(escrow, work_units * unit_price)`` instead of
    the escrow, so the reward is ``rate * min(escrow, work_units * unit_price)``. A consumer
    can then no longer raise the mint by choosing a larger escrow, which matters for jobs
    whose consumer and worker share an owner: the escrow comes back to that owner. Self-
    dealing stays unprofitable while ``rate * unit_price * (1 + standing bonus)`` is below
    the compute cost of one unit. ``None`` (the default here) keeps the escrow as the base;
    ``pulse node`` sets a unit price (``--mint-unit-price``).
    """

    rate_num: int = 1
    rate_den: int = 2
    max_supply: int | None = None
    epoch_cap: int | None = None
    unit_price: int | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.rate_num, int)
            or isinstance(self.rate_num, bool)
            or not isinstance(self.rate_den, int)
            or isinstance(self.rate_den, bool)
        ):
            raise TypeError("emission rate numerator/denominator must be int")
        if self.rate_den <= 0 or self.rate_num < 0:
            raise ValueError("emission rate must have rate_num>=0 and rate_den>0")
        if self.max_supply is not None:
            if not isinstance(self.max_supply, int) or isinstance(self.max_supply, bool):
                raise TypeError("max_supply must be int")
            if self.max_supply < 0:
                raise ValueError("max_supply must be non-negative")
        if self.epoch_cap is not None:
            if not isinstance(self.epoch_cap, int) or isinstance(self.epoch_cap, bool):
                raise TypeError("epoch_cap must be int")
            if self.epoch_cap < 0:
                raise ValueError("epoch_cap must be non-negative")
        if self.unit_price is not None:
            if not isinstance(self.unit_price, int) or isinstance(self.unit_price, bool):
                raise TypeError("unit_price must be int")
            if self.unit_price < 0:
                raise ValueError("unit_price must be non-negative")

    def mint_bound(self, escrow: int, work_units: int | None = None) -> int:
        """The most a job may mint before the rate: the escrow, or the metered work.

        Without ``unit_price`` this is ``escrow``. With it, ``work_units`` is required and the
        bound is ``min(escrow, work_units * unit_price)``.
        """
        if self.unit_price is None:
            return escrow
        if not isinstance(work_units, int) or isinstance(work_units, bool):
            raise TypeError("a metered policy needs work_units (int)")
        if work_units < 0:
            raise ValueError("work_units must be non-negative")
        return min(escrow, work_units * self.unit_price)

    def reward(
        self,
        escrow: int,
        already_minted: int,
        epoch_remaining: int | None = None,
        *,
        work_units: int | None = None,
    ) -> int:
        """The bounded reward for a job whose consumer spent ``escrow`` pulses.

        ``epoch_remaining`` (when not ``None``) is the PLS-wei still mintable in the
        current Pulse epoch; the reward is additionally clamped to it. ``None`` leaves
        the result unchanged, so a treasury without epoch binding behaves exactly as
        before (this method is a pure superset of the prior bound). ``work_units`` is the
        job's metered work; it is required when ``unit_price`` is set (:meth:`mint_bound`).
        """
        if escrow <= 0:
            return 0
        bound = self.mint_bound(escrow, work_units)
        r = (bound * self.rate_num) // self.rate_den
        return self.clamp(r, bound, already_minted, epoch_remaining)

    def clamp(
        self, amount: int, bound: int, already_minted: int, epoch_remaining: int | None = None
    ) -> int:
        """``amount`` within every bound of :meth:`reward`.

        The bounds are ``bound`` (the escrow consumed, or :meth:`mint_bound` for a metered
        policy), the ``max_supply`` headroom and, when not ``None``, the PLS-wei still
        mintable in the epoch. A treasury applies this again after the standing bonus, so a
        boosted reward never exceeds them.
        """
        amount = min(amount, max(0, bound))  # demand and work bound
        if self.max_supply is not None:
            amount = min(amount, max(0, self.max_supply - already_minted))
        if epoch_remaining is not None:
            amount = min(amount, max(0, epoch_remaining))  # per-epoch supply ceiling
        return amount


@dataclass(frozen=True)
class Issuance:
    """An auditable record of one bounded mint."""

    worker: str       # PLS address of the rewarded worker
    amount: int       # PLS-wei minted (0 means "settled but capped out")
    escrow: int       # the escrow that gated this issuance
    job_digest: str   # digest of the verified work proof
    timestamp: int
    # Pulse epoch this mint fell in (None when the treasury is not epoch-bound).
    # Audit/accounting only — DELIBERATELY excluded from to_record()/cid so the
    # issuance's canonical bytes (and thus the coinbase Fiber's knit CID) are
    # byte-identical to the pre-epoch path. Adding it here would change every
    # issuance hash; keeping it off the canonical record is the byte-identity guard.
    epoch: int | None = None

    def to_record(self) -> dict:
        return {
            "kind": "pls-issuance",
            "worker": self.worker,
            "amount": self.amount,
            "escrow": self.escrow,
            "job_digest": self.job_digest,
            "timestamp": self.timestamp,
        }

    @property
    def cid(self) -> str:
        return canonical.cid(self.to_record())


def metered_units(proof: WorkProof) -> int:
    """The metered work of a verified job: the size in bytes of its output.

    :func:`~knitweb.pouw.job.verify` recompiles the job and accepts the proof only when the
    output is byte-identical, so every attester reproduces this number from the job itself;
    a worker cannot claim more. It grows with the data the job produced. It is a first,
    job-class-independent metric: a job class whose compute is not proportional to its
    output needs its own metric.
    """
    return len(proof.bytecode)


def attest_useful_work(
    job: SynapticCompileJob, proof: WorkProof, issuance: Issuance, attester_priv: str
) -> Attestation:
    """Re-execute ``job`` and, only if the proof verifies, sign a work attestation.

    The attestation binds the attester's address to ``issuance`` (by CID), the job (by
    :attr:`~knitweb.pouw.job.SynapticCompileJob.cid`), the result digest, the metered units
    (:func:`metered_units`, which witnesses check the mint against, #410) and the verdict
    ``"useful"``. Raises ``ValueError`` when the work does not verify, so no attestation
    exists for a job that did not produce useful data.
    """
    if issuance.job_digest != proof.digest or not verify(job, proof):
        raise ValueError("work does not verify: nothing to attest")
    record = {
        "kind": WORK_ATTESTATION_KIND,
        "issuance": issuance.cid,
        "job": job.cid,
        "job_digest": proof.digest,
        "units": metered_units(proof),
        "verdict": USEFUL,
        "attester": crypto.address(crypto.public_from_private(attester_priv)),
    }
    return attest(record, attester_priv, author_field="attester")


def _sample_counts(sample, beacon, sample_size) -> bool:
    """True iff a signed ``sample`` meets the web's size and its epoch has a seed (#448)."""
    if beacon is None or sample_size is None or not isinstance(sample, dict):
        return False
    size, blocks = sample.get("size"), sample.get("blocks")
    if not (_is_int(size) and _is_int(blocks) and blocks > 0 and size >= min(sample_size, blocks)):
        return False
    return beacon(sample.get("epoch")) is not None


def attest_sampled_work(
    job: SynapticCompileJob,
    issuance: Issuance,
    commitment: Mapping,
    reveal: Callable[[int], dict],
    attester_priv: str,
    *,
    beacon: Callable[[int], bytes | None],
    epoch: int,
    size: int,
) -> Attestation:
    """Re-execute a sample of ``job``'s units and, only if each one holds, sign (#448).

    ``commitment`` is what the worker published: ``root``, ``units`` and ``blocks`` of its
    :class:`~knitweb.pouw.units.UnitTree`, and the ``digest`` of its output. ``reveal(i)`` opens
    unit ``i`` (:meth:`~knitweb.pouw.units.UnitTree.reveal`). The attester draws its sample from
    ``beacon(epoch)``, opens each sampled unit against the root, checks that the root's total is
    ``units``, and re-executes that unit alone (``pouw.job.unit_output``). It also recompiles the
    digest, which this job class gets from the same compile. The attestation signs the
    ``units_root`` and the ``sample`` (epoch, size, blocks), so anyone with the seed can
    recompute which units it vouched for. Raises ``ValueError`` when the epoch has no seed (then
    re-execute everything with :func:`attest_useful_work`) or when any sampled unit fails.
    """
    from ..pouw.job import job_record_contradicts, unit_output
    from ..pouw.units import open_unit, unit_sample

    seed = beacon(epoch)
    if seed is None:
        raise ValueError("no seed for this epoch: re-execute the whole job")
    root, units, n, digest = (commitment["root"], commitment["units"], commitment["blocks"],
                              commitment["digest"])
    if issuance.job_digest != digest:
        raise ValueError("the issuance names another digest")
    job_record = job.to_record()
    if job_record_contradicts(job_record, digest):
        raise ValueError("work does not verify: nothing to attest")
    pub = crypto.public_from_private(attester_priv)
    for i in unit_sample(seed, job.cid, pub, root, n, size):
        opened = reveal(i)
        if open_unit(n, i, opened["weight"], opened["digest"], opened["path"]) != (root, units):
            raise ValueError(f"unit {i} does not open the committed root and units")
        block = unit_output(job_record, i)
        if block is None or (len(block), crypto.sha256_hex(block)) != (opened["weight"],
                                                                       opened["digest"]):
            raise ValueError(f"unit {i} does not reproduce: nothing to attest")
    record = {
        "kind": WORK_ATTESTATION_KIND,
        "issuance": issuance.cid,
        "job": job.cid,
        "job_digest": digest,
        "units": units,
        "units_root": root,
        "sample": {"epoch": epoch, "size": size, "blocks": n},
        "verdict": USEFUL,
        "attester": crypto.address(pub),
    }
    return attest(record, attester_priv, author_field="attester")


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


COMMITTEE_DOMAIN = b"knitweb-pls-attester-committee:v1"
FEE_BPS = 10_000


def attester_fee(amount: int, fee_bps: int, k: int) -> int:
    """The fee each of the k counted attesters is owed from a released reward (#412).

    ``amount * fee_bps // 10_000 // k``, so the k fees never exceed ``fee_bps`` of the reward
    and the worker keeps the rest, rounding included.
    """
    return amount * fee_bps // FEE_BPS // k


def committee_seed(issuance_cid: str, checkpoint: str | None = None) -> bytes:
    """The seed that draws the attester committee of an escrowed reward (#411).

    Anyone with the same inputs recomputes it. The issuance CID alone can be ground: the
    worker chooses the timestamp and the asset, so it can try issuances until the draw suits
    it. A ``checkpoint`` CID finalised after the issuance (``fabric.checkpoint``) cannot be
    known when the issuance is made. ``app.cli.complete_job`` still draws at escrow time and
    passes none; drawing at the first checkpoint finalised after the escrow is a follow-up.
    """
    if not isinstance(issuance_cid, str) or not issuance_cid:
        raise ValueError("issuance_cid must be a non-empty str")
    if checkpoint is not None and (not isinstance(checkpoint, str) or not checkpoint):
        raise ValueError("checkpoint must be a non-empty str or None")
    return crypto.sha256(canonical.encode([COMMITTEE_DOMAIN, issuance_cid, checkpoint or ""]))


def counted_attestations(
    attestations: Iterable[Attestation],
    *,
    issuance_cid: str,
    job_cid: str,
    job_digest: str,
    owner_of: Mapping[str, str],
    excluded: set,
    members: Iterable[str] | None = None,
    units: int | None = None,
    bonded: Callable[[str], bool] | None = None,
    beacon: Callable[[int], bytes | None] | None = None,
    sample_size: int | None = None,
) -> dict[str, Attestation]:
    """The work attestations that count toward a release, one per owner (#387, #411).

    An attestation counts when it is validly signed by its ``attester``, names the issuance,
    the job CID and the job digest with the verdict ``"useful"`` (and, when ``units`` is given,
    those metered units), and the attester has a known owner outside ``excluded`` (and inside
    ``members`` when given). With ``bonded`` only an attesting key for which it is true counts:
    under witnessed issuance that is a key holding a live attester bond (#439).
    A sampled attestation (one with a ``sample``, #448) counts only with a ``beacon`` that has the
    seed of its epoch, because only then can a false sampled unit be proven against it, and
    only with the web's ``sample_size``: it must re-execute at least that many units (all of a
    smaller job), so an attester cannot vouch for a sample of its own choosing.
    Returns owner -> the attestation of its smallest attesting key.
    Malformed entries are skipped. :meth:`Treasury.release` and the witnesses' claim check
    (:func:`knitweb.token.issuance.verify_claim`) count the same way.
    """
    members = None if members is None else set(members)
    owners: dict[str, Attestation] = {}
    for att in attestations:
        if not isinstance(att, Attestation) or not isinstance(att.record, dict):
            continue
        record = att.record
        try:
            if (
                record.get("kind") != WORK_ATTESTATION_KIND
                or record.get("issuance") != issuance_cid
                or record.get("job") != job_cid
                or record.get("job_digest") != job_digest
                or record.get("verdict") != USEFUL
                or (units is not None and record.get("units") != units)
            ):
                continue
            owner = owner_of.get(record.get("attester"))
            if not owner or owner in excluded:
                continue
            if members is not None and owner not in members:
                continue  # not drawn for this reward
            if bonded is not None and not bonded(att.author_pub):
                continue  # no bond: nothing to burn if this attestation is false
            sample = record.get("sample")
            if sample is not None and not _sample_counts(sample, beacon, sample_size):
                continue  # a sample nobody can check, or smaller than the web's, proves little
            if att.verify(author_field="attester"):
                kept = owners.get(owner)
                if kept is None or att.author_pub < kept.author_pub:
                    owners[owner] = att
        except (TypeError, ValueError):
            continue
    return owners


@dataclass(frozen=True)
class _EscrowedReward:
    issuance: Issuance
    worker: AccountNode
    consumer_address: str
    job_cid: str
    escrow_knit: Knit | None = None   # the consumer's settlement to the worker (witnessed, #410)


@dataclass(frozen=True)
class _AwaitingWitness:
    """A released reward that waits for the witnesses' ``issuance-credit`` quorum (#410)."""

    entry: _EscrowedReward
    attestations: tuple[Attestation, ...]   # the counted work attestations, one per owner


class Treasury:
    """The native-PLS issuer. Mints only via verified PoUW; tracks cumulative supply.

    There is intentionally **no** raw, ungated ``mint`` method exposed: the only way
    to create native PLS is :meth:`reward_verified_work`, which proves the work first.
    Its reward is escrowed until :meth:`release`. ``total_minted`` counts every mint,
    escrowed or paid out; ``total_pending`` is the escrowed part, so the sum of all
    balances is ``genesis + total_minted - total_pending``.
    """

    def __init__(
        self,
        policy: EmissionPolicy | None = None,
        pulse: Pulse | None = None,
        *,
        attestations_required: int = 1,
        committee_size: int | None = None,
        attester_fee_bps: int = 0,
        witnessed: bool = False,
    ) -> None:
        if not isinstance(attestations_required, int) or isinstance(attestations_required, bool):
            raise TypeError("attestations_required must be int")
        if attestations_required < 1:
            raise ValueError("attestations_required must be >= 1")
        if committee_size is not None:
            if not isinstance(committee_size, int) or isinstance(committee_size, bool):
                raise TypeError("committee_size must be int or None")
            if committee_size < attestations_required:
                raise ValueError("committee_size must be >= attestations_required")
        # Independent owners that must attest a job before its reward is paid out.
        self.attestations_required = attestations_required
        # m owners drawn per escrowed reward (#411); only their attestations count. ``None``
        # counts any independent owner (the worker asks whom it likes).
        self.committee_size = committee_size
        self._committees: dict[str, tuple[str, ...]] = {}  # issuance CID -> drawn owners
        if not isinstance(attester_fee_bps, int) or isinstance(attester_fee_bps, bool):
            raise TypeError("attester_fee_bps must be int")
        if not 0 <= attester_fee_bps <= FEE_BPS:
            raise ValueError("attester_fee_bps must be in [0, 10000]")
        # Share of each released reward owed to the k counted attesters (#412), one equal
        # fee per owner. The worker's wallet is credited the whole reward and owes the fees:
        # ``fees_owed`` maps an attester public key to the PLS-wei it is still owed.
        self.attester_fee_bps = attester_fee_bps
        self.fees_owed: dict[str, int] = {}
        self.total_pending = 0
        self._escrowed: dict[str, _EscrowedReward] = {}  # issuance CID -> escrowed reward
        # Released rewards are credited only once the witnesses confirm them (#410). ``total_
        # pending`` keeps counting them until then: they are not spendable.
        self._witnessed = bool(witnessed)
        # Protocol v2 (KIP-0002): ``witnessed_when()`` is true from the activation epoch, and a
        # released reward then waits for the witnesses whatever ``witnessed`` says. ``None``: off.
        self.witnessed_when: Callable[[], bool] | None = None
        self._awaiting: dict[str, _AwaitingWitness] = {}
        # ``bonded(attester_pub)``: when set, only bonded attesters count toward k. The daemon
        # sets it under witnessed issuance, from the bond proofs it knows (#439).
        self.bonded: Callable[[str], bool] | None = None
        # ``unit_beacon(epoch)``: the seed of an epoch's work samples (#448). Without it a
        # sampled attestation does not count (``counted_attestations``).
        self.unit_beacon: Callable[[int], bytes | None] | None = None
        self.unit_sample_size: int | None = None   # units each sampled attester re-executes
        self.policy = policy or EmissionPolicy()
        # The Pulse binds issuance to the heartbeat: the epoch a mint falls in is
        # derived from its (injected) timestamp via ``pulse.epoch_at``. ``None``
        # leaves the treasury epoch-unbound — identical to the pre-epoch behaviour.
        self.pulse = pulse
        self.total_minted = 0
        self.issuances: list[Issuance] = []
        self._rewarded_digests: set[str] = set()  # work already rewarded (anti-replay)
        self._epoch_minted: dict[int, int] = {}    # epoch -> PLS-wei minted that epoch

    @property
    def witnessed(self) -> bool:
        """True iff a released reward waits for the witnesses: configured, or active since the
        activation epoch of protocol v2 (``witnessed_when``)."""
        return self._witnessed or (self.witnessed_when is not None and bool(self.witnessed_when()))

    @witnessed.setter
    def witnessed(self, value: bool) -> None:
        self._witnessed = bool(value)

    def epoch_minted(self, epoch: int) -> int:
        """PLS-wei minted in ``epoch`` so far (0 if none / not epoch-bound)."""
        return self._epoch_minted.get(epoch, 0)

    def reward_verified_work(
        self,
        consumer: AccountNode,
        worker: AccountNode,
        escrow: int,
        job: SynapticCompileJob,
        proof: WorkProof,
        timestamp: int,
        *,
        standing: PeerStanding | None = None,
    ) -> Issuance | None:
        """Run the full PoUW economic loop. Returns the Issuance, or None on fraud.

        The minted reward is escrowed, not credited: see :meth:`release`.

        1. **Gate** on sampled re-execution (`pouw.job.verify`). Fraud ⇒ None,
           nothing settles, nothing mints.
        2. **Anti-replay**: a given piece of work (its proof digest) is rewarded at
           most once. Without this a colluding consumer+worker could resubmit the
           same proof to mint unboundedly (escrow merely cycles between them) — the
           "no infinite mint" soundness requirement. A duplicate ⇒ None, no-op.
        3. **Settle** the consumer's ``escrow`` to the worker (a normal Knit
           transfer — conservation-preserving, no issuance).
        4. **Mint** the bounded reward into escrow for the worker, record it. With a
           ``unit_price`` the base is ``min(escrow, metered_units(proof) * unit_price)``.

        When ``standing`` is supplied, the policy's base reward is scaled by the
        worker's :meth:`~knitweb.p2p.standing.PeerStanding.apply_weight` before
        the coinbase is minted. A worker at par (no streak) receives the base
        reward unchanged. A fully-saturated streak earns up to
        ``+max_bonus_bps / BASE_WEIGHT_BPS`` extra (default +25%). The boosted reward is
        clamped again to the escrow, the remaining supply cap and the epoch cap
        (:meth:`EmissionPolicy.clamp`), so the mint never exceeds the escrow at any rate.
        ``standing=None`` (default) leaves the reward unchanged.
        """
        if not isinstance(escrow, int) or isinstance(escrow, bool):
            raise TypeError("escrow must be int")
        if escrow < 0:
            raise ValueError("escrow must be non-negative")
        # Validate timestamp up-front, alongside escrow, BEFORE any state mutation.
        # It flows into pulse.epoch_at and into the canonical Issuance record (its
        # CID). A float would violate the integer-only-near-hash invariant and a
        # bad value would otherwise only surface *after* the escrow transfer below
        # (epoch_at / canonical both reject it late), leaving partial state — escrow
        # moved, no issuance recorded, digest unmarked. Fail fast instead.
        if not isinstance(timestamp, int) or isinstance(timestamp, bool):
            raise TypeError("timestamp must be int")
        if timestamp < 0:
            raise ValueError("timestamp must be non-negative")
        if proof.digest in self._rewarded_digests:
            return None  # this work was already rewarded — no replay, no double-mint
        if escrow > 0:
            if consumer.network != worker.network:
                raise ValueError("consumer and worker must be on the same network")
            if consumer.pub == worker.pub:
                raise ValueError("consumer and worker must differ")
            if consumer.balance(NATIVE) < escrow:
                raise ValueError("consumer balance is below escrow")
        if not verify(job, proof):
            return None
        job_cid = job.cid  # before any state change: attestations must name this job

        # 3. settle escrow consumer -> worker (conservation-preserving)
        settlement = None
        if escrow > 0:
            settlement = consumer.transfer_to(worker, NATIVE, escrow, timestamp)

        # 4. bounded mint — Pulse-gated and, with a unit price, metered. The epoch is
        #    derived from the injected timestamp; when both a Pulse and an epoch_cap are
        #    set, the reward is additionally clamped to the supply still mintable in it.
        epoch = self.pulse.epoch_at(timestamp) if self.pulse is not None else None
        epoch_remaining = None
        if epoch is not None:
            # The signed Beat is the consensus-visible monetary governor: prefer the
            # per-epoch cap it carries over the runtime policy default. Capless epochs
            # (no Beat cap) fall back to the policy, preserving the prior behaviour.
            epoch_cap = self.pulse.cap_for_epoch(epoch)
            if epoch_cap is None:
                epoch_cap = self.policy.epoch_cap
            if epoch_cap is not None:
                epoch_remaining = epoch_cap - self._epoch_minted.get(epoch, 0)
        units = metered_units(proof)
        bound = self.policy.mint_bound(escrow, units)
        amount = self.policy.reward(escrow, self.total_minted, epoch_remaining, work_units=units)

        # Standing bonus: sustained streak earns a loyalty premium above the base
        # policy reward. Clamp again after boosting, so the bonus can never push the
        # mint past the escrow (or metered work), the supply cap or the epoch budget.
        if standing is not None and amount > 0:
            amount = self.policy.clamp(
                standing.apply_weight(worker.address, amount),
                bound, self.total_minted, epoch_remaining,
            )

        issuance = Issuance(
            worker=worker.address,
            amount=amount,
            escrow=escrow,
            job_digest=proof.digest,
            timestamp=timestamp,
            epoch=epoch,
        )
        if amount > 0:
            self._escrowed[issuance.cid] = _EscrowedReward(
                issuance, worker, consumer.address, job_cid, settlement
            )
            self.total_pending += amount
            self.total_minted += amount
            if epoch is not None:
                self._epoch_minted[epoch] = self._epoch_minted.get(epoch, 0) + amount
        self.issuances.append(issuance)
        self._rewarded_digests.add(proof.digest)
        return issuance

    @property
    def pending_rewards(self) -> dict[str, Issuance]:
        """Escrowed issuances awaiting attestation, by issuance CID."""
        return {cid: e.issuance for cid, e in self._escrowed.items()}

    @property
    def awaiting_witness(self) -> dict[str, Issuance]:
        """Released issuances whose credit waits for the witness quorum, by issuance CID."""
        return {cid: a.entry.issuance for cid, a in self._awaiting.items()}

    def release_inputs(self, issuance_cid: str):
        """``(issuance, worker, consumer address, job CID, escrow Knit, attestations)`` of a
        reward awaiting the witnesses, for its release claim; ``None`` if there is none."""
        a = self._awaiting.get(issuance_cid)
        if a is None:
            return None
        e = a.entry
        return e.issuance, e.worker, e.consumer_address, e.job_cid, e.escrow_knit, a.attestations

    def confirm_issuance(self, issuance_cid: str, credits: Iterable) -> Issuance | None:
        """Credit a reward awaiting the witnesses once a quorum of them credited it (#410).

        ``credits`` are signed ``issuance-credit`` records; they count against the worker's
        witness policy (``worker.finality``). Returns the issuance when it is credited, else
        ``None`` (it keeps waiting).
        """
        a = self._awaiting.get(issuance_cid)
        if a is None:
            return None
        worker, issuance = a.entry.worker, a.entry.issuance
        policy = worker.finality
        if policy is None:
            return None
        confirmed = count_issuance_confirmations(
            issuance_cid, worker.pub, issuance.amount, worker.network, credits, policy)
        if confirmed < policy.required:
            return None
        self._coinbase(worker, issuance.amount, issuance)
        self.total_pending -= issuance.amount
        del self._awaiting[issuance_cid]
        return issuance

    def committee(self, issuance_cid: str) -> tuple[str, ...] | None:
        """The owners drawn to attest an escrowed reward, or ``None`` if none was drawn."""
        return self._committees.get(issuance_cid)

    def draw_committee(
        self,
        issuance_cid: str,
        owner_of: Mapping[str, str],
        *,
        seed: bytes | None = None,
    ) -> tuple[str, ...] | None:
        """Draw the attester committee of an escrowed reward once, and keep it (#411).

        The pool is the distinct owners in ``owner_of`` at the time of the call, without the
        consumer's and the worker's owner. ``committee_size`` of them are drawn with
        :func:`~knitweb.pouw.committee.select_committee`, which depends only on the pool and
        ``seed`` (default :func:`committee_seed` of the issuance CID). With personhood-bound
        owners (``p2p.owner.resolve_person``) a person is one owner, so one seat however many
        nodes they run. Call it when the reward is escrowed (``app.cli.complete_job`` does),
        so owners learned later cannot join the pool. A later call returns the kept committee.

        Returns ``None`` when committees are off, the issuance is not escrowed, or a party's
        owner is unknown. A pool smaller than ``committee_size`` gives a smaller committee;
        it can still release only with ``attestations_required`` members.
        """
        if self.committee_size is None:
            return None
        entry = self._escrowed.get(issuance_cid)
        if entry is None:
            return None
        kept = self._committees.get(issuance_cid)
        if kept is not None:
            return kept
        parties = {owner_of.get(entry.consumer_address), owner_of.get(entry.issuance.worker)}
        if not all(parties):
            return None
        pool = sorted({o for o in owner_of.values() if isinstance(o, str) and o} - parties)
        seed = committee_seed(issuance_cid) if seed is None else seed
        drawn = tuple(select_committee(seed, pool, self.committee_size))
        self._committees[issuance_cid] = drawn
        return drawn

    def release(
        self,
        issuance_cid: str,
        attestations: Iterable[Attestation],
        owner_of: Mapping[str, str],
    ) -> Issuance | None:
        """Pay out an escrowed reward once enough independent owners attested the work.

        ``owner_of`` maps a PLS address to its owner id (for example a personhood subject
        digest, as in ``pouw.committee.select_committee(subject_of=...)``). An attestation
        counts when it is validly signed by its ``attester``, names this issuance, its job CID
        and job digest with the verdict ``"useful"``, and the attester has a known owner that differs from the consumer's and the
        worker's owner. Attestations are counted per distinct owner; malformed ones are skipped.
        With ``attester_fee_bps``, each of k counted owners (the first k by owner id) is owed
        :func:`attester_fee` in :attr:`fees_owed`, keyed by its smallest attesting key; the
        worker's wallet is credited the whole reward and pays the fees from it
        (``AsyncioP2PNode.pay_attester_fees``).
        With ``committee_size`` set, only owners of the committee drawn for this reward
        (:meth:`draw_committee`) count, and nothing is paid out before one is drawn.
        Nothing is paid out while the consumer's or the worker's owner is unknown. Returns the
        issuance when paid out, else ``None`` (it stays escrowed). A ``witnessed`` treasury
        does not credit it here: the reward then waits for :meth:`confirm_issuance`, and stays
        in ``total_pending`` until then.
        """
        entry = self._escrowed.get(issuance_cid)
        if entry is None:
            return None
        issuance = entry.issuance
        excluded = {owner_of.get(entry.consumer_address), owner_of.get(issuance.worker)}
        if not all(excluded):
            return None  # independence cannot be judged without both parties' owners
        members = None
        if self.committee_size is not None:
            members = self._committees.get(issuance_cid)
            if members is None:
                return None  # no committee drawn yet (draw_committee)
        owners = counted_attestations(
            attestations, issuance_cid=issuance_cid, job_cid=entry.job_cid,
            job_digest=issuance.job_digest, owner_of=owner_of, excluded=excluded,
            members=members, bonded=self.bonded, beacon=self.unit_beacon,
            sample_size=self.unit_sample_size,
        )
        k = self.attestations_required
        if len(owners) < k:
            return None
        if self.witnessed:
            self._awaiting[issuance_cid] = _AwaitingWitness(
                entry, tuple(owners[o] for o in sorted(owners)))
        else:
            self._coinbase(entry.worker, issuance.amount, issuance)
            self.total_pending -= issuance.amount
        fee = attester_fee(issuance.amount, self.attester_fee_bps, k)
        if fee:
            for owner in sorted(owners)[:k]:  # one fee per counted owner, k in all
                pub = owners[owner].author_pub
                self.fees_owed[pub] = self.fees_owed.get(pub, 0) + fee
        del self._escrowed[issuance_cid]
        self._committees.pop(issuance_cid, None)
        return issuance

    def escrow_record(self) -> dict:
        """The escrow state as a canonical record, for :func:`knitweb.store.save_escrow`.

        It holds the escrowed rewards, the rewarded job digests (so a proof is not rewarded
        twice across a restart) and ``total_minted``. A witnessed treasury also keeps each
        consumer's settlement Knit and the released rewards that wait for the witnesses, with
        their counted attestations.
        """
        return {
            "escrow": [
                {
                    **_entry_record(cid, e),
                    **({"committee": list(self._committees[cid])}
                       if cid in self._committees else {}),
                }
                for cid, e in self._escrowed.items()
            ],
            **({"awaiting": [
                {**_entry_record(cid, a.entry),
                 "attestations": [attestation_to_record(att) for att in a.attestations]}
                for cid, a in self._awaiting.items()
            ]} if self._awaiting else {}),
            "rewarded": sorted(self._rewarded_digests),
            "total_minted": self.total_minted,
            **({"fees_owed": [[pub, amt] for pub, amt in sorted(self.fees_owed.items())]}
               if self.fees_owed else {}),
        }

    def restore_escrow(self, record: dict, worker: AccountNode) -> None:
        """Load an :meth:`escrow_record` into this fresh treasury; payouts go to ``worker``.

        Raises ``ValueError`` on a malformed record, a CID that does not match its issuance,
        or an entry for another wallet. An entry that ``worker``'s braid already shows as
        paid (released before the record was rewritten) is dropped.
        """
        if self.total_minted or self._escrowed or self._rewarded_digests:
            raise ValueError("escrow can only be restored into a fresh treasury")
        entries = []
        committees: dict[str, tuple[str, ...]] = {}
        for rec in record.get("escrow") or []:
            entry = _entry_from_record(rec, worker)
            committee = rec.get("committee")
            if committee is not None and not (
                isinstance(committee, list) and all(isinstance(o, str) for o in committee)
            ):
                raise ValueError("an escrowed committee must be a list of owner ids")
            entries.append(entry)
            if committee is not None:
                committees[entry.issuance.cid] = tuple(committee)
        awaiting = []
        for rec in record.get("awaiting") or []:
            atts = rec.get("attestations")
            if not isinstance(atts, list):
                raise ValueError("a reward awaiting the witnesses needs its attestations")
            awaiting.append(_AwaitingWitness(
                _entry_from_record(rec, worker),
                tuple(attestation_from_record(a) for a in atts)))
        rewarded = record.get("rewarded") or []
        total_minted = record.get("total_minted", 0)
        if not all(isinstance(d, str) for d in rewarded):
            raise ValueError("rewarded digests must be str")
        if not _is_int(total_minted) or total_minted < 0:
            raise ValueError("total_minted must be a non-negative int")
        fees_owed = record.get("fees_owed") or []
        for pair in fees_owed:
            if not (isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)
                    and _is_int(pair[1]) and pair[1] > 0):
                raise ValueError("fees_owed must be [attester key, positive int] pairs")
        self.fees_owed.update({pub: amt for pub, amt in fees_owed})
        self._rewarded_digests.update(rewarded)
        self.total_minted = total_minted
        for entry in entries:
            issuance = entry.issuance
            self._rewarded_digests.add(issuance.job_digest)
            if worker.braid.contains_knit(issuance.cid):
                continue  # already paid out
            self._escrowed[issuance.cid] = entry
            if issuance.cid in committees:
                self._committees[issuance.cid] = committees[issuance.cid]
            self.total_pending += issuance.amount
            self.issuances.append(issuance)
            if issuance.epoch is not None:
                self._epoch_minted[issuance.epoch] = (
                    self._epoch_minted.get(issuance.epoch, 0) + issuance.amount
                )
        for a in awaiting:
            issuance = a.entry.issuance
            self._rewarded_digests.add(issuance.job_digest)
            if worker.braid.contains_knit(issuance.cid):
                continue  # the witnesses confirmed it before the record was rewritten
            self._awaiting[issuance.cid] = a
            self.total_pending += issuance.amount

    def expire_pending(self, now: int, max_age: int) -> int:
        """Drop escrowed rewards older than ``max_age``; return the PLS-wei dropped.

        Expired escrow is never paid out; it is removed from ``total_minted`` and its epoch
        so it no longer counts against ``max_supply`` or ``epoch_cap``.
        """
        dropped = 0
        for cid, entry in list(self._escrowed.items()):
            issuance = entry.issuance
            if issuance.timestamp + max_age > now:
                continue
            del self._escrowed[cid]
            self._committees.pop(cid, None)
            dropped += issuance.amount
            if issuance.epoch is not None:
                self._epoch_minted[issuance.epoch] -= issuance.amount
        self.total_pending -= dropped
        self.total_minted -= dropped
        return dropped

    def _coinbase(self, worker: AccountNode, amount: int, issuance: Issuance) -> Fiber:
        """Append a coinbase Fiber crediting ``amount`` PLS to ``worker``.

        The Fiber's ``knit`` field is the issuance CID, so the Braid's spent-knit
        guard rejects any attempt to replay the same issuance (no double-mint). The
        worker's nonce is unchanged — minting does not consume a transfer nonce.
        """
        head = worker.braid.head
        new_balances = blob.credit(head.balances, NATIVE, amount)
        coinbase = Fiber(
            owner=worker.pub,
            seq=head.seq + 1,
            balances=new_balances,
            nonce=head.nonce,
            prev=head.cid,
            knit=issuance.cid,
        )
        return worker.braid.weave(coinbase)


def _entry_record(cid: str, e: _EscrowedReward) -> dict:
    return {
        "cid": cid,
        "issuance": e.issuance.to_record(),
        "epoch": e.issuance.epoch,
        "consumer": e.consumer_address,
        "job": e.job_cid,
        **({"settlement": knit_to_record(e.escrow_knit)} if e.escrow_knit is not None else {}),
    }


def _entry_from_record(rec: dict, worker: AccountNode) -> _EscrowedReward:
    r = rec["issuance"]
    issuance = Issuance(
        worker=r["worker"], amount=r["amount"], escrow=r["escrow"],
        job_digest=r["job_digest"], timestamp=r["timestamp"], epoch=rec.get("epoch"),
    )
    if issuance.to_record() != r or issuance.cid != rec.get("cid"):
        raise ValueError("escrowed issuance does not match its CID")
    if not _is_int(issuance.amount) or issuance.amount <= 0:
        raise ValueError("escrowed amount must be a positive int")
    if issuance.epoch is not None and not _is_int(issuance.epoch):
        raise ValueError("escrowed epoch must be int or null")
    if issuance.worker != worker.address:
        raise ValueError("escrowed reward belongs to another wallet")
    consumer, job_cid = rec.get("consumer"), rec.get("job")
    if not isinstance(consumer, str) or not isinstance(job_cid, str):
        raise ValueError("escrowed reward needs a consumer address and a job CID")
    settlement = rec.get("settlement")
    knit = knit_from_record(settlement) if settlement is not None else None
    if knit is not None and (knit.to_pub != worker.pub or knit.amount != issuance.escrow):
        raise ValueError("the settlement knit does not pay this escrow to this wallet")
    return _EscrowedReward(issuance, worker, consumer, job_cid, knit)
