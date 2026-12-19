"""Spider PoUW compute marketplace — the end-to-end DePIN flow, composed from the
existing PoUW primitives (no new scheduling/verification/escrow/mint is invented here).

A *spider* advertises spare GPU/RAM; a *client* submits a **bounded** deterministic
compute job with escrow + staked collateral; the scheduler admits it under the
compute guardrail; the spider executes and commits to its output; a verifier
**committee** re-executes a sample and votes; on a confirm quorum the escrow releases
and the spider earns a **demand-gated, bounded** PLS mint. A wrong/tampered result is
caught by the committee, slashes the stake, and earns nothing.

This module is glue, not new mechanism. Every stage delegates to a shipped primitive:

  ADVERTISE  → :class:`SpiderAd` (a plain capacity record; no economics)
  SCHEDULE   → :class:`~knitweb.pouw.scheduler.GpuScheduler` (the compute guardrail)
               + :class:`~knitweb.pouw.dispute.DisputeWindowLedger.submit`
               (escrow + collateral, sized via :mod:`knitweb.pouw.collateral`)
  EXECUTE    → a tiny **deterministic** compute → output blocks → ``challenge.commit``
  VERIFY     → ``verify.plan_verification`` + ``verify.run_committee`` +
               ``dispute.dispute_by_quorum`` (``quorum``/``challenge``/``sampling``/``committee``)
  REWARD     → ``dispute.release`` (escrow settles) + ``token.mint.Treasury``
               (demand-gated, bounded, no-premine PLS issuance)

Determinism is the whole game: the spider's compute is a pure function of the job
spec, so a verifier re-running it gets byte-identical output — exactly the soundness
``pouw/job`` relies on. Money & state stay integer PLS-wei throughout; no float ever
touches the hashed/committed bytes.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from fractions import Fraction
from typing import List

from ..core import canonical
from ..fabric.items import web_state_root
from ..fabric.web import Web
from ..interpret.distill import gate_relations
from ..interpret.retrieve import retrieve
from ..ledger.node import AccountNode
from ..p2p.standing import PeerStanding
from ..synaptic.bytecode import Relation
from ..token.mint import NATIVE, EmissionPolicy, Issuance, Treasury
from . import challenge, verify
from .collateral import Margin, required_collateral
from .dispute import DEFAULT_RELEVANCE_WINDOW, DisputeWindowLedger, RelevanceChallenge, RelevanceChallengeWindow
from .escrow import settle_on_split_verify
from .job import (
    DISTILL_JOB_CLASS,
    VERIFICATION_SPLIT,
    DistillManifest,
    SynapticCompileJob,
    WorkProof,
    execute as _execute_job,
    split_settles,
)
from .quorum import Verdict
from .scheduler import GpuScheduler, dispatch_verification
from .spider_quality import SpiderQualityReputation
from .verify import DistillReexecResult, verify_distill
from .verifier_reward import DEFAULT_VERIFIER_FEE_BPS, VerifierRewardLedger

__all__ = [
    "SpiderAd",
    "ComputeJob",
    "MarketResult",
    "Marketplace",
    # IL-105 split-verified ("distill") job dispatch (#485) — additive.
    "DistillJob",
    "DistillSubmission",
    "DistillMarketResult",
]


# ── ADVERTISE ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SpiderAd:
    """A spider advertising spare capacity for sale (a plain record, no economics).

    Capacities are integers (GPU count, MiB of RAM) — no floats near the wire/hash.
    """

    spider: str          # the spider's PLS address / peer id
    gpus: int            # number of GPUs offered
    ram_mib: int         # RAM offered, in MiB
    price_per_block: int = 1   # asking price (PLS-wei) per output block of work

    def __post_init__(self) -> None:
        for name in ("gpus", "ram_mib", "price_per_block"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool):
                raise TypeError(f"{name} must be int")
            if v < 0:
                raise ValueError(f"{name} must be >= 0")
        if not isinstance(self.spider, str) or not self.spider:
            raise TypeError("spider must be a non-empty str")

    def can_serve(self, job: "ComputeJob") -> bool:
        """True iff this spider's advertised capacity covers the job's demand."""
        return self.gpus >= job.need_gpus and self.ram_mib >= job.need_ram_mib


# ── SUBMIT ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ComputeJob:
    """A bounded, deterministic compute a client wants done.

    The "compute" is intentionally tiny — the point is the *protocol* flow, not a real
    GPU kernel. Each of ``n_blocks`` output blocks is a pure function of ``(seed, i)``,
    so re-execution is byte-deterministic (what ``pouw`` verification rests on). The job
    is bounded by construction: ``n_blocks`` (and the scheduler slot) keep it minutes,
    not hours.
    """

    job_id: str
    seed: bytes
    n_blocks: int
    need_gpus: int = 1
    need_ram_mib: int = 256

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id:
            raise TypeError("job_id must be a non-empty str")
        if not isinstance(self.seed, (bytes, bytearray)) or not self.seed:
            raise TypeError("seed must be non-empty bytes")
        for name in ("n_blocks", "need_gpus", "need_ram_mib"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool):
                raise TypeError(f"{name} must be int")
        if self.n_blocks < 1:
            raise ValueError("n_blocks must be >= 1 (a job must produce output)")

    def escrow(self, ad: SpiderAd) -> int:
        """The integer PLS-wei a client escrows for this job at the spider's price."""
        return self.n_blocks * ad.price_per_block


# ── the deterministic bounded compute ────────────────────────────────────────


def _compute_blocks(job: ComputeJob) -> List[bytes]:
    """The spider's (or a verifier's) bounded deterministic compute.

    Block ``i`` is ``sha256(seed || i)`` — a pure function of the job spec, so any
    honest party reproduces byte-identical blocks. (Stand-in for a real GPU kernel;
    the protocol around it is what matters.)
    """
    return [
        hashlib.sha256(bytes(job.seed) + i.to_bytes(8, "big")).digest()
        for i in range(job.n_blocks)
    ]


def _as_synaptic_job(job: ComputeJob, blocks: List[bytes]) -> tuple:
    """Bridge the bounded compute into a ``SynapticCompileJob`` so the **mint**'s
    demand-gate (``token.mint`` → ``pouw.job.verify``, a real deterministic
    re-execution) checks the *same* output the committee checked.

    The compute output is encoded as content-addressed relations of a throwaway
    OriginTrail-style asset; the originator key is derived deterministically from the
    job seed (test/bridge identity — see ``AccountNode.from_seed``). Returns
    ``(SynapticCompileJob, originator_priv)``.
    """
    from ..core import crypto

    orig_priv = hashlib.sha256(b"knitweb:marketplace:originator:" + bytes(job.seed)).hexdigest()
    orig_pub = crypto.public_from_private(orig_priv)
    asset = {
        "origintrail_id": job.job_id,
        "originator": orig_pub,
        "@graph": [
            {"subject": job.job_id, "predicate": f"block:{i}", "object": b.hex()}
            for i, b in enumerate(blocks)
        ],
    }
    return SynapticCompileJob(asset=asset, originator_pub=orig_pub), orig_priv


# ── IL-105 — the split-verified ("distill") job path (#485) ──────────────────
#
# Additive only: nothing above this section (the SynapticCompileJob/ComputeJob
# path — ADVERTISE/SUBMIT/_compute_blocks/_as_synaptic_job/run_job) is touched.
#
# ``pouw/job.py`` already ships a complete, tested DISTILL_JOB_CLASS/DistillManifest/
# split_settles() (#115/IL-105) and IL-106 (``pouw.verify.verify_distill``) and IL-107
# (``pouw.dispute.RelevanceChallengeWindow``) are themselves real, already-tested
# producers. What was missing (#485) is the dispatch path that lets a distill job
# actually flow through the scheduler + marketplace and settle via split_settles().
#
# The non-deterministic "mining" step (model-guided candidate -> selection) is
# deliberately out of scope here, exactly as it is out of scope for
# ``pouw/job.py`` itself (split verification exists *because* that step is not
# byte-reproducible). What this wires is the deterministic scaffolding around
# it: retrieve + gate (IL-106) and the challenge-window settlement decision
# (IL-107) — both real production code, not mocks.


@dataclass(frozen=True)
class DistillJob:
    """A ``distill`` job a client wants mined and split-verified (IL-105, #485).

    The ``web``/``query``/``subscription`` triple is exactly what
    :func:`knitweb.interpret.retrieve.retrieve` expects — the same real, deterministic
    retrieval machinery IL-106 re-runs to check the spider's bundle. Capacity fields
    mirror :class:`ComputeJob` so :meth:`SpiderAd.can_serve` works unchanged.
    """

    job_id: str
    web: Web
    query: object
    subscription: tuple[str, ...] = ()
    need_gpus: int = 1
    need_ram_mib: int = 256

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id:
            raise TypeError("job_id must be a non-empty str")
        if not isinstance(self.web, Web):
            raise TypeError("web must be a knitweb.fabric.web.Web")
        for name in ("need_gpus", "need_ram_mib"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool):
                raise TypeError(f"{name} must be int")
        if not isinstance(self.subscription, tuple) or not all(
            isinstance(s, str) for s in self.subscription
        ):
            raise TypeError("subscription must be a tuple[str, ...]")

    def escrow(self, ad: "SpiderAd") -> int:
        """The integer PLS-wei a client escrows for this job — one mined bundle."""
        return ad.price_per_block


def _retrieve_fn(query: object, subscription, web: Web, *, web_state_cid: str):
    return retrieve(query, subscription, web, web_state_cid=web_state_cid)


def _gate_fn(relations, candidates, web: Web):
    return gate_relations(relations, candidates, web)


def _mine_distill_relations(job: DistillJob) -> tuple[str, object, tuple[Relation, ...]]:
    """The spider's (or a verifier's) deterministic half of mining a distill bundle.

    Re-runs the real ``retrieve`` + ``gate_relations`` over ``job.web`` pinned at its
    current state root and proposes one relation between the first two candidates —
    a stand-in for the non-deterministic model-guided selection step (see module
    docstring), built only from CIDs the deterministic retrieve step actually
    produced, so an honest run always gates clean.
    """
    web_state_cid = web_state_root(job.web)
    candidates = _retrieve_fn(job.query, job.subscription or None, job.web, web_state_cid=web_state_cid)
    cids = list(candidates.cids)
    if len(cids) < 2:
        raise ValueError("job.web/query must yield at least 2 retrieve candidates")
    proposed = Relation(subject=cids[0], predicate=cids[1], obj=cids[0], source_type="Unknown", weight=1)
    gated = _gate_fn([proposed], candidates, job.web)
    return web_state_cid, candidates, gated


def _fabricated_relation(candidates) -> Relation:
    """A relation naming a CID that cannot be in any candidate set — a forged claim."""
    return Relation(
        subject="bafyreifabricatednotincandidateset0000000000000000",
        predicate=next(iter(candidates.cids)) if candidates.cids else "bafy-x",
        obj="bafyreifabricatednotincandidateset0000000000000000",
        source_type="Unknown",
        weight=1,
    )


def _distill_bundle_commitment(relations) -> str:
    """Canonical content commitment of a mined (post-gate) relation bundle."""
    from dataclasses import asdict

    return canonical.cid({
        "kind": "distill-relation-bundle",
        "relations": [asdict(r) for r in relations],
    })


@dataclass
class DistillSubmission:
    """One distill job's submit→settle lifecycle state (IL-105, #485).

    ``deterministic_ok`` (IL-106) is known immediately at submission — re-execution
    does not wait on wall-clock time. ``settled`` flips True only once
    :meth:`Marketplace.settle_distill_job` observes ``split_settles()`` hold.
    """

    job_id: str
    manifest: DistillManifest
    client: AccountNode
    spider: AccountNode
    escrow: int
    submit_beat: int
    deterministic_ok: bool
    candidate_mismatch: bool
    gate_failure: bool
    settled: bool = False


@dataclass(frozen=True)
class DistillMarketResult:
    """The auditable outcome of one distill settlement attempt (#485)."""

    job_id: str
    deterministic_ok: bool     # IL-106
    window_closed: bool        # IL-107
    dispute_upheld: bool       # IL-107
    settles: bool               # split_settles(...) over the three above
    settled: bool                # True iff the escrow transfer actually happened
    escrow: int


# ── result of one marketplace round ───────────────────────────────────────────


@dataclass
class MarketResult:
    """The auditable outcome of one advertise→schedule→execute→verify→reward round."""

    job_id: str
    confirmed: bool
    released: bool
    slashed: bool
    reward: int                 # PLS-wei minted for the spider, escrowed until Treasury.release
    escrow: int                 # PLS-wei the client committed
    committee: List[str] = field(default_factory=list)
    k: int = 0
    issuance: "Issuance | None" = None
    verifier_fee_per_member: int = 0   # PLS-wei credited to each committee member
    # (job, proof) the mint verified: other nodes re-execute it to attest the reward
    work: "tuple | None" = None


# ── the marketplace ───────────────────────────────────────────────────────────


class Marketplace:
    """Composes the shipped PoUW primitives into the end-to-end compute market.

    Holds the shared, long-lived pieces: the compute guardrail (``GpuScheduler``), the
    settlement-timing ledger (``DisputeWindowLedger``, with collateral enforcement on),
    and the native-PLS ``Treasury`` (demand-gated, bounded, no premine). Verifier
    economics (committee size, audit confidence) are policy knobs, not new mechanism.
    """

    def __init__(
        self,
        *,
        treasury: Treasury | None = None,
        dispute_window: int = 5,
        release_delay: int = 8,
        committee_size: int = 5,
        corrupt_hypothesis: int = 1,
        max_miss: Fraction = Fraction(1, 100),
        margin: Margin | None = None,
        max_concurrent: int = 1,
        verifier_reward: VerifierRewardLedger | None = None,
        standing: PeerStanding | None = None,
        relevance_window: int = DEFAULT_RELEVANCE_WINDOW,
        quality_rep: SpiderQualityReputation | None = None,
    ) -> None:
        self.scheduler = GpuScheduler(max_concurrent=max_concurrent)
        self.ledger = DisputeWindowLedger(
            dispute_window=dispute_window,
            release_delay=release_delay,
            enforce_collateral=True,
            margin=margin or Margin(1, 1),
        )
        self.treasury = treasury or Treasury(EmissionPolicy(rate_num=1, rate_den=2))
        self.committee_size = committee_size
        self.corrupt_hypothesis = corrupt_hypothesis
        self.max_miss = max_miss
        self.release_delay = release_delay
        self._ads: dict[str, SpiderAd] = {}
        self._eligible_verifiers: List[str] = []
        # Optional verifier kickback ledger: tracks PLS-wei earned by committee members
        # for honest re-execution. None = no kickback (backward-compatible default).
        self.verifier_reward = verifier_reward
        # Optional standing ledger: pass a long-lived shared PeerStanding instance
        # so streaks accumulate across marketplace rounds instead of per instance.
        # Confirmed work credits the spider; verifier-rejected work resets it.
        self.standing = standing
        # IL-105 split-verified ("distill") job path (#485) — additive state only;
        # nothing above this touches the uniform/SynapticCompileJob path.
        self.relevance = RelevanceChallengeWindow(window_beats=relevance_window)
        self.quality_rep = quality_rep or SpiderQualityReputation()
        self._distill_subs: dict[str, DistillSubmission] = {}

    # ADVERTISE
    def advertise(self, ad: SpiderAd, verifier_pool: List[str]) -> None:
        """A spider advertises capacity; ``verifier_pool`` seeds the eligible jury."""
        self._ads[ad.spider] = ad
        for v in verifier_pool:
            if v not in self._eligible_verifiers:
                self._eligible_verifiers.append(v)

    def required_stake(self, job: ComputeJob, ad: SpiderAd) -> int:
        """Collateral (PLS-wei) a spider must stake to back this job's escrow at risk."""
        return required_collateral(job.escrow(ad), self.ledger.margin)

    # the full round: SCHEDULE → EXECUTE → VERIFY → REWARD
    def run_job(
        self,
        job: ComputeJob,
        ad: SpiderAd,
        client: AccountNode,
        spider: AccountNode,
        *,
        submit_beat: int,
        tamper: bool = False,
    ) -> MarketResult:
        """Run one bounded job end-to-end and settle it.

        ``tamper=True`` makes the spider return a WRONG result (a corrupted output
        block): the committee must catch it, the stake is slashed, and the spider earns
        nothing. With ``tamper=False`` an honest spider is confirmed, the escrow
        releases, and the demand-gated bounded mint pays the reward.
        """
        if not ad.can_serve(job):
            raise ValueError("spider cannot serve this job's capacity demand")

        escrow = job.escrow(ad)
        collateral = self.required_stake(job, ad)

        # EXECUTE under the compute guardrail (bounded slot). The honest output is what
        # a verifier independently recomputes; a tampering spider commits to wrong bytes.
        honest_blocks = _compute_blocks(job)
        with self.scheduler.slot():
            worker_blocks = list(honest_blocks)
            if tamper:
                worker_blocks[0] = b"TAMPERED" + worker_blocks[0][8:]

        # SUBMIT: escrow + staked collateral enter the dispute-window ledger.
        self.ledger.submit(
            job.job_id, spider.address, client.address, escrow, collateral, submit_beat
        )

        # VERIFY: select+size a committee and run sampled re-execution against the
        # spider's committed output (challenge/sampling/committee/quorum/verify).
        commitment = challenge.commit(worker_blocks)
        plan = verify.plan_verification(
            commitment.root,                       # unpredictable per-job seed (commit-derived)
            self._eligible_verifiers,
            spider.address,
            job.n_blocks,
            committee_size=self.committee_size,
            corrupt_hypothesis=self.corrupt_hypothesis,
            max_miss=self.max_miss,
        )
        salts = [f"salt::{job.job_id}::{v}".encode() for v in plan.committee]
        verdicts = verify.run_committee(
            commitment, worker_blocks, honest_blocks, salts, plan.k
        )

        slashed, _ = self.ledger.dispute_by_quorum(job.job_id, verdicts, beat=submit_beat + 1)
        confirmed = all(v.value == "confirm" for v in verdicts) and not slashed

        result = MarketResult(
            job_id=job.job_id,
            confirmed=confirmed,
            released=False,
            slashed=slashed,
            reward=0,
            escrow=escrow,
            committee=plan.committee,
            k=plan.k,
        )
        if not confirmed:
            # WRONG result rejected: stake slashed, escrow refunded, no settle, no mint.
            if self.standing is not None:
                self.standing.fault(spider.address)
            return result

        # REWARD: the window has cleared (release_delay > dispute_window), so the escrow
        # releases to the spider AND the treasury mints the bounded, demand-gated reward.
        released, _ = self.ledger.release(job.job_id, beat=submit_beat + self.release_delay)
        result.released = released

        # The mint re-gates on the SAME output via pouw.job.verify (deterministic
        # re-execution): it settles the client's escrow to the spider and mints
        # bounded PLS (≤ escrow, ≤ max_supply, no premine). One issuance per job digest.
        syn_job, orig_priv = _as_synaptic_job(job, worker_blocks)
        proof: WorkProof = _execute_job(syn_job, orig_priv)
        issuance = self.treasury.reward_verified_work(
            client, spider, escrow, syn_job, proof, timestamp=submit_beat
        )
        result.issuance = issuance
        result.reward = issuance.amount if issuance is not None else 0
        result.work = (syn_job, proof)

        if self.standing is not None:
            self.standing.credit(spider.address)

        # Verifier kickback: committee members who confirmed honest work earn a share
        # of the spider's mint. Tracked in an accumulator ledger; actual PLS transfer
        # is driven separately (call ledger.balance(v) then ledger.mark_claimed(v, n)).
        if self.verifier_reward is not None and result.reward > 0 and plan.k > 0:
            per_v = self.verifier_reward.credit_committee(plan.committee, result.reward)
            result.verifier_fee_per_member = per_v

        return result

    def total_supply(self, *accounts: AccountNode) -> int:
        """Sum of native PLS held across ``accounts`` (for conservation checks)."""
        return sum(a.balance(NATIVE) for a in accounts)

    # ── IL-105 — the split-verified ("distill") job path (#485) ─────────────

    def accept_distill_manifest(
        self,
        submission_id: str,
        manifest: DistillManifest,
        relations,
        web: Web,
        *,
        candidate_set,
        original_query,
        client: AccountNode,
        spider: AccountNode,
        escrow: int,
        submit_beat: int,
    ) -> DistillSubmission:
        """Accept a ``DistillManifest`` into the marketplace (#485 AC: "marketplace
        accepts a DistillManifest").

        This is the real acceptance seam — not just an internal detail of
        :meth:`submit_distill_job` below, which is a thin convenience wrapper over it.
        A manifest built elsewhere (e.g. :func:`knitweb.agents.propose.propose_knit`)
        can be handed in directly, with its own ``candidate_set``/``relations``.

        Three checks gate acceptance, each a real check against registered/recomputed
        state — none a hardcoded tautology or a mock of an input :func:`split_settles`
        consumes:

        1. **Registry dispatch** — ``manifest.job_class`` must actually be registered
           (:func:`knitweb.pouw.scheduler.dispatch_verification`) as
           :data:`~knitweb.pouw.job.VERIFICATION_SPLIT`, and the manifest's own
           ``verification`` field must agree. A manifest claiming any other class/
           policy is refused here, before anything else runs.
        2. **Manifest integrity** — rebuilding a manifest from ``candidate_set`` via
           the *same* production path (:meth:`DistillManifest.from_distill`) must
           content-address to the *same* CID as the submitted ``manifest``. This
           catches a manifest that claims a ``query``/``subscription``/
           ``web_state_cid`` it was not actually derived from.
        3. **Bundle integrity** — ``relations`` must themselves content-address
           (:func:`_distill_bundle_commitment`) to ``manifest.bundle_cid``, so the
           bundle cannot be swapped out after the manifest committed to it.

        Only once all three hold does IL-106 (``pouw.verify.verify_distill`` — real,
        not mocked) run, immediately (it is deterministic; it does not wait on
        wall-clock time). Settlement itself does not happen here: see
        :meth:`settle_distill_job`.
        """
        if submission_id in self._distill_subs:
            raise ValueError(f"duplicate distill submission id: {submission_id!r}")
        if manifest.job_class != DISTILL_JOB_CLASS.name:
            raise ValueError(f"not a distill manifest: job_class={manifest.job_class!r}")
        if (
            dispatch_verification(manifest.job_class) != VERIFICATION_SPLIT
            or manifest.verification != VERIFICATION_SPLIT
        ):
            raise ValueError("distill manifest must dispatch to the split verification policy")

        rebuilt = DistillManifest.from_distill(
            candidate_set, bundle_cid=manifest.bundle_cid, originator=manifest.originator
        )
        if rebuilt.cid() != manifest.cid():
            raise ValueError("manifest does not content-address to the claimed candidate_set")

        if _distill_bundle_commitment(relations) != manifest.bundle_cid:
            raise ValueError("submitted relations do not content-address to manifest.bundle_cid")

        # IL-106: re-run retrieve + gate over the pinned web state and confirm every
        # relation the spider claims is reachable AND gate-clean. A tampered bundle
        # fails here, deterministically — no wait for a challenge window.
        recheck: DistillReexecResult = verify_distill(
            manifest,
            relations,
            web,
            retrieve_fn=_retrieve_fn,
            gate_fn=_gate_fn,
            original_query=original_query,
        )

        sub = DistillSubmission(
            job_id=submission_id,
            manifest=manifest,
            client=client,
            spider=spider,
            escrow=escrow,
            submit_beat=submit_beat,
            deterministic_ok=recheck.deterministic_ok,
            candidate_mismatch=recheck.candidate_mismatch,
            gate_failure=recheck.gate_failure,
        )
        self._distill_subs[submission_id] = sub
        return sub

    def submit_distill_job(
        self,
        job: DistillJob,
        ad: SpiderAd,
        client: AccountNode,
        spider: AccountNode,
        *,
        submit_beat: int,
        tamper: bool = False,
    ) -> DistillSubmission:
        """SCHEDULE + EXECUTE + :meth:`accept_distill_manifest`, for a self-mined distill job.

        Convenience wrapper most callers want: acquires the shared compute-slot
        guardrail exactly like the uniform path (``GpuScheduler``), mines a bundle by
        re-running the real ``retrieve`` + ``gate_relations`` over ``job.web`` (the
        non-deterministic model-guided selection step itself is out of scope — see the
        module docstring), builds the matching manifest, and hands both to
        :meth:`accept_distill_manifest`. ``tamper=True`` makes the spider submit a
        bundle containing a relation whose CIDs cannot have come from an honest
        retrieve — IL-106 must catch it (``deterministic_ok=False``), exactly as a
        tampered ``ComputeJob`` is caught by the committee in :meth:`run_job`.
        """
        if not ad.can_serve(job):
            raise ValueError("spider cannot serve this job's capacity demand")
        escrow = job.escrow(ad)

        # EXECUTE under the compute guardrail (bounded slot) — same chokepoint the
        # uniform path uses; a distill job is bounded work too (IL-108 metering).
        with self.scheduler.slot():
            web_state_cid, candidates, gated = _mine_distill_relations(job)
            worker_relations = list(gated)
            if tamper:
                worker_relations.append(_fabricated_relation(candidates))

        bundle_commitment = _distill_bundle_commitment(worker_relations)
        manifest = DistillManifest.from_distill(
            candidates, bundle_cid=bundle_commitment, originator=spider.pub
        )
        return self.accept_distill_manifest(
            job.job_id,
            manifest,
            worker_relations,
            job.web,
            candidate_set=candidates,
            original_query=job.query,
            client=client,
            spider=spider,
            escrow=escrow,
            submit_beat=submit_beat,
        )

    def open_relevance_challenge(
        self, job_id: str, challenger: str, stake_pls: int, beat: int
    ) -> RelevanceChallenge:
        """A consumer/peer opens an IL-107 relevance challenge against a mined bundle.

        Delegates straight to :meth:`RelevanceChallengeWindow.open_challenge` — real
        production code, not a mock of the "dispute" input :func:`split_settles` takes.
        Refused once the job has settled, or outside its own challenge window
        (``[submit_beat, submit_beat + relevance.window_beats)``) — mirroring
        :meth:`DisputeWindowLedger.dispute`'s own timing guard for the uniform path.
        """
        sub = self._distill_subs.get(job_id)
        if sub is None:
            raise KeyError(f"unknown distill job: {job_id}")
        if sub.settled:
            raise ValueError(f"distill job {job_id!r} already settled")
        window_end = sub.submit_beat + self.relevance.window_beats
        if not (sub.submit_beat <= beat < window_end):
            raise ValueError(
                f"relevance challenge must open within [{sub.submit_beat}, {window_end}), got {beat}"
            )
        return self.relevance.open_challenge(
            sub.manifest.bundle_cid, sub.spider.address, challenger, stake_pls, beat
        )

    def settle_distill_job(
        self, job_id: str, beat: int, *, verdicts: List[Verdict] | None = None
    ) -> DistillMarketResult:
        """REWARD: evaluate and, if eligible, pay out one distill job (#485).

        Composes the three real split-verification signals and runs them through
        :func:`knitweb.pouw.job.split_settles` (IL-105 AC3) via
        :func:`knitweb.pouw.escrow.settle_on_split_verify`:

        * ``deterministic_ok`` — decided at acceptance time (:meth:`accept_distill_manifest`,
          IL-106) and never re-derived here;
        * ``dispute_upheld``/``window_closed`` — IL-107. No challenge was ever opened for
          this bundle ⇒ nothing to uphold ⇒ ``dispute_upheld=False`` and the window closes
          purely on the job's own clock (``beat >= submit_beat + relevance.window_beats``).
          A challenge IS open ⇒ it must be resolved (:meth:`RelevanceChallengeWindow.resolve`,
          which itself refuses to run before *that* challenge's own close beat) before
          ``window_closed`` can become True — an open, unresolved dispute withholds
          settlement even if the job's own clock has elapsed and even if ``verdicts`` was
          not supplied yet. This never raises on a late/early call: it reports withheld.

        Idempotent-safe: calling this again after a successful settle raises, so a job
        cannot be paid twice; calling it again after a withheld attempt (window still
        open, or no dispute resolved yet) is fine and simply re-evaluates.
        """
        sub = self._distill_subs.get(job_id)
        if sub is None:
            raise KeyError(f"unknown distill job: {job_id}")
        if sub.settled:
            raise ValueError(f"distill job {job_id!r} already settled")

        dispute_upheld = False
        existing = self.relevance.get(sub.manifest.bundle_cid)
        if existing is None:
            # Nobody ever challenged: the window closes purely on the job's own clock.
            window_closed = beat >= sub.submit_beat + self.relevance.window_beats
        elif existing.status == "open":
            challenge_close = existing.open_beat + existing.window_beats
            if beat >= challenge_close and verdicts is not None:
                status, existing = self.relevance.resolve(
                    sub.manifest.bundle_cid, beat, verdicts, self.quality_rep, standing=self.standing
                )
                dispute_upheld = status == "upheld"
                window_closed = True
            else:
                # The challenge is still open (its own window hasn't closed yet, or no
                # verdicts have been supplied to resolve it) — withhold, don't guess.
                window_closed = False
        else:
            # Already resolved by an earlier settle_distill_job call.
            dispute_upheld = existing.status == "upheld"
            window_closed = True

        settles = split_settles(
            deterministic_ok=sub.deterministic_ok,
            window_closed=window_closed,
            dispute_upheld=dispute_upheld,
        )
        paid = False
        if settles:
            paid = settle_on_split_verify(
                sub.client,
                sub.spider,
                sub.escrow,
                deterministic_ok=sub.deterministic_ok,
                window_closed=window_closed,
                dispute_upheld=dispute_upheld,
                timestamp=beat,
            )
            sub.settled = paid

        return DistillMarketResult(
            job_id=job_id,
            deterministic_ok=sub.deterministic_ok,
            window_closed=window_closed,
            dispute_upheld=dispute_upheld,
            settles=settles,
            settled=paid,
            escrow=sub.escrow,
        )
