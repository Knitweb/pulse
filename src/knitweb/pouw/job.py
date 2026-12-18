"""Proof-of-Useful-Work: the synaptic-compile job + sampled re-execution.

This is the economic heart of Fiber. A consumer wants a verified relation bundle
(OriginTrail asset → signed synaptic bytecode); a spider does the work; peers
*re-execute a sample* of the work to confirm it, then the consumer's escrowed
pulses settle to the spider.

Soundness rests on **determinism**: compiling the same OriginTrail asset always
yields byte-identical bytecode (the canonical synaptic compiler guarantees this),
so a verifier re-runs the job and checks the result digest matches — no trust in
the spider required. The heavy work (resolve + compile) stays off the ledger; only
the integer verdict (match? signature valid?) touches settlement.

Issuance note: this module settles work by **transferring** the consumer's escrow
to the worker (conservation-preserving) — it never mints. New PLS *issuance* is
handled separately by `token/mint.py` (demand-gated, bounded per Pulse epoch;
shipped in #17). Escrow settlement here is the proven subset; mint stays off this
path.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

# Phase 2: Import generic PoUW registry from knitfield (decoupled decision algorithm)
from knitweb_knitfield import (
    VERIFICATION_SPLIT,
    VERIFICATION_UNIFORM,
    JobClass,
    job_class,
    register_job_class,
    split_settles,
    verification_policy,
)

from ..core import canonical, crypto
from ..synaptic import bytecode as _bc
from ..synaptic.origintrail import resolve_asset

__all__ = [
    "SynapticCompileJob",
    "WorkProof",
    "execute",
    "verify",
    "job_record_contradicts",
    "unit_output",
    # IL-105: distill as a PoUW job class with split verification.
    "VERIFICATION_UNIFORM",
    "VERIFICATION_SPLIT",
    "STAGE_MINING",
    "STAGE_SETTLEMENT",
    "JobClass",
    "register_job_class",
    "job_class",
    "verification_policy",
    "DistillManifest",
    "bundle_cid",
    "split_settles",
    "SplitVerdict",
    # IL-108: per-class metering config for distill PoUW jobs
    "DistillJobConfig",
    "METERED_DISTILL_CONFIG",
    "UNMETERED_RECURSE_FLAG",
]


@dataclass(frozen=True)
class SynapticCompileJob:
    """A unit of useful work: compile an OriginTrail asset to signed bytecode."""

    asset: dict
    originator_pub: str   # the verified originator whose signature must appear

    @property
    def cid(self) -> str:
        """Canonical CID of the job: its resolved asset and the originator key.

        Built from the resolved asset (asset id, originator and relations: strings and
        integers only), the same input the compiler reads, so every job that verifies has
        a CID even when its raw asset carries floats.
        """
        return canonical.cid(self.to_record())

    def to_record(self) -> dict:
        """The job as its CID record: everything re-execution needs, without the raw asset."""
        asset_id, originator, relations = resolve_asset(self.asset)
        return {
            "kind": "synaptic-compile-job",
            "asset_id": asset_id,
            "originator": originator,
            "relations": [asdict(r) for r in relations],
            "originator_pub": self.originator_pub,
        }


_COMPILED: dict[str, bytes] = {}   # job CID -> compiled bundle, the last few jobs only
_COMPILED_MAX = 32


def _compile_record(job_record: dict) -> "bytes | None":
    """The bundle a synaptic-compile job record compiles to, or ``None`` if malformed."""
    try:
        if not isinstance(job_record, dict) or job_record.get("kind") != "synaptic-compile-job":
            return None
        key = canonical.cid(job_record)
        if key in _COMPILED:
            return _COMPILED[key]
        asset_id, originator = job_record["asset_id"], job_record["originator"]
        if not isinstance(asset_id, str) or not isinstance(originator, str):
            return None
        relations = [_bc.Relation(**r) for r in job_record["relations"]]
        data = _bc.compile_bundle(asset_id, originator, relations)
    except (KeyError, TypeError, ValueError):
        return None
    if len(_COMPILED) >= _COMPILED_MAX:
        _COMPILED.pop(next(iter(_COMPILED)))
    _COMPILED[key] = data
    return data


def unit_output(job_record: dict, index: int) -> "bytes | None":
    """Unit ``index`` of a synaptic-compile job: a ``UNIT_BYTES`` slice of its bundle (#448).

    Past the last unit it is empty. The bundle is compiled once per job and kept for the last
    few jobs, because this job class cannot produce one slice alone (term interning is global).
    """
    from .units import UNIT_BYTES

    data = _compile_record(job_record)
    if data is None or not isinstance(index, int) or isinstance(index, bool) or index < 0:
        return None
    return data[index * UNIT_BYTES:(index + 1) * UNIT_BYTES]


def job_record_contradicts(job_record: dict, digest: str) -> bool:
    """True iff re-executing ``job_record`` provably does *not* produce ``digest``.

    ``job_record`` is a :meth:`SynapticCompileJob.to_record`. Compilation is deterministic, so
    a bundle digest that differs from ``digest`` proves that an attestation claiming ``digest``
    for this job is false. A malformed record proves nothing and returns ``False``. This is the
    ``work_check`` of :func:`knitweb.fabric.equivocation.verify_vote_slashing` (#412).

    A ``work-unit`` record (:func:`knitweb.pouw.units.unit_record`, #448) names one unit of a
    job and ``digest`` is that unit's leaf digest. It is contradicted when re-executing only
    that unit gives other bytes or another weight.
    """
    from .units import UNIT_KIND

    if isinstance(job_record, dict) and job_record.get("kind") == UNIT_KIND:
        block = unit_output(job_record.get("job"), job_record.get("index"))
        weight = job_record.get("weight")
        if block is None or not isinstance(digest, str):
            return False
        return (len(block), crypto.sha256_hex(block)) != (weight, digest)
    data = _compile_record(job_record)
    if data is None:
        return False
    return isinstance(digest, str) and _bc.bundle_digest(data) != digest


@dataclass(frozen=True)
class WorkProof:
    """What a spider emits after doing the work."""

    bytecode: bytes
    signature: str        # originator signature over the bytecode
    digest: str           # claimed content digest of the bytecode


def execute(job: SynapticCompileJob, originator_priv: str) -> WorkProof:
    """Do the work: resolve the asset, compile to bytecode, sign, digest."""
    asset_id, originator, relations = resolve_asset(job.asset)
    data = _bc.compile_bundle(asset_id, originator, relations)
    return WorkProof(
        bytecode=data,
        signature=_bc.sign_bundle(originator_priv, data),
        digest=_bc.bundle_digest(data),
    )


def verify(job: SynapticCompileJob, proof: WorkProof) -> bool:
    """Sampled re-execution: independently redo the job and confirm the proof.

    Checks, all deterministic/boolean:
      1. the claimed digest matches the claimed bytecode,
      2. re-compiling the asset reproduces byte-identical bytecode (the work was
         done honestly — determinism makes this a real check, not a guess),
      3. the originator signature is valid over the bytecode.
    Any failure ⇒ the proof is fraudulent and must not settle (and is slashable).
    """
    if _bc.bundle_digest(proof.bytecode) != proof.digest:
        return False
    asset_id, originator, relations = resolve_asset(job.asset)
    recompiled = _bc.compile_bundle(asset_id, originator, relations)
    if recompiled != proof.bytecode:
        return False
    return _bc.verify_bundle(job.originator_pub, proof.bytecode, proof.signature)


# --------------------------------------------------------------------------- #
# IL-105 — distill as a PoUW job class with a SPLIT verification policy.       #
#                                                                             #
# The job above (``SynapticCompileJob``) is **uniformly** verified: the work  #
# is byte-reproducible, so a verifier re-executes it and checks an exact /     #
# tolerance digest (``pouw.digest.tolerance_digest`` for GPU work). That does  #
# not fit ``distill`` — model-guided distillation is NOT byte-reproducible, so #
# pretending its output is exactly re-derivable would either reward fraud or   #
# punish honest non-determinism. IL-105 registers ``distill`` as a separate    #
# job class whose reward is settled by a **split** policy: a deterministic     #
# structural re-check (IL-106) AND a challenge window that closes without an    #
# upheld dispute (IL-107 / the existing ``pouw.dispute`` window) must BOTH      #
# clear before any reward settles. The work itself is tagged ``mining``; the   #
# verdict + reward is tagged ``settlement``.                                   #
#                                                                             #
# Phase 2: JobClass, register_job_class, job_class, verification_policy, and  #
# split_settles have moved to knitweb_knitfield (decoupled decision layer).    #
# This module now focuses on Pulse-specific job types (Synaptic, Distill).     #
# The import + re-export pattern keeps all 29 call sites unchanged.            #
# --------------------------------------------------------------------------- #

#: Pipeline-stage tags (IL-105 AC4). The *work* is mining; the *verdict + reward*
#: is settlement. Plain string tags so they ride canonical CBOR unchanged.
STAGE_MINING = "mining"
STAGE_SETTLEMENT = "settlement"


# Built-in job classes: the legacy deterministic path stays UNIFORM; distill is
# the first SPLIT-verified class.
register_job_class("synaptic-compile", VERIFICATION_UNIFORM)
register_job_class("distill", VERIFICATION_SPLIT)

DISTILL_JOB_CLASS: JobClass = job_class("distill")


def bundle_cid(bytecode: bytes) -> str:
    """Content commitment for a compiled distill bundle.

    A canonical (dag-cbor sha2-256) CID over the bundle's content digest, so a
    manifest can name the exact output without carrying the raw bytecode. Pure
    str/bytes in, str CID out — no float, no wall-clock.
    """
    if not isinstance(bytecode, (bytes, bytearray)):
        raise TypeError("bytecode must be bytes")
    return canonical.cid({"kind": "distill-bundle", "digest": _bc.bundle_digest(bytes(bytecode))})


@dataclass(frozen=True)
class DistillManifest:
    """The ``distill`` job manifest (IL-105 AC2).

    Records exactly what binds a distillation job to its inputs and output:

    * ``query``         — a canonical CID *commitment* to the query (not the raw
                          query bytes: queries may carry non-canonical content, so
                          the manifest commits to a fingerprint, matching the
                          ``query_fingerprint`` convention distill already uses);
    * ``subscription``  — the subscription scope the candidates were drawn under
                          (``()`` when unscoped);
    * ``web_state_cid`` — the Web state root the retrieval/distillation ran over,
                          so re-execution (IL-106) is pinned to one graph;
    * ``bundle_cid``    — the content commitment of the distilled output bundle;
    * ``originator``    — the verified originator the bundle is attributed to.

    The manifest declares its ``job_class``/``verification``/``stage`` inline so a
    verifier reads the settlement policy off the manifest itself. ``to_record`` is
    canonical-CBOR clean (str/int/list only) and ``cid`` is its content address.
    """

    query: str
    subscription: tuple[str, ...]
    web_state_cid: str
    bundle_cid: str
    originator: str
    job_class: str = "distill"
    verification: str = VERIFICATION_SPLIT
    stage: str = STAGE_MINING

    def __post_init__(self) -> None:
        for name in ("query", "web_state_cid", "bundle_cid", "originator"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"DistillManifest.{name} must be a non-empty str")
        if not isinstance(self.subscription, tuple) or not all(
            isinstance(s, str) for s in self.subscription
        ):
            raise TypeError("subscription must be a tuple[str, ...]")
        if self.verification != VERIFICATION_SPLIT:
            raise ValueError("a distill manifest is split-verified by definition")
        if self.stage not in {STAGE_MINING, STAGE_SETTLEMENT}:
            raise ValueError(f"unknown stage {self.stage!r}")

    def to_record(self) -> dict:
        """Canonical-CBOR-friendly record (str/int/list only — no float, no None)."""
        return {
            "kind": "distill-manifest",
            "job_class": self.job_class,
            "verification": self.verification,
            "stage": self.stage,
            "query": self.query,
            "subscription": list(self.subscription),
            "web_state_cid": self.web_state_cid,
            "bundle_cid": self.bundle_cid,
            "originator": self.originator,
        }

    def cid(self) -> str:
        """Content address of this manifest."""
        return canonical.cid(self.to_record())

    @classmethod
    def from_distill(
        cls,
        candidate_set: object,
        *,
        bundle_cid: str,
        originator: str,
    ) -> "DistillManifest":
        """Derive a manifest from a ``retrieve.CandidateSet`` (duck-typed).

        Reads ``subscription``/``web_state_cid``/``query`` off the candidate set so
        ``pouw`` need not import the ``interpret`` layer. The query is committed as a
        canonical CID fingerprint rather than stored verbatim.
        """
        subscription = getattr(candidate_set, "subscription", None) or ()
        web_state_cid = getattr(candidate_set, "web_state_cid", None)
        raw_query = getattr(candidate_set, "query", None)
        if not isinstance(web_state_cid, str) or not web_state_cid:
            raise ValueError("candidate_set.web_state_cid must be a non-empty str")
        query_commitment = canonical.cid({"query": _stringify_query(raw_query)})
        return cls(
            query=query_commitment,
            subscription=tuple(subscription),
            web_state_cid=web_state_cid,
            bundle_cid=bundle_cid,
            originator=originator,
        )


def _stringify_query(query: object) -> object:
    """Canonical-safe projection of a query for fingerprinting (no float)."""
    if isinstance(query, dict):
        return {str(k): _stringify_query(v) for k, v in sorted(query.items(), key=lambda kv: str(kv[0]))}
    if isinstance(query, (list, tuple)):
        return [_stringify_query(v) for v in query]
    if isinstance(query, bool):
        return query
    if isinstance(query, int):
        return query
    if isinstance(query, float):
        # Canonical CBOR rejects floats; commit to a deterministic decimal string.
        return repr(query)
    return str(query)


@dataclass(frozen=True)
class SplitVerdict:
    """The settlement verdict for a split-verified (distill) job (IL-105 AC3/AC4).

    Bundles the three independent signals the split policy composes and the
    resulting reward eligibility. Tagged ``settlement`` — it is the verdict, not
    the mining work.
    """

    deterministic_ok: bool
    window_closed: bool
    dispute_upheld: bool
    stage: str = STAGE_SETTLEMENT

    @property
    def settles(self) -> bool:
        return split_settles(
            deterministic_ok=self.deterministic_ok,
            window_closed=self.window_closed,
            dispute_upheld=self.dispute_upheld,
        )


def split_settles(
    *, deterministic_ok: bool, window_closed: bool, dispute_upheld: bool
) -> bool:
    """Split-verification settlement policy (IL-105 AC3).

    Reward for a ``distill`` job settles **iff** all three hold:

    * ``deterministic_ok``  — the deterministic structural re-check passed
                              (IL-106: re-run retrieve + gate over the pinned
                              ``web_state_cid`` and confirm the gated structure);
    * ``window_closed``     — the challenge window has closed (IL-107 / the
                              existing ``pouw.dispute`` dispute window);
    * ``not dispute_upheld``— no dispute was upheld within that window.

    The three signals are produced elsewhere; this is the pure, side-effect-free
    composition so the policy can be tested and reasoned about independently of
    its (still-evolving) producers. Settlement is conjunctive and monotone: any
    single failing signal withholds the reward.
    """
    return bool(deterministic_ok) and bool(window_closed) and not bool(dispute_upheld)


# --------------------------------------------------------------------------- #
# IL-108 — Bounded self-reflective iteration as the metered PoUW default.     #
#                                                                               #
# A distill PoUW job that runs under the metered path MUST use mode="reflect" #
# (bounded, no sub-spawns) so step and token costs are predictable and can be  #
# settled deterministically.  mode="recurse" doubles max_iters internally and  #
# is valid for local/unmetered exploration but MUST NOT be submitted as a PoUW  #
# job — a verifier that re-executes the job would get a different budget.      #
#                                                                               #
# DistillJobConfig captures the metered defaults per job class so pouw/job.py  #
# is the single source of truth for what a metered distill job looks like.     #
# --------------------------------------------------------------------------- #

_METERED_MODE = "reflect"
_UNMETERED_MODE = "recurse"

#: Sentinel that a mode string is the local-only, unmetered recursion mode.
#: Callers MUST NOT submit a PoUW job with this mode.
UNMETERED_RECURSE_FLAG: str = _UNMETERED_MODE


@dataclass(frozen=True)
class DistillJobConfig:
    """Metering configuration for a distill PoUW job (IL-108 AC1+AC2).

    ``mode``        — ``"reflect"`` for metered PoUW (default); ``"recurse"``
                      is local/unmetered only and must not be submitted.
    ``max_iters``   — hard step budget; the distill loop returns early with
                      ``budget_exhausted=True`` when candidates exceed this.
    ``max_tokens``  — advisory token budget passed to ``distill()``; exceeding
                      it ends the run deterministically with best-so-far.
    ``metered``     — True iff this config is valid for PoUW submission.
    """

    mode: str = _METERED_MODE
    max_iters: int = 8
    max_tokens: int = 2048
    metered: bool = True

    def __post_init__(self) -> None:
        if self.mode not in {"reflect", "recurse"}:
            raise ValueError(f"mode must be 'reflect' or 'recurse' (got {self.mode!r})")
        if not isinstance(self.max_iters, int) or self.max_iters < 1:
            raise ValueError("max_iters must be a positive int")
        if not isinstance(self.max_tokens, int) or self.max_tokens < 1:
            raise ValueError("max_tokens must be a positive int")
        if self.mode == _UNMETERED_MODE and self.metered:
            raise ValueError(
                "mode='recurse' is unmetered/local-only; set metered=False explicitly"
            )

    @property
    def is_metered(self) -> bool:
        return self.metered and self.mode == _METERED_MODE


#: The canonical metered config for a distill PoUW job (IL-108 AC1).
#: This is what a spider MUST use when submitting work to the network.
METERED_DISTILL_CONFIG: DistillJobConfig = DistillJobConfig(
    mode="reflect",
    max_iters=8,
    max_tokens=2048,
    metered=True,
)
