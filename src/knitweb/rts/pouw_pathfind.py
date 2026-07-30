"""PoUW-verified pathfinding: the same commit/sample/verify protocol
``pouw.marketplace`` proves out, generalized to a genuinely useful compute
workload -- A* -- instead of the ``sha256(seed || i)`` stand-in.

This deliberately does NOT touch ``pouw.marketplace`` (its escrow/collateral/
Treasury-mint economics is already proven, by design, elsewhere and is owned
by other in-flight work) or the compute guardrail's job-class registry
(``knitweb_knitfield``) beyond registering one new job name. The point here
is narrower and sharper: a remote peer computes a real path a unit will
actually walk; a verifier committee re-executes a *sample* of the waypoints
against its own honest recompute and either confirms it or catches a tamper
-- exactly the DePIN claim "verified remote compute", proven with a workload
you can watch a unit walk instead of an opaque hash.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import List

from knitweb_knitfield import VERIFICATION_UNIFORM, register_job_class

from ..core import canonical
from ..pouw import challenge, verify
from ..pouw.scheduler import GpuScheduler
from .gridmap import Cell, GridMap, astar

__all__ = ["PATHFIND_JOB_CLASS", "PathfindJob", "PathfindResult", "run_pathfind_job"]

#: Same default as ``pouw.marketplace.Marketplace``'s ``max_miss``: size the
#: committee sample to catch a corrupted job with miss probability <= 1%.
_DEFAULT_MAX_MISS = Fraction(1, 100)

#: A* pathfinding is a pure, deterministic function of (grid, start, goal) --
#: byte-reproducible by any honest re-executor -- so it settles under the same
#: uniform (full re-execution) policy as "synaptic-compile", not the split
#: (non-deterministic) policy. Registering it here is Fase A's knitfield
#: promise made concrete: a real job class, not just a restored test suite.
PATHFIND_JOB_CLASS = "rts-pathfind"
register_job_class(PATHFIND_JOB_CLASS, VERIFICATION_UNIFORM)


def _path_to_blocks(path: List[Cell]) -> List[bytes]:
    """One content-addressed block per waypoint -- enough blocks for sampled
    re-execution (``pouw.sampling``) to be meaningful on any non-trivial path."""
    return [canonical.encode(list(cell)) for cell in path]


def _blocks_to_path(blocks: List[bytes]) -> List[Cell]:
    return [tuple(canonical.decode(block)) for block in blocks]


@dataclass(frozen=True)
class PathfindJob:
    """A bounded, deterministic pathfinding compute a client wants done."""

    job_id: str
    grid: GridMap
    start: Cell
    goal: Cell

    def __post_init__(self) -> None:
        if not self.job_id:
            raise ValueError("job_id must be non-empty")


@dataclass
class PathfindResult:
    """The auditable outcome of one commit -> sample -> verify round."""

    job_id: str
    confirmed: bool
    path: "List[Cell] | None"   # None when not confirmed: a caller must not act on it
    committee: List[str]
    k: int


def run_pathfind_job(
    job: PathfindJob,
    *,
    eligible_verifiers: List[str],
    worker: str,
    scheduler: GpuScheduler,
    committee_size: int = 5,
    corrupt_hypothesis: int = 1,
    tamper: bool = False,
) -> PathfindResult:
    """Compute a path under the scheduler guardrail, then verify it exactly
    like ``pouw.marketplace`` verifies its compute jobs: commit, sample, and
    -- with ``tamper=True`` -- prove a wrong result is actually caught.
    """
    honest_path = astar(job.grid, job.start, job.goal)
    if honest_path is None:
        raise ValueError(f"job {job.job_id}: no path exists from {job.start} to {job.goal}")
    honest_blocks = _path_to_blocks(honest_path)

    with scheduler.slot():
        worker_blocks = list(honest_blocks)
        if tamper:
            # An obviously-wrong waypoint, guaranteed to differ from the honest
            # block regardless of grid size/shape.
            worker_blocks[-1] = canonical.encode([job.start[0] + 999, job.start[1] + 999])

    commitment = challenge.commit(worker_blocks)
    plan = verify.plan_verification(
        commitment.root, eligible_verifiers, worker, len(honest_blocks),
        committee_size=committee_size, corrupt_hypothesis=corrupt_hypothesis,
        max_miss=_DEFAULT_MAX_MISS,
    )
    salts = [f"salt::{job.job_id}::{v}".encode() for v in plan.committee]
    verdicts = verify.run_committee(commitment, worker_blocks, honest_blocks, salts, plan.k)
    confirmed = all(v.value == "confirm" for v in verdicts)

    return PathfindResult(
        job_id=job.job_id,
        confirmed=confirmed,
        path=_blocks_to_path(worker_blocks) if confirmed else None,
        committee=plan.committee,
        k=plan.k,
    )
