from knitweb.pouw.scheduler import GpuScheduler
from knitweb.rts.gridmap import GridMap
from knitweb.rts.pouw_pathfind import PathfindJob, run_pathfind_job

_VERIFIERS = [f"verifier-{i}" for i in range(8)]


def _job(job_id: str = "job-1") -> PathfindJob:
    grid = GridMap(width=10, height=1)  # a 10-cell straight line: 10 waypoints
    return PathfindJob(job_id=job_id, grid=grid, start=(0, 0), goal=(9, 0))


def test_honest_path_is_confirmed_and_returned():
    scheduler = GpuScheduler(max_concurrent=1)
    result = run_pathfind_job(
        _job(), eligible_verifiers=_VERIFIERS, worker="spider-1", scheduler=scheduler,
    )
    assert result.confirmed is True
    assert result.path == [(x, 0) for x in range(10)]
    assert result.k > 0
    assert "spider-1" not in result.committee  # worker excluded from its own jury


def test_tampered_path_is_caught_not_confirmed():
    scheduler = GpuScheduler(max_concurrent=1)
    result = run_pathfind_job(
        _job(), eligible_verifiers=_VERIFIERS, worker="spider-1", scheduler=scheduler,
        tamper=True,
    )
    assert result.confirmed is False
    assert result.path is None  # a caller must never act on an unconfirmed path


def test_job_id_must_be_non_empty():
    import pytest

    with pytest.raises(ValueError, match="job_id must be non-empty"):
        PathfindJob(job_id="", grid=GridMap(width=2, height=2), start=(0, 0), goal=(1, 1))


def test_unreachable_goal_raises():
    import pytest

    grid = GridMap(width=2, height=2, obstacles=frozenset({(1, 0), (0, 1), (1, 1)}))
    job = PathfindJob(job_id="unreachable", grid=grid, start=(0, 0), goal=(1, 1))
    scheduler = GpuScheduler(max_concurrent=1)
    with pytest.raises(ValueError, match="no path exists"):
        run_pathfind_job(job, eligible_verifiers=_VERIFIERS, worker="spider-1", scheduler=scheduler)


def test_deterministic_re_execution_matches_across_two_independent_runs():
    """The property PoUW settlement rests on: an honest re-executor gets the
    byte-identical path, so the same job run twice confirms identically."""
    scheduler = GpuScheduler(max_concurrent=1)
    first = run_pathfind_job(_job("job-a"), eligible_verifiers=_VERIFIERS, worker="spider-1", scheduler=scheduler)
    second = run_pathfind_job(_job("job-a"), eligible_verifiers=_VERIFIERS, worker="spider-1", scheduler=scheduler)
    assert first.path == second.path
    assert first.confirmed and second.confirmed
