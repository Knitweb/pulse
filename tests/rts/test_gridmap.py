from knitweb.rts.gridmap import GridMap, astar


def test_straight_line_path_on_empty_grid():
    grid = GridMap(width=5, height=1)
    path = astar(grid, (0, 0), (4, 0))
    assert path == [(0, 0), (1, 0), (2, 0), (3, 0), (4, 0)]


def test_path_routes_around_a_wall():
    # A 1-cell-wide wall blocking the direct row, with a gap at y=2.
    obstacles = frozenset({(2, 0), (2, 1), (2, 3), (2, 4)})
    grid = GridMap(width=5, height=5, obstacles=obstacles)
    path = astar(grid, (0, 2), (4, 2))
    assert path is not None
    assert path[0] == (0, 2)
    assert path[-1] == (4, 2)
    assert all(grid.is_free(cell) for cell in path)
    # Consecutive waypoints must be orthogonally adjacent (no diagonal jumps).
    for a, b in zip(path, path[1:]):
        assert abs(a[0] - b[0]) + abs(a[1] - b[1]) == 1


def test_unreachable_goal_returns_none():
    # Fully wall off the goal cell.
    obstacles = frozenset({(1, 0), (0, 1), (1, 1)})
    grid = GridMap(width=2, height=2, obstacles=obstacles)
    assert astar(grid, (0, 0), (1, 1)) is None


def test_start_equals_goal():
    grid = GridMap(width=3, height=3)
    assert astar(grid, (1, 1), (1, 1)) == [(1, 1)]


def test_start_or_goal_blocked_returns_none():
    grid = GridMap(width=3, height=3, obstacles=frozenset({(1, 1)}))
    assert astar(grid, (1, 1), (0, 0)) is None
    assert astar(grid, (0, 0), (1, 1)) is None


def test_deterministic_across_repeated_calls():
    """The core claim pouw_pathfind's re-execution verification relies on."""
    obstacles = frozenset({(x, 3) for x in range(7)} - {(3, 3)})
    grid = GridMap(width=10, height=6, obstacles=obstacles)
    paths = [astar(grid, (0, 0), (9, 5)) for _ in range(20)]
    assert all(path == paths[0] for path in paths)
    assert paths[0] is not None
