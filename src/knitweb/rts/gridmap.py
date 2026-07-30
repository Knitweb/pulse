"""A deterministic integer grid + A* pathfinder.

This is the "real compute" behind :mod:`knitweb.rts.pouw_pathfind`: unlike
``pouw.marketplace``'s ``sha256(seed || i)`` stand-in, A* here is a genuine,
useful computation (the path a unit will actually walk), while still being a
pure, deterministic function of its inputs — the property PoUW re-execution
verification depends on.

Determinism requires a fixed tie-break: Python's ``heapq`` only orders by the
tuple it is given, so two nodes with equal ``f`` score would otherwise break
ties by insertion order alone (already deterministic per-process, but easy to
get wrong under refactors). We make the tie-break explicit — a monotonically
increasing counter — and iterate neighbors in one fixed compass order, so
``astar`` returns byte-identical output for byte-identical input on any
machine, any Python version, forever.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field

Cell = tuple[int, int]

__all__ = ["GridMap", "astar"]

#: Fixed neighbor visit order (N, E, S, W) — never reordered, so equal-cost
#: paths always resolve to the same one.
_NEIGHBOR_DELTAS: tuple[Cell, ...] = ((0, -1), (1, 0), (0, 1), (-1, 0))


@dataclass(frozen=True)
class GridMap:
    """An integer width x height grid with a fixed set of blocked cells."""

    width: int
    height: int
    obstacles: frozenset[Cell] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not isinstance(self.width, int) or not isinstance(self.height, int):
            raise TypeError("width/height must be int")
        if self.width < 1 or self.height < 1:
            raise ValueError("width/height must be >= 1")

    def in_bounds(self, cell: Cell) -> bool:
        x, y = cell
        return 0 <= x < self.width and 0 <= y < self.height

    def is_free(self, cell: Cell) -> bool:
        return self.in_bounds(cell) and cell not in self.obstacles

    def neighbors(self, cell: Cell) -> list[Cell]:
        x, y = cell
        return [(x + dx, y + dy) for dx, dy in _NEIGHBOR_DELTAS if self.is_free((x + dx, y + dy))]


def _manhattan(a: Cell, b: Cell) -> int:
    return abs(a[0] - b[0]) + abs(a[1] - b[1])


def astar(grid: GridMap, start: Cell, goal: Cell) -> list[Cell] | None:
    """Return the shortest path ``start -> goal`` inclusive, or ``None`` if unreachable.

    Deterministic: same ``(grid, start, goal)`` always yields the same path,
    on any machine — this is the property PoUW verification re-executes and
    checks byte-for-byte in :mod:`knitweb.rts.pouw_pathfind`.
    """
    if not grid.is_free(start) or not grid.is_free(goal):
        return None
    if start == goal:
        return [start]

    counter = 0  # explicit tie-break so heap order never depends on anything but this
    open_heap: list[tuple[int, int, Cell]] = [(_manhattan(start, goal), counter, start)]
    came_from: dict[Cell, Cell] = {}
    g_score: dict[Cell, int] = {start: 0}
    closed: set[Cell] = set()

    while open_heap:
        _, _, current = heapq.heappop(open_heap)
        if current in closed:
            continue
        if current == goal:
            path = [current]
            while current in came_from:
                current = came_from[current]
                path.append(current)
            path.reverse()
            return path
        closed.add(current)

        for neighbor in grid.neighbors(current):
            if neighbor in closed:
                continue
            tentative_g = g_score[current] + 1
            if tentative_g < g_score.get(neighbor, tentative_g + 1):
                came_from[neighbor] = current
                g_score[neighbor] = tentative_g
                counter += 1
                f_score = tentative_g + _manhattan(neighbor, goal)
                heapq.heappush(open_heap, (f_score, counter, neighbor))

    return None
