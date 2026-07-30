"""A minimal ASCII board renderer -- no graphics dependency, on purpose.

Knitweb's other subsystems stay zero/small-dependency; this demo needs to be
*watchable* (two terminals side by side, visibly converging), not pretty. One
character per faction, HP shown alongside, obstacles as ``#``.
"""
from __future__ import annotations

from .gridmap import GridMap
from .state import GameState

__all__ = ["render_ascii"]


def render_ascii(grid: GridMap, state: GameState) -> str:
    by_position: dict[tuple[int, int], str] = {}
    for unit in state.units.values():
        by_position[unit.position] = unit.faction[0].upper()

    lines = [f"tick={state.tick}  hash={state.content_hash()[:16]}..."]
    for y in range(grid.height):
        row_chars = []
        for x in range(grid.width):
            if (x, y) in grid.obstacles:
                row_chars.append("#")
            else:
                row_chars.append(by_position.get((x, y), "."))
        lines.append("".join(row_chars))
    for unit in sorted(state.units.values(), key=lambda u: u.unit_id):
        lines.append(f"  {unit.unit_id:<10} {unit.faction:<6} hp={unit.hp:>3}/{unit.max_hp} pos={unit.position}")
    return "\n".join(lines)
