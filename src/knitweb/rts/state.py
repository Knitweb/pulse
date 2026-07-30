"""A deterministic, lockstep-friendly skirmish simulation.

Two peers that see the same set of :class:`Order` s for a tick — in ANY
arrival order, since real network delivery order is not guaranteed — must
reach byte-identical :class:`GameState`. That is the one property this module
exists to guarantee, because it is exactly what :mod:`knitweb.rts.wire_sync`'s
lockstep networking depends on: peers do not sync pixels, they sync orders,
and each side replays them locally (the same model Command & Conquer /
Red Alert used for 90s-modem-friendly netcode).

Everything here is integers only — positions, HP, ticks — per Knitweb's
project-wide "no float on a canonical/hashed path" rule; :meth:`GameState.content_hash`
is a real CIDv1 over the full simulation state, so two peers (or a test) can
detect desync with a single hash comparison instead of comparing every field.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable

from ..core import canonical
from .gridmap import Cell

__all__ = ["Faction", "Unit", "Order", "GameState"]

Faction = str


@dataclass(frozen=True)
class Unit:
    """One controllable unit. Frozen: orders/ticks always produce a *new* Unit."""

    unit_id: str
    faction: Faction
    hp: int
    max_hp: int
    position: Cell
    attack: int = 1
    attack_range: int = 1
    path: tuple[Cell, ...] = ()          # remaining waypoints of an in-progress move
    target_unit: str | None = None       # unit_id currently being attacked

    def __post_init__(self) -> None:
        if not self.unit_id or not self.faction:
            raise ValueError("unit_id and faction must be non-empty")
        for name in ("hp", "max_hp", "attack", "attack_range"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be int")
        if self.hp > self.max_hp:
            raise ValueError("hp cannot exceed max_hp")

    @property
    def alive(self) -> bool:
        return self.hp > 0


@dataclass(frozen=True)
class Order:
    """A player decision that takes effect on a specific ``tick``.

    ``path`` for a ``"move"`` order is a precomputed waypoint sequence (see
    :func:`knitweb.rts.gridmap.astar`, either resolved locally or through the
    PoUW-verified flow in :mod:`knitweb.rts.pouw_pathfind`) — ``GameState``
    itself never pathfinds, it only walks an already-resolved path one cell
    per tick. This keeps "decide/compute a path" and "apply a decision to the
    simulation" independently testable.
    """

    tick: int
    unit_id: str
    kind: str  # "move" | "attack" | "stop"
    path: tuple[Cell, ...] = ()
    target_unit: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in {"move", "attack", "stop"}:
            raise ValueError(f"unknown order kind {self.kind!r}")
        if self.kind == "move" and not self.path:
            raise ValueError("a move order needs a non-empty path")
        if self.kind == "attack" and not self.target_unit:
            raise ValueError("an attack order needs a target_unit")

    def identity(self) -> dict:
        return {"tick": self.tick, "unit_id": self.unit_id, "kind": self.kind,
                "path": list(self.path), "target_unit": self.target_unit}


@dataclass(frozen=True)
class GameState:
    """The full, content-addressable simulation state at one tick."""

    tick: int
    units: dict[str, Unit] = field(default_factory=dict)

    def content_hash(self) -> str:
        """A CIDv1 over the full state — two peers compare this, not every field."""
        snapshot = {
            "tick": self.tick,
            "units": {
                unit_id: {
                    "faction": unit.faction, "hp": unit.hp, "max_hp": unit.max_hp,
                    "position": list(unit.position), "attack": unit.attack,
                    "attack_range": unit.attack_range, "path": [list(c) for c in unit.path],
                    "target_unit": unit.target_unit,
                }
                for unit_id, unit in sorted(self.units.items())
            },
        }
        return canonical.cid(snapshot)

    def step(self, orders: Iterable[Order]) -> "GameState":
        """Apply this tick's orders (any input order) and advance one tick.

        Orders are sorted by ``unit_id`` before being applied so delivery
        order over the network can never change the outcome. Orders for a
        tick other than ``self.tick`` are rejected — the caller (lockstep
        sync) is responsible for only calling ``step`` once all of a tick's
        orders are collected.
        """
        units = dict(self.units)
        for order in sorted(orders, key=lambda o: o.unit_id):
            if order.tick != self.tick:
                raise ValueError(f"order for tick {order.tick} applied at tick {self.tick}")
            unit = units.get(order.unit_id)
            if unit is None or not unit.alive:
                continue
            if order.kind == "move":
                units[order.unit_id] = replace(unit, path=order.path, target_unit=None)
            elif order.kind == "attack":
                units[order.unit_id] = replace(unit, target_unit=order.target_unit, path=())
            elif order.kind == "stop":
                units[order.unit_id] = replace(unit, path=(), target_unit=None)

        # Advance every unit by one tick, in a fixed (sorted) order. Two units
        # attacking each other in the same tick resolve in unit_id order, not
        # truly simultaneously — deterministic and reproducible, which is the
        # property this module guarantees; it is a gameplay-balance choice,
        # not a correctness bug.
        for unit_id in sorted(units):
            unit = units[unit_id]
            if not unit.alive:
                continue
            if unit.path:
                units[unit_id] = replace(unit, position=unit.path[0], path=unit.path[1:])
            elif unit.target_unit is not None:
                target = units.get(unit.target_unit)
                if target is None or not target.alive:
                    units[unit_id] = replace(unit, target_unit=None)
                    continue
                distance = abs(unit.position[0] - target.position[0]) + abs(unit.position[1] - target.position[1])
                if distance <= unit.attack_range:
                    units[target.unit_id] = replace(target, hp=max(0, target.hp - unit.attack))

        units = {unit_id: unit for unit_id, unit in units.items() if unit.alive}
        return GameState(tick=self.tick + 1, units=units)
