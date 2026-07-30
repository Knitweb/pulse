"""Knitweb RTS: a minimal, honestly-scoped real-time-strategy skirmish core.

This is not a Command & Conquer/Red Alert clone. It exists to prove two concrete
Knitweb claims with a live, watchable artifact instead of an assertion:

1. **P2P works for something other than a payment or a feed sync**: independent
   OS processes exchange real-time gameplay ``Order`` s over a real TCP socket
   (:mod:`knitweb.rts.wire_sync`) and converge on an identical, deterministic
   simulation state — the classic RTS "lockstep" networking model (this is
   literally how the original Command & Conquer/Red Alert engines networked:
   sync orders, not pixels).
2. **PoUW-verified distributed compute generalizes beyond the hash stand-in**:
   :mod:`knitweb.rts.pouw_pathfind` submits real A* pathfinding jobs (not
   ``sha256(seed || i)``, see :mod:`knitweb.pouw.marketplace`) through the same
   commit/sample/verify primitives, so a remote peer's computed path is either
   confirmed by re-execution or caught and slashed if tampered.

Determinism is the whole game, as with every other Knitweb subsystem: all
positions/HP/ticks are integers, A* has a fixed tie-break order, and no float
ever touches a hashed or synced path — two peers that apply the same ordered
sequence of ``Order`` s reach byte-identical :class:`~knitweb.rts.state.GameState`
(verified via ``core.canonical`` content hashes in the test suite).
"""

from .gridmap import GridMap, astar
from .state import Faction, GameState, Order, Unit

__all__ = ["GridMap", "astar", "Faction", "GameState", "Order", "Unit"]
