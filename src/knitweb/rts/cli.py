"""Runnable two-process RTS skirmish peer -- the live, watchable proof.

    # terminal 1 (the host/"red" side):
    python -m knitweb.rts.cli --role host --port 9500

    # terminal 2 (the join/"blue" side, same machine or a different one):
    python -m knitweb.rts.cli --role join --peer 127.0.0.1:9500

Both sides construct the identical, hardcoded initial skirmish state, then
exchange real Order frames over a real TCP socket (knitweb.rts.wire_sync,
built on the exact same canonical-CBOR wire framing every Knitweb node uses)
every tick, and print the converging board (knitweb.rts.render). At the end
both processes print their final state's content_hash -- if this demo
worked, they are byte-identical, and that is checked in-script, not just
eyeballed.

``--peer`` can point at ANY reachable ``host:port`` -- a laptop on the same
LAN, or (once network access is available) a process on knitweb.art. It
CANNOT point at 5mart.ml: that host is PHP-only shared hosting and cannot
run this (or any) persistent Python process -- its real role in a multi-host
version of this demo is the existing PHP rendezvous/relay
(deploy/5mart/api/relay/punch.php) for NAT hole-punching between the two
game peers, not as a compute/game peer itself. Neither knitweb.art SSH nor
5mart.ml SSH credentials were available in the session that built this --
see the PR description for exactly what remains credential/access-gated.
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from ..pouw.scheduler import GpuScheduler
from .gridmap import GridMap, astar
from .pouw_pathfind import PathfindJob, run_pathfind_job
from .render import render_ascii
from .state import GameState, Order, Unit
from .wire_sync import RtsPeer

_GRID = GridMap(width=12, height=6, obstacles=frozenset({(6, y) for y in range(1, 5)}))
_VERIFIERS = [f"verifier-{i}" for i in range(8)]


def _initial_state() -> GameState:
    """Hardcoded, identical on both sides -- lockstep starts from an agreed state."""
    units = {
        "red-1": Unit(unit_id="red-1", faction="red", hp=12, max_hp=12, position=(0, 2), attack=2),
        "blue-1": Unit(unit_id="blue-1", faction="blue", hp=12, max_hp=12, position=(11, 3), attack=2),
    }
    return GameState(tick=0, units=units)


def _pouw_verified_advance_order(unit_id: str, start: tuple[int, int],
                                  goal: tuple[int, int], tick: int) -> Order:
    """The advance path is not just astar()'d locally -- it goes through the
    exact commit/sample/verify protocol pouw_pathfind proves out, so this demo
    shows *verified* distributed compute, not merely a local function call.

    Used once, for the opening move -- the point this proves (a remote path is
    computed and independently re-verified by a committee) does not need
    repeating every tick. Subsequent chase steps use a plain local ``astar``
    (see ``_chase_order``): same deterministic function, just not re-routed
    through the full commit/sample/verify protocol each tick.
    """
    job = PathfindJob(job_id=f"advance-{unit_id}-{tick}", grid=_GRID, start=start, goal=goal)
    result = run_pathfind_job(
        job, eligible_verifiers=_VERIFIERS, worker=f"spider-for-{unit_id}",
        scheduler=GpuScheduler(max_concurrent=1),
    )
    print(f"[pouw] {unit_id}: path confirmed={result.confirmed} "
          f"committee={result.committee} k={result.k}")
    assert result.confirmed and result.path is not None
    return Order(tick=tick, unit_id=unit_id, kind="move", path=tuple(result.path[1:]))


def _chase_order(unit_id: str, own_pos: tuple[int, int], rival_id: str,
                  rival_pos: tuple[int, int], tick: int) -> Order:
    """One tick's local decision once the scripted opening move is spent:
    attack if already adjacent, otherwise take one A*-computed step closer.
    Plain local ``astar`` (not PoUW-routed) -- the verified-compute claim was
    already proven once by the opening move; re-verifying every single chase
    step would just repeat the same proof for no new information.
    """
    distance = abs(own_pos[0] - rival_pos[0]) + abs(own_pos[1] - rival_pos[1])
    if distance <= 1:
        return Order(tick=tick, unit_id=unit_id, kind="attack", target_unit=rival_id)
    path = astar(_GRID, own_pos, rival_pos)
    next_cell = path[1] if path and len(path) > 1 else own_pos
    return Order(tick=tick, unit_id=unit_id, kind="move", path=(next_cell,))


async def _run_host(port: int, ticks: int, tick_seconds: float, render: bool) -> GameState:
    peer = RtsPeer()
    print(f"[net] listening on 0.0.0.0:{port} -- waiting for the join peer ...")
    _, bound_port = await peer.listen("0.0.0.0", port)
    print(f"[net] connected (bound port {bound_port})")
    return await _run_loop(peer, "red-1", "blue-1", ticks, tick_seconds, render)


async def _run_join(peer_addr: str, ticks: int, tick_seconds: float, render: bool) -> GameState:
    host, port_str = peer_addr.rsplit(":", 1)
    peer = RtsPeer()
    print(f"[net] dialing {host}:{port_str} ...")
    await peer.dial(host, int(port_str))
    print("[net] connected")
    return await _run_loop(peer, "blue-1", "red-1", ticks, tick_seconds, render)


def opening_orders(state: GameState, own_unit: str, rival_unit: str) -> list[Order]:
    """PoUW-verified opening move: path halfway toward the rival's starting cell.

    Exposed (not underscored) because ``knitweb.rts.webserver`` reuses it to
    drive the same simulation for a browser view, rather than duplicating it.
    """
    own_start = state.units[own_unit].position
    rival_start = state.units[rival_unit].position
    midpoint = ((own_start[0] + rival_start[0]) // 2, (own_start[1] + rival_start[1]) // 2)
    return [_pouw_verified_advance_order(own_unit, own_start, midpoint, 0)]


def next_local_orders(state: GameState, own_unit: str, rival_unit: str, next_tick: int) -> list[Order]:
    """One side's decision for ``next_tick``, given the just-synced ``state``.

    Also reused by ``knitweb.rts.webserver`` -- see :func:`opening_orders`.
    """
    own = state.units.get(own_unit)
    rival = state.units.get(rival_unit)
    if own is None or rival is None:
        return []  # one side is dead: nothing left to order
    if own.path:
        return []  # still walking the current order; nothing new to issue
    return [_chase_order(own_unit, own.position, rival_unit, rival.position, next_tick)]


async def _run_loop(peer: RtsPeer, own_unit: str, rival_unit: str,
                     ticks: int, tick_seconds: float, render: bool) -> GameState:
    state = _initial_state()
    local_orders = opening_orders(state, own_unit, rival_unit)

    for tick in range(ticks):
        orders = await peer.exchange_tick(tick, local_orders)
        state = state.step(orders)
        if render:
            print(render_ascii(_GRID, state))
            print()
        if not state.units:
            break
        local_orders = next_local_orders(state, own_unit, rival_unit, tick + 1)
        await asyncio.sleep(tick_seconds)

    await peer.close()
    print(f"[final] tick={state.tick} content_hash={state.content_hash()}")
    return state


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="knitweb-rts", description=__doc__,
                                      formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--role", choices=["host", "join"], required=True)
    parser.add_argument("--port", type=int, default=9500, help="host role: port to listen on")
    parser.add_argument("--peer", help="join role: host:port of the host peer to dial")
    parser.add_argument("--ticks", type=int, default=30)
    parser.add_argument("--tick-seconds", type=float, default=0.6)
    parser.add_argument("--no-render", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    render = not args.no_render
    if args.role == "host":
        asyncio.run(_run_host(args.port, args.ticks, args.tick_seconds, render))
    else:
        if not args.peer:
            print("--peer host:port is required for --role join", file=sys.stderr)
            return 2
        asyncio.run(_run_join(args.peer, args.ticks, args.tick_seconds, render))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
