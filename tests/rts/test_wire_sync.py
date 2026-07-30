import asyncio

import pytest

from knitweb.p2p.wire import WireError
from knitweb.rts.state import GameState, Order, Unit
from knitweb.rts.wire_sync import RtsPeer


def run(coro):
    return asyncio.run(coro)


def _skirmish() -> GameState:
    units = {
        "red-1": Unit(unit_id="red-1", faction="red", hp=10, max_hp=10, position=(0, 0)),
        "blue-1": Unit(unit_id="blue-1", faction="blue", hp=10, max_hp=10, position=(4, 0)),
    }
    return GameState(tick=0, units=units)


async def _connect_pair() -> tuple[RtsPeer, RtsPeer]:
    """Start a host peer listening on an OS-assigned port and a join peer
    dialing it, over a real localhost TCP socket."""
    host_peer = RtsPeer()
    join_peer = RtsPeer()
    listen_task = asyncio.ensure_future(host_peer.listen("127.0.0.1", 0))
    while host_peer._server is None:
        await asyncio.sleep(0)
    _, port = host_peer._server.sockets[0].getsockname()[:2]
    await join_peer.dial("127.0.0.1", port)
    await listen_task
    return host_peer, join_peer


@pytest.mark.interop
def test_two_real_tcp_peers_exchange_orders_and_converge():
    """Two independent RtsPeer instances, on a real localhost TCP socket (not
    an in-process mock), each locally simulate a few ticks and must reach a
    byte-identical GameState -- the core "P2P actually works" claim."""

    async def scenario():
        host_peer, join_peer = await _connect_pair()
        host_state = _skirmish()
        join_state = _skirmish()

        # Tick 0: red-1 issued host-side, blue-1 issued join-side -- delivered
        # to each side in a DIFFERENT local-first order deliberately, to prove
        # convergence does not depend on which side's order came first.
        host_local = [Order(tick=0, unit_id="red-1", kind="move", path=((1, 0), (2, 0)))]
        join_local = [Order(tick=0, unit_id="blue-1", kind="move", path=((3, 0), (2, 0)))]

        host_orders, join_orders = await asyncio.gather(
            host_peer.exchange_tick(0, host_local),
            join_peer.exchange_tick(0, join_local),
        )
        host_state = host_state.step(host_orders)
        join_state = join_state.step(join_orders)

        for tick in (1, 2):
            merged = await asyncio.gather(
                host_peer.exchange_tick(tick, []), join_peer.exchange_tick(tick, []),
            )
            host_state = host_state.step(merged[0])
            join_state = join_state.step(merged[1])

        await host_peer.close()
        await join_peer.close()
        return host_state, join_state

    host_state, join_state = run(scenario())
    assert host_state.content_hash() == join_state.content_hash()
    assert host_state.units["red-1"].position == (2, 0)
    assert host_state.units["blue-1"].position == (2, 0)


@pytest.mark.interop
def test_exchange_tick_before_connecting_raises():
    async def scenario():
        peer = RtsPeer()
        with pytest.raises(RuntimeError, match="not connected"):
            await peer.exchange_tick(0, [])

    run(scenario())


@pytest.mark.interop
def test_tick_mismatch_is_rejected():
    async def scenario():
        host_peer, join_peer = await _connect_pair()
        with pytest.raises(WireError, match="tick mismatch"):
            await asyncio.gather(
                host_peer.exchange_tick(0, []),
                join_peer.exchange_tick(1, []),
            )
        await host_peer.close()
        await join_peer.close()

    run(scenario())
