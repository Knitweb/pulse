"""Real TCP lockstep order sync between independent RTS peers.

Deliberately built directly on ``p2p.wire``'s canonical-CBOR framing rather
than subclassing ``p2p.base_node.BaseNode``: BaseNode's Byzantine/reputation/
gossip/anti-entropy machinery is a large, independently-evolving surface this
module does not need in order to prove its one point -- two independent OS
processes exchanging real ``Order`` frames over a real socket, on any two
hosts that can reach each other, converging on byte-identical
:class:`~knitweb.rts.state.GameState`. Peer-reputation/banning and >2-player
gossip relay are natural BaseNode-integration follow-ups, not required here.

The wire bytes are exactly what any Knitweb node uses: a 4-byte big-endian
length prefix over deterministic canonical CBOR (``p2p.wire.write_frame`` /
``read_frame``) -- this is a genuine network protocol, not a mocked one.
"""
from __future__ import annotations

import asyncio
from typing import Sequence

from ..p2p.wire import WireError, read_frame, write_frame
from .state import Order

__all__ = ["RtsPeer"]


def _order_to_record(order: Order) -> dict:
    return {
        "tick": order.tick,
        "unit_id": order.unit_id,
        "kind": order.kind,
        "path": [list(cell) for cell in order.path],
        "target_unit": order.target_unit,
    }


def _order_from_record(record: dict) -> Order:
    return Order(
        tick=record["tick"],
        unit_id=record["unit_id"],
        kind=record["kind"],
        path=tuple(tuple(cell) for cell in record.get("path", [])),
        target_unit=record.get("target_unit"),
    )


class RtsPeer:
    """One side of a 2-peer lockstep RTS session over a real TCP connection.

    One side calls :meth:`listen`, the other :meth:`dial`. Every tick, both
    sides call :meth:`exchange_tick` with their locally-issued orders for
    that tick; it sends them, blocks until the remote side's orders for the
    *same* tick arrive, and returns the merged list ready for
    ``GameState.step()``. Because ``GameState.step`` sorts orders by
    ``unit_id`` before applying them (see ``state.py``), it does not matter
    which side's orders happen to be first in the returned list.
    """

    def __init__(self) -> None:
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._server: asyncio.base_events.Server | None = None

    @property
    def connected(self) -> bool:
        return self._writer is not None

    async def listen(self, host: str, port: int) -> tuple[str, int]:
        """Start listening and block until exactly one peer has connected.

        Returns the actually-bound ``(host, port)`` -- useful when ``port=0``
        asks the OS to pick a free port (as the test suite and demo do).
        """
        loop = asyncio.get_running_loop()
        connected: asyncio.Future[None] = loop.create_future()

        async def _on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if not connected.done():
                self._reader, self._writer = reader, writer
                connected.set_result(None)

        self._server = await asyncio.start_server(_on_client, host, port)
        bound_host, bound_port = self._server.sockets[0].getsockname()[:2]
        await connected
        return bound_host, bound_port

    async def dial(self, host: str, port: int) -> None:
        """Connect to a peer already ``listen()``-ing at ``host:port``."""
        self._reader, self._writer = await asyncio.open_connection(host, port)

    async def exchange_tick(self, tick: int, local_orders: Sequence[Order]) -> list[Order]:
        """Send this tick's local orders, receive the remote side's, return the union."""
        if self._reader is None or self._writer is None:
            raise RuntimeError("not connected: call listen() or dial() first")
        await write_frame(self._writer, {
            "tick": tick,
            "orders": [_order_to_record(order) for order in local_orders],
        })
        remote = await read_frame(self._reader)
        if remote.get("tick") != tick:
            raise WireError(f"tick mismatch: expected {tick}, got {remote.get('tick')!r}")
        remote_orders = [_order_from_record(record) for record in remote.get("orders", [])]
        return list(local_orders) + remote_orders

    async def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            await self._writer.wait_closed()
            self._writer = None
            self._reader = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
