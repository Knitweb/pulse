"""Outbound dial deadlines and silent-peer backoff (#405).

``TcpTransport.dial`` gives up on a connect after ``connect_timeout_s`` and on the
request/reply exchange after ``request_timeout_s``, raising :class:`TimeoutError`. A
:class:`FabricNode` then skips that peer for a growing backoff, so reconcile and weave
pass over a silent peer instead of stalling, and reconcile reaches the other peers at
once. The silent peer here accepts connections and never answers: a blackholed route
or a hung process, which a refused connection does not model.
"""

import asyncio
import time

import pytest

from knitweb.fabric.node import PEER_BACKOFF_MIN_S, FabricNode
from knitweb.p2p.transport import (
    DEFAULT_CONNECT_TIMEOUT_S,
    DEFAULT_REQUEST_TIMEOUT_S,
    PeerAddress,
    TcpTransport,
)


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=30))


class SilentPeer:
    """Accepts connections, reads whatever arrives, never replies."""

    def __init__(self) -> None:
        self.closed = 0
        self._server = None

    async def start(self) -> PeerAddress:
        async def hold(reader, writer):
            try:
                while await reader.read(65536):
                    pass
            except OSError:
                pass
            self.closed += 1  # the dialer gave up and dropped the connection
            writer.close()

        self._server = await asyncio.start_server(hold, "127.0.0.1", 0)
        return PeerAddress("127.0.0.1", self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        self._server.close()


def _fabric(deadline: int = 1) -> FabricNode:
    return FabricNode(
        transport=TcpTransport(connect_timeout_s=deadline, request_timeout_s=deadline),
        diffuse_max_ms=0,
    )


def _note(i: int, author: str) -> dict:
    return {"kind": "knowledge", "title": f"k{i}", "body": str(i), "author": author}


def test_defaults_and_validation():
    t = TcpTransport()
    assert (t.connect_timeout_s, t.request_timeout_s) == (
        DEFAULT_CONNECT_TIMEOUT_S, DEFAULT_REQUEST_TIMEOUT_S)
    assert TcpTransport(connect_timeout_s=2, request_timeout_s=60).request_timeout_s == 60
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            TcpTransport(connect_timeout_s=bad)
        with pytest.raises(ValueError):
            TcpTransport(request_timeout_s=bad)


@pytest.mark.interop
def test_dial_to_a_silent_peer_times_out_and_drops_the_connection():
    async def scenario():
        silent = SilentPeer()
        peer = await silent.start()
        try:
            start = time.monotonic()
            with pytest.raises(TimeoutError, match="no reply"):
                await TcpTransport(request_timeout_s=1).dial(peer, {"kind": "ping"})
            assert 0.9 < time.monotonic() - start < 3
            for _ in range(100):
                if silent.closed:
                    break
                await asyncio.sleep(0.01)
            assert silent.closed == 1
        finally:
            await silent.stop()

    run(scenario())


@pytest.mark.interop
def test_connect_deadline(monkeypatch):
    async def never_connects(*args, **kwargs):
        await asyncio.sleep(3600)

    monkeypatch.setattr(asyncio, "open_connection", never_connects)

    async def scenario():
        start = time.monotonic()
        with pytest.raises(TimeoutError, match="connect"):
            await TcpTransport(connect_timeout_s=1).dial(PeerAddress("127.0.0.1", 9), {})
        assert time.monotonic() - start < 3

    run(scenario())


@pytest.mark.interop
def test_reconcile_reaches_the_healthy_peer_and_backs_off_the_silent_one():
    async def scenario():
        silent = SilentPeer()
        quiet = await silent.start()
        a, b = _fabric(), _fabric()
        await a.start()
        await b.start()
        try:
            cids = {await a.weave(_note(i, a.pub)) for i in range(5)}
            clock = [1000]
            b._peer_clock = lambda: clock[0]

            # The silent peer comes first; the healthy one is still reconciled.
            start = time.monotonic()
            assert await b.reconcile_tick([quiet, a.address]) == 5
            assert time.monotonic() - start < 3
            assert cids <= set(b._held_cids())
            assert b._peer_backoff[quiet.uri()] == (1, 1000 + PEER_BACKOFF_MIN_S)

            # Backed off: the next tick does not dial it at all.
            await a.weave(_note(5, a.pub))
            start = time.monotonic()
            assert await b.reconcile_tick([quiet, a.address]) == 1
            assert time.monotonic() - start < 0.5
            assert b.metrics.get("dials_skipped") >= 1

            # Once the backoff ends it is probed again; another timeout doubles it.
            clock[0] += PEER_BACKOFF_MIN_S
            await b.reconcile_tick([quiet, a.address])
            assert b._peer_backoff[quiet.uri()] == (2, clock[0] + 2 * PEER_BACKOFF_MIN_S)

            # An answered request clears a peer's backoff.
            b._peer_backoff[a.address.uri()] = (3, 0)
            await b.reconcile_tick([a.address])
            assert a.address.uri() not in b._peer_backoff
        finally:
            await a.stop()
            await b.stop()
            await silent.stop()

    run(scenario())


@pytest.mark.interop
def test_weave_does_not_stall_on_a_silent_peer():
    async def scenario():
        silent = SilentPeer()
        quiet = await silent.start()
        a, b = _fabric(), _fabric()
        await a.start()
        await b.start()
        try:
            a.add_peer("silent", quiet)
            a.add_peer("b", b.address)
            for i in range(3):
                start = time.monotonic()
                cid = await a.weave(_note(i, a.pub))
                # At most one dial deadline (the first weave finds the silent peer).
                assert time.monotonic() - start < (2.5 if i == 0 else 0.5)
                assert cid in b._held_cids()
        finally:
            await a.stop()
            await b.stop()
            await silent.stop()

    run(scenario())
