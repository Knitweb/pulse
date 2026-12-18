"""RelayPool: fanout, failover on error or timeout, backoff, de-duplication (#275).

Every relay here is an in-process stub with the ``api/relay`` mailbox contract,
keyed by base URL. No test reaches a live relay. A stub relay is ``up``,
``down`` (every call fails, like a relay whose database login fails and that
answers 500), ``hung`` (accepts frames, delivers nothing), ``oneway``
(delivers requests to the server mailbox ``srv``, refuses every other send,
so replies are lost) or ``late`` (delivers each frame only after 50 ms).
"""

from __future__ import annotations

import asyncio
import base64

import pytest

from knitweb.p2p import relay as relay_mod
from knitweb.p2p.relay import (
    _BACKOFF_S,
    DEFAULT_FANOUT,
    HttpPoster,
    RelayError,
    RelayPool,
    RelayTransport,
)
from knitweb.p2p.transport import PeerAddress
from knitweb.p2p.wire import write_frame_bytes

pytestmark = pytest.mark.property


@pytest.fixture(autouse=True)
def _fast_polling(monkeypatch):
    monkeypatch.setattr(relay_mod, "_POLL_INTERVAL_S", 0.01)


class StubRelays(HttpPoster):
    """In-process mailbox relays keyed by base URL."""

    def __init__(self, **modes: str) -> None:
        super().__init__()
        self.modes = {f"http://{host}": mode for host, mode in modes.items()}
        self.boxes: dict[tuple[str, str], list[dict]] = {}
        self.sends: list[tuple[str, str]] = []  # (relay, mailbox) of every accepted send

    async def post(self, url: str, payload: dict) -> dict:
        base, _, endpoint = url.partition("/api/relay/")
        mode = self.modes.get(base, "up")
        if mode == "down":
            raise RelayError(f"relay POST {url} failed: HTTP Error 500")
        key = (base, payload["mailbox"])
        now = asyncio.get_running_loop().time()
        if endpoint == "send":
            if mode == "oneway" and payload["mailbox"] != "srv":
                raise RelayError(f"relay POST {url} failed: HTTP Error 429")
            self.sends.append(key)
            if mode != "hung":
                due = now + (0.05 if mode == "late" else 0)
                self.boxes.setdefault(key, []).append(
                    {"rid": payload.get("rid"), "frame": payload["frame"], "due": due}
                )
            return {"ok": True}
        if endpoint == "fetch":
            queued = self.boxes.get(key, [])
            ready = [m for m in queued if m["due"] <= now]
            self.boxes[key] = [m for m in queued if m["due"] > now]
            return {"messages": ready}
        raise AssertionError(f"unexpected relay url {url}")


class Clock:
    def __init__(self) -> None:
        self.now = 1000

    def __call__(self) -> int:
        return self.now


def _pool(stub, hosts, *, mailbox, **kwargs) -> RelayPool:
    return RelayPool.from_urls([f"http://{h}" for h in hosts], mailbox=mailbox,
                               poster=stub, **kwargs)


def _peer(mailbox="srv", base_url="http://r1") -> PeerAddress:
    return PeerAddress(transport="relay", params={"mailbox": mailbox, "base_url": base_url})


async def _serve(stub, hosts, calls):
    """A responder pool on ``hosts`` (mailbox ``srv``) that records every request."""
    server = _pool(stub, hosts, mailbox="srv")

    async def handler(request):
        calls.append(request["n"])
        return {"kind": "pong", "n": request["n"]}

    await server.listen(handler)
    return server


def test_empty_pool_and_bad_fanout_raise():
    with pytest.raises(ValueError, match="at least one"):
        RelayPool([])
    with pytest.raises(ValueError, match="fanout"):
        RelayPool.from_urls(["http://r1"], fanout=0)
    assert isinstance(_BACKOFF_S, int) and _BACKOFF_S > 0
    assert DEFAULT_FANOUT == 2


def test_fanout_succeeds_when_any_relay_responds():
    async def scenario():
        stub, calls = StubRelays(r1="down"), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli")
        try:
            assert await client.dial(_peer(), {"kind": "ping", "n": 1}) == {"kind": "pong", "n": 1}
            assert not client._is_healthy(client.relays[0])  # r1 failed: backoff
            assert client._is_healthy(client.relays[1])
        finally:
            await client.close()
            await server.close()
        assert calls == [1]

    asyncio.run(scenario())


def test_failover_to_next_relay_when_primary_is_down():
    async def scenario():
        stub, calls = StubRelays(r1="down"), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli", fanout=1)
        try:
            assert (await client.dial(_peer(), {"kind": "ping", "n": 1}))["n"] == 1
            assert ("http://r2", "srv") in stub.sends
            # r1 is in backoff now: the next dial goes to r2 without trying r1 first.
            stub.sends.clear()
            assert (await client.dial(_peer(), {"kind": "ping", "n": 2}))["n"] == 2
            assert ("http://r1", "srv") not in stub.sends
        finally:
            await client.close()
            await server.close()
        assert calls == [1, 2]

    asyncio.run(scenario())


def test_failover_to_next_relay_when_primary_times_out():
    async def scenario():
        stub, calls = StubRelays(r1="hung"), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli", fanout=1, timeout_s=0.2)
        try:
            assert (await client.dial(_peer(), {"kind": "ping", "n": 1}))["n"] == 1
            assert not client._is_healthy(client.relays[0])
        finally:
            await client.close()
            await server.close()
        assert calls == [1]

    asyncio.run(scenario())


def test_failover_when_the_reply_is_lost_after_failover():
    """r1 delivers the request but loses the reply; the copy via r2 gets the first answer."""

    async def scenario():
        stub, calls = StubRelays(r1="oneway"), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli", fanout=1, timeout_s=0.2)
        try:
            assert (await client.dial(_peer(), {"kind": "ping", "n": 1}))["n"] == 1
        finally:
            await client.close()
            await server.close()
        assert calls == [1]  # answered from the first response, not run twice

    asyncio.run(scenario())


def test_fanout_when_the_first_delivered_copy_loses_its_reply():
    """Within one fanout: r1's copy is handled first but its reply is lost; r2 answers."""

    async def scenario():
        stub, calls = StubRelays(r1="oneway", r2="late"), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli", timeout_s=2)
        try:
            assert (await client.dial(_peer(), {"kind": "ping", "n": 1}))["n"] == 1
        finally:
            await client.close()
            await server.close()
        assert calls == [1]

    asyncio.run(scenario())


def test_dedup_request_delivered_by_two_relays():
    """Both relays deliver the fanned-out request (same rid); the handler runs once."""

    async def scenario():
        stub, calls = StubRelays(), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli")
        try:
            assert (await client.dial(_peer(), {"kind": "ping", "n": 7}))["n"] == 7
            await asyncio.sleep(0.1)  # let the second copy arrive too
        finally:
            await client.close()
            await server.close()
        assert {("http://r1", "srv"), ("http://r2", "srv")} <= set(stub.sends)
        assert calls == [7]

    asyncio.run(scenario())


def test_merge_inbound_from_two_relays():
    """Requests arriving on different relays all reach the one handler."""

    async def scenario():
        stub, calls = StubRelays(), []
        server = await _serve(stub, ["r1", "r2"], calls)
        via_r1 = RelayTransport(base_url="http://r1", mailbox="a", poster=stub)
        via_r2 = RelayTransport(base_url="http://r2", mailbox="b", poster=stub)
        try:
            replies = await asyncio.gather(
                via_r1.dial(_peer(), {"kind": "ping", "n": 1}),
                via_r2.dial(_peer(), {"kind": "ping", "n": 2}),
            )
        finally:
            await via_r1.close()
            await via_r2.close()
            await server.close()
        assert [r["n"] for r in replies] == [1, 2]
        assert sorted(calls) == [1, 2]

    asyncio.run(scenario())


def test_backoff_restores_relay():
    clock = Clock()
    pool = RelayPool.from_urls(["http://r1", "http://r2"], clock=clock)
    r1, r2 = pool.relays
    pool._mark_unhealthy(r1)
    assert pool._order(_peer()) == [r2, r1]  # in backoff: tried last, not dropped
    clock.now += _BACKOFF_S - 1
    assert not pool._is_healthy(r1)
    clock.now += 1
    assert pool._is_healthy(r1)
    assert pool._order(_peer()) == [r1, r2]


def test_relay_named_by_the_peer_address_goes_first():
    async def scenario():
        stub, calls = StubRelays(), []
        server = await _serve(stub, ["r1", "r2"], calls)
        client = _pool(stub, ["r1", "r2"], mailbox="cli", fanout=1)
        try:
            await client.dial(_peer(base_url="http://r2"), {"kind": "ping", "n": 1})
        finally:
            await client.close()
            await server.close()
        assert [s for s in stub.sends if s[1] == "srv"] == [("http://r2", "srv")]

    asyncio.run(scenario())


def test_all_relays_failing_raises_relay_error():
    async def scenario():
        stub = StubRelays(r1="down", r2="down", r3="down")
        client = _pool(stub, ["r1", "r2", "r3"], mailbox="cli")
        try:
            with pytest.raises(RelayError, match="all 3 relays failed"):
                await client.dial(_peer(), {"kind": "ping", "n": 1})
        finally:
            await client.close()
        # every relay was tried: two in the first fanout, then failover to the third
        assert all(not client._is_healthy(r) for r in client.relays)

    asyncio.run(scenario())


def test_single_url_pool_interoperates_with_a_plain_relay_transport():
    async def scenario():
        stub, calls = StubRelays(), []
        server = await _serve(stub, ["r1"], calls)
        plain = RelayTransport(base_url="http://r1", mailbox="cli", poster=stub)
        try:
            assert (await plain.dial(server.local_address(), {"kind": "ping", "n": 3}))["n"] == 3
        finally:
            await plain.close()
            await server.close()
        assert calls == [3]
        assert server.tag == "relay"
        assert server.local_address().uri() == "relay://srv@http://r1"

    asyncio.run(scenario())


def test_failed_reply_does_not_stop_the_listener():
    async def scenario():
        stub = StubRelays()
        server = RelayTransport(base_url="http://r1", mailbox="srv", poster=stub)
        await server.listen(lambda request: {"kind": "pong"})
        stub.modes["http://r1"] = "down"  # the reply send will fail
        frame = write_frame_bytes({"kind": "ping", "_relay_rid": 7, "_relay_reply_to": "cli"})
        await server._dispatch({"frame": base64.b64encode(frame).decode("ascii")})
        assert not server._poll_task.done()
        await server.close()

    asyncio.run(scenario())
