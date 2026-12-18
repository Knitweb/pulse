"""``pulse node --relay``: the daemon is reachable through a relay pool (#275).

``--bootstrap`` adds the relays of a signed registry, same region first (#276).

The relays are in-process stubs keyed by base URL; no test reaches a live relay.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.p2p.bootstrap import registry_record
from knitweb.p2p import AsyncioP2PNode, PeerAddress, RelayPool
from knitweb.p2p import relay as relay_mod
from knitweb.p2p.relay import HttpPoster, RelayError


class StubRelays(HttpPoster):
    """In-process mailbox relays keyed by base URL; hosts in ``down`` answer 500."""

    def __init__(self, *down: str) -> None:
        super().__init__()
        self.down = set(down)
        self.boxes: dict[tuple[str, str], list[dict]] = {}

    async def post(self, url: str, payload: dict) -> dict:
        base, _, endpoint = url.partition("/api/relay/")
        if base in self.down:
            raise RelayError(f"relay POST {url} failed: HTTP Error 500")
        key = (base, payload["mailbox"])
        if endpoint == "send":
            self.boxes.setdefault(key, []).append({"frame": payload["frame"]})
            return {"ok": True}
        return {"messages": self.boxes.pop(key, [])}


def test_node_config_reads_relays():
    env = {"PULSE_RELAYS": "https://a.example, https://b.example,"}
    assert NodeConfig.from_env(env).relays == ("https://a.example", "https://b.example")
    assert NodeConfig.from_env(env, relays=("https://c.example",)).relays == ("https://c.example",)
    assert NodeConfig.from_env({}).relays == ()
    with pytest.raises(ValueError, match="relay"):
        NodeConfig(relays=("5mart.ml",))


@pytest.mark.interop
def test_daemon_takes_a_payment_over_relays_with_failover(tmp_path, monkeypatch):
    monkeypatch.setattr(relay_mod, "_POLL_INTERVAL_S", 0.01)
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path, genesis=0)
    urls = ("http://down", "http://up")
    stub = StubRelays("http://down")  # the first relay answers 500 to everything

    async def scenario():
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            payee_path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=0.01,
            config=NodeConfig(relays=urls), on_start=live.append, relay_poster=stub,
        ))
        await asyncio.wait_for(ready.wait(), timeout=5)
        daemon = live[0]
        address = daemon.dialer.transport_for(PeerAddress(transport="relay")).local_address()
        assert address.params["base_url"] == "http://down"

        # The payer reaches the daemon by relay only; the named relay is down, so
        # the dial fails over to the second one.
        pool = RelayPool.from_urls(list(urls), mailbox="payer", poster=stub, fanout=1)
        payer = AsyncioP2PNode(account=store.load_node(payer_path), transport=pool)
        try:
            await payer.send_knit(address, payee.pub, "PLS", 30, 1)
            await asyncio.sleep(0.05)
            assert store.load_node(payee_path).pending_balance("PLS") == 30
        finally:
            await pool.close()
            stop.set()
            await task

    asyncio.run(scenario())


def _registry_file(tmp_path, priv: str) -> str:
    record = registry_record(priv, [
        {"relay_url": "http://us", "region": "NA-US"},
        {"relay_url": "http://de", "region": "EU-DE"},
        {"relay_url": "http://nl", "region": "EU-NL"},
    ], created_at=1_000)
    path = tmp_path / "bootstrap.json"
    path.write_text(json.dumps(record))
    return str(path)


def test_node_config_reads_bootstrap_and_region(tmp_path):
    priv, pub = crypto.generate_keypair()
    path = _registry_file(tmp_path, priv)
    env = {"PULSE_BOOTSTRAP": path, "PULSE_BOOTSTRAP_PUBLISHER": pub, "PULSE_REGION": "eu-nl",
           "PULSE_RELAYS": "http://mine/, http://nl"}
    config = NodeConfig.from_env(env)
    assert config.region == "EU-NL"
    # --relay URLs first, then the registry nearest the region; duplicates dropped.
    assert config.relay_urls() == ["http://mine", "http://nl", "http://de", "http://us"]
    assert NodeConfig.from_env(env, region="NA").relay_urls() == [
        "http://mine", "http://nl", "http://us", "http://de"]
    assert NodeConfig.from_env({}).relay_urls() == []
    with pytest.raises(ValueError, match="publisher"):
        NodeConfig(bootstrap=path)
    with pytest.raises(ValueError, match="region"):
        NodeConfig(region="EU-NL-NH")
    with pytest.raises(ValueError, match="region"):
        NodeConfig(region="NL")
    _, other = crypto.generate_keypair()
    with pytest.raises(ValueError, match="not a bootstrap registry signed"):
        NodeConfig(bootstrap=path, bootstrap_publisher=other).relay_urls()


@pytest.mark.interop
def test_daemon_listens_on_registry_relays_same_region_first(tmp_path, monkeypatch):
    monkeypatch.setattr(relay_mod, "_POLL_INTERVAL_S", 0.01)
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    cli.cmd_wallet_new(payer_path, genesis=100)
    payee = cli.cmd_wallet_new(payee_path, genesis=0)
    priv, pub = crypto.generate_keypair()
    config = NodeConfig(bootstrap=_registry_file(tmp_path, priv), bootstrap_publisher=pub,
                        region="EU-NL")
    stub = StubRelays()

    async def scenario():
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            payee_path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=0.01,
            config=config, on_start=live.append, relay_poster=stub,
        ))
        await asyncio.wait_for(ready.wait(), timeout=5)
        pool = live[0].dialer.transport_for(PeerAddress(transport="relay"))
        assert [r.base_url for r in pool.relays] == ["http://nl", "http://de", "http://us"]
        address = pool.local_address()
        assert address.params["base_url"] == "http://nl"

        # The daemon polls every registry relay: a payer that knows only the
        # other-continent relay reaches it too.
        payer_pool = RelayPool.from_urls(["http://us"], mailbox="payer", poster=stub)
        payer = AsyncioP2PNode(account=store.load_node(payer_path), transport=payer_pool)
        try:
            await payer.send_knit(address, payee.pub, "PLS", 30, 1)
            await asyncio.sleep(0.05)
            assert store.load_node(payee_path).pending_balance("PLS") == 30
        finally:
            await payer_pool.close()
            stop.set()
            await task

    asyncio.run(scenario())


def test_daemon_refuses_a_registry_from_another_publisher(tmp_path):
    payee_path = str(tmp_path / "payee.cbor")
    cli.cmd_wallet_new(payee_path, genesis=0)
    priv, _ = crypto.generate_keypair()
    _, pinned = crypto.generate_keypair()
    config = NodeConfig(bootstrap=_registry_file(tmp_path, priv), bootstrap_publisher=pinned)
    with pytest.raises(ValueError, match="not a bootstrap registry signed"):
        asyncio.run(cli.run_node(payee_path, ("127.0.0.1", 0), config=config))
