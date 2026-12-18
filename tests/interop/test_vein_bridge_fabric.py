"""Vein bridge on a live FabricNode (#380): records really land, on both nodes.

``FabricNode.weave``/``.link`` are coroutines. The bridge used to call them
without ``await``, so on a running node nothing was woven or announced. These
tests publish a contract and its proof on node A and check that B holds both
records and the ``executes`` edge, over direct TCP and over the relay mailbox.

They run on plain stand-ins: the bridge only reads attributes of the job and proof, so
no executor is needed here (the executor flow is tests/interop/test_vein_p2p.py).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from knitweb.core import canonical
from knitweb.fabric.node import FabricNode
from knitweb.fabric.web import Web
from knitweb.p2p import PeerAddress, RelayTransport
from knitweb.p2p import relay as relay_mod
from knitweb.p2p.relay import HttpPoster
from knitweb.pouw.vein_bridge import (
    publish_contract,
    publish_contract_async,
    publish_proof,
    publish_proof_async,
)

CONTRACT = {
    "kind": "smart-contract",
    "name": "TestAddContract",
    "originator": "02" + "11" * 32,
    "procedures": {"add": {"name": "add", "params": {"a": "int", "b": "int"},
                           "body": {"type": "add"}, "returns": "int"}},
    "metadata": {},
}
JOB = SimpleNamespace(procedure_name="add", arguments={"a": 20, "b": 22},
                      originator_pub="02" + "11" * 32)
PROOF = SimpleNamespace(result={"value": 42}, signature="ab" * 32, digest="cd" * 32)


class InMemoryRelay(HttpPoster):
    """A socket-free ``api/relay`` with the send/fetch mailbox contract."""

    def __init__(self) -> None:
        super().__init__()
        self.mailboxes: dict[str, list[dict]] = {}

    async def post(self, url: str, payload: dict) -> dict:
        if url.endswith("/api/relay/send"):
            self.mailboxes.setdefault(payload["mailbox"], []).append(
                {"rid": payload.get("rid"), "frame": payload["frame"]}
            )
            return {"ok": True}
        if url.endswith("/api/relay/fetch"):
            queued = self.mailboxes.get(payload["mailbox"], [])
            self.mailboxes[payload["mailbox"]] = []
            return {"messages": queued}
        raise AssertionError(f"unexpected relay url {url}")


async def _publish_and_check(a: FabricNode, b: FabricNode, b_peer: PeerAddress) -> None:
    a.add_peer("b", b_peer)
    contract_cid = await publish_contract_async(a, CONTRACT)
    proof_cid = await publish_proof_async(a, JOB, PROOF, contract_cid)

    assert isinstance(contract_cid, str) and contract_cid == canonical.cid(CONTRACT)
    assert isinstance(proof_cid, str)
    assert a.web.get(contract_cid) == CONTRACT
    assert a.web.get(proof_cid)["contract_cid"] == contract_cid
    assert a.web.neighbors(proof_cid, rel="executes") == [contract_cid]

    for _ in range(40):  # the relay poll loop needs a few ticks; TCP is done already
        if b.web.neighbors(proof_cid, rel="executes"):
            break
        await asyncio.sleep(0.05)
    assert b.web.get(contract_cid) == CONTRACT
    assert b.web.get(proof_cid) == a.web.get(proof_cid)
    assert b.web.neighbors(proof_cid, rel="executes") == [contract_cid]
    assert b.state_root == a.state_root


@pytest.mark.interop
def test_publish_lands_on_running_node_and_peer():
    async def scenario():
        a, b = FabricNode(), FabricNode()
        async with a, b:
            await _publish_and_check(a, b, b.address)

    asyncio.run(scenario())


@pytest.mark.interop
def test_publish_reaches_peer_over_relay_mailbox(monkeypatch):
    monkeypatch.setattr(relay_mod, "_POLL_INTERVAL_S", 0.01)  # in-memory relay: poll fast

    async def scenario():
        relay = InMemoryRelay()
        a = FabricNode(transport=RelayTransport(base_url="https://relay.test",
                                                mailbox="a-mb", poster=relay))
        b = FabricNode(transport=RelayTransport(base_url="https://relay.test",
                                                mailbox="b-mb", poster=relay))
        async with a, b:
            b_peer = PeerAddress(transport="relay",
                                 params={"mailbox": "b-mb", "base_url": "https://relay.test"})
            await _publish_and_check(a, b, b_peer)

    asyncio.run(scenario())


@pytest.mark.property
def test_sync_publish_still_works_on_plain_web():
    web = Web()
    contract_cid = publish_contract(web, CONTRACT)
    proof_cid = publish_proof(web, JOB, PROOF, contract_cid)
    assert web.neighbors(proof_cid, rel="executes") == [contract_cid]


@pytest.mark.property
def test_sync_publish_refuses_a_fabric_node():
    """The old silent failure: a coroutine came back as the "CID" and nothing was woven."""
    node = FabricNode()
    with pytest.raises(TypeError, match="publish_contract_async"):
        publish_contract(node, CONTRACT)
    with pytest.raises(TypeError, match="publish_proof_async"):
        publish_proof(node, JOB, PROOF, canonical.cid(CONTRACT))
    assert node.web.size == (0, 0)
