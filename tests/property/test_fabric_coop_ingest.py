"""Cooperative verification in fabric ingest (#430, docs/COOPERATIVE_VERIFICATION.md).

A fabric node with a ``CoopVerifier`` checks the author signature only of its share of
records. Any other record waits outside the web until the assigned verifiers' batches make it
``sampled``; a bad record is never woven.
"""

import asyncio

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.coop import CoopConfig, CoopVerifier
from knitweb.fabric.node import FabricNode, FabricNodeError
from knitweb.p2p.wire import attestation_to_record

CONFIG = CoopConfig(spot_bps=0)   # no spot checks: the share is exactly the assignment


def _web(n=5):
    privs = [crypto.generate_keypair()[0] for _ in range(n)]
    pubs = [crypto.public_from_private(p) for p in privs]
    nodes = [FabricNode(priv=p, coop=CoopVerifier(p, pubs, CONFIG)) for p in privs]
    return nodes, pubs


def _envelope(author: FabricNode, record: dict) -> dict:
    return author._signed_record_msg(record)


def _forged(record: dict) -> dict:
    other = FabricNode()
    env = other._signed_record_msg(record)
    return {**env, "author": crypto.public_from_private(crypto.generate_keypair()[0])}


def _deliver_batches(nodes):
    for sender in nodes:
        for att in sender.coop.flush():
            for node in nodes:
                if node is not sender:
                    node._route("attestation", {"kind": "attestation",
                                                "attestation": attestation_to_record(att)})


def _assigned(nodes, cid):
    keys = nodes[0].coop.assign(cid)
    return [n for n in nodes if n.pub in keys]


def test_only_assigned_nodes_check_and_others_wait_for_their_batches():
    nodes, _ = _web(10)
    author, rest = nodes[0], nodes[1:]
    records = [{"kind": "note", "i": i} for i in range(40)]
    for record in records:
        env = _envelope(author, record)
        for node in rest:
            node._route("fabric-record", env)
    cids = [canonical.cid(r) for r in records]
    for node in rest:
        mine = {c for c in cids if node.pub in node.coop.assign(c)}
        assert set(node.web.nodes) == mine                 # its own share is woven at once
        assert node.coop.stats["record_checks"] == len(mine)
        assert len(node._parked) == len(cids) - len(mine)  # the rest waits, unserved
        assert not set(node._frames) - mine
    _deliver_batches(nodes)
    for node in rest:
        assert set(node.web.nodes) == set(cids)            # k assigned attesters: sampled
        assert not node._parked
        assert node.coop.stats["record_checks"] < len(cids) * 6 // 10   # r/N = 30 %


def test_a_forged_record_is_never_woven():
    nodes, _ = _web()
    record = {"kind": "note", "forged": True}
    env = _forged(record)
    cid = canonical.cid(record)
    checkers = _assigned(nodes, cid)
    for node in nodes:
        if node in checkers:
            with pytest.raises(FabricNodeError, match="signature"):
                node._route("fabric-record", env)
        else:
            node._route("fabric-record", env)
    _deliver_batches(nodes)
    for node in nodes:
        asyncio.run(node.coop_tick())
        asyncio.run(node.coop_tick())                      # window closed: checked here
        assert cid not in node.web.nodes and cid not in node._frames
        assert not node._parked


def test_an_edge_waits_for_its_endpoints():
    nodes, _ = _web(4)
    author, node = nodes[0], nodes[1]
    a = {"kind": "note", "name": "a"}
    b = {"kind": "note", "name": "b"}
    cid_a, cid_b = canonical.cid(a), canonical.cid(b)
    edge = {"kind": "edge", "src": cid_a, "dst": cid_b, "rel": "cites", "weight": 1}
    node._route("fabric-record", _envelope(author, edge))
    for record in (a, b):
        node._route("fabric-record", _envelope(author, record))
    for other in nodes[2:]:
        for record in (a, b, edge):
            other._route("fabric-record", _envelope(author, record))
    _deliver_batches(nodes)
    asyncio.run(node.coop_tick())
    asyncio.run(node.coop_tick())
    assert {cid_a, cid_b} <= set(node.web.nodes)
    assert [e.dst for e in node.web.outgoing_edges(cid_a)] == [cid_b]
    assert not node._parked


def test_without_coop_ingest_is_unchanged():
    author, node = FabricNode(), FabricNode()
    record = {"kind": "note", "plain": True}
    node._route("fabric-record", _envelope(author, record))
    assert canonical.cid(record) in node.web.nodes
    assert node._route("attestation", {"kind": "attestation"})["code"] == "unknown-kind"
    with pytest.raises(FabricNodeError, match="signature"):
        node._route("fabric-record", _forged({"kind": "note", "x": 1}))
