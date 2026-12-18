"""Personhood-bound owners and a drawn committee over the p2p wire (#411).

The hub's treasury escrows a reward and draws its committee from the persons it knows. The
anchor rides along with each attestation, next to the profile and delegation.
"""
import asyncio
import importlib.util
import pathlib

import pytest

from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work

_spec = importlib.util.spec_from_file_location(
    "attester_committee_helpers",
    pathlib.Path(__file__).parents[1] / "property" / "test_attester_committee.py")
_h = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_h)
Person, SCOPE, VERIFIER = _h.Person, _h.SCOPE, _h.VERIFIER


def _node(person, *, treasury=None) -> AsyncioP2PNode:
    node = AsyncioP2PNode(account=AccountNode(), treasury=treasury)
    node.personhood_scope, node.personhood_verifiers = SCOPE, frozenset({VERIFIER})
    if person is not None:
        node.profile, node.delegation = person.node(node.account)
        node.anchor = person.anchor
    return node


def _setup(attesters: int, committee: int):
    t = Treasury(committee_size=committee)
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10**6}), AccountNode()
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 1, "originator": "org-1",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/1"}]},
                             originator_pub=pub)
    proof = execute(job, priv)
    iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1)
    hub = _node(None, treasury=t)
    cons_p, work_p = Person(), Person()
    assert hub.learn_owner(*cons_p.node(consumer), anchor=cons_p.anchor) == cons_p.owner
    assert hub.learn_owner(*work_p.node(worker), anchor=work_p.anchor) == work_p.owner
    nodes = []
    for _ in range(attesters):  # persons the hub has met before this job
        node = _node(Person())
        hub.learn_owner(node.profile, node.delegation, anchor=node.anchor)
        nodes.append(node)
    members = t.draw_committee(iss.cid, hub.owner_of)
    return t, hub, worker, work_p, job, proof, iss, nodes, members


@pytest.mark.interop
def test_a_committee_member_releases_and_an_outsider_does_not():
    async def scenario():
        t, hub, worker, _wp, job, proof, iss, nodes, members = _setup(6, 2)
        inside = [n for n in nodes if hub.owner_of[n.account.address] in members]
        outside = [n for n in nodes if hub.owner_of[n.account.address] not in members]
        assert len(inside) == 2 and len(outside) == 4
        before = worker.balance(NATIVE)
        async with hub:
            for n in outside:
                att = attest_useful_work(job, proof, iss, n.account.priv)
                assert await n.send_attestation(hub.address, att) == "pending"
            att = attest_useful_work(job, proof, iss, inside[0].account.priv)
            assert await inside[0].send_attestation(hub.address, att) == "released"
        assert worker.balance(NATIVE) == before + iss.amount

    asyncio.run(scenario())


@pytest.mark.interop
def test_the_worker_person_cannot_attest_from_another_node_and_unanchored_nodes_wait():
    async def scenario():
        t, hub, worker, work_p, job, proof, iss, _nodes, _members = _setup(3, 3)
        sybil = _node(work_p)  # the worker's person, on a second node
        unanchored = _node(Person())
        unanchored.anchor = None
        async with hub:
            att = attest_useful_work(job, proof, iss, sybil.account.priv)
            assert await sybil.send_attestation(hub.address, att) == "pending"
            att = attest_useful_work(job, proof, iss, unanchored.account.priv)
            with pytest.raises(P2PError, match="unknown-owner"):
                await unanchored.send_attestation(hub.address, att)
        assert iss.cid in t.pending_rewards
        assert hub.owner_of[sybil.account.address] == work_p.owner

    asyncio.run(scenario())
