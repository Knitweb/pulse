"""Finality gadget over the p2p wire (#403): in-process witness nodes agree on finality.

Four witness nodes and an observer each run a ``FinalityGadget``. Votes travel as ``attestation``
messages carrying the checkpoint record; evidence of a double vote travels as
``slashing-evidence``. The slashed witness leaves the set at the next finalised checkpoint, and
from then on the observer no longer counts its debit attestations for a received Knit.
"""

import asyncio
import hashlib

import pytest

from knitweb.core import crypto
from knitweb.fabric.checkpoint import Checkpoint, CheckpointWitness, FinalityGadget, sign_vote
from knitweb.fabric.equivocation import DOUBLE_VOTE, VoteSlashing
from knitweb.ledger.finality import DebitWitness
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError

GENESIS = Checkpoint(0, None, "head-0")


def _priv(i: int) -> str:
    return hashlib.sha256(f"p2p-finality:{i}".encode()).hexdigest()


@pytest.mark.interop
def test_witness_nodes_finalise_together_and_slash_a_double_vote():
    async def scenario():
        privs = [_priv(i) for i in range(4)]
        pubs = [crypto.public_from_private(p) for p in privs]
        witnesses = [CheckpointWitness(p) for p in privs]
        slashed = []

        def node(priv=None, on_slash=None):
            account = AccountNode(priv, crypto.public_from_private(priv)) if priv else AccountNode()
            return AsyncioP2PNode(
                account=account, gadget=FinalityGadget(GENESIS, pubs, on_slash=on_slash)
            )

        nodes = [node(p) for p in privs]
        observer = node(on_slash=slashed.append)
        alice = AccountNode(genesis_balances={"PLS": 100})
        assert observer.account.finality.witnesses == frozenset(pubs)
        honest = list(zip(nodes[:3], witnesses[:3]))

        async with nodes[0], nodes[1], nodes[2], nodes[3], observer:
            everyone = [n.address for n in nodes] + [observer.address]

            async def epoch(target: Checkpoint) -> None:
                for n, w in honest:   # the fourth witness stays silent
                    await n.cast_checkpoint_vote(
                        w, target, [a for a in everyone if a != n.address]
                    )

            tip = GENESIS
            for e in range(1, 4):
                tip = tip.child(f"head-{e}")
                await epoch(tip)
            for n in nodes + [observer]:
                assert n.gadget.last_justified == tip
                assert n.gadget.last_finalised.epoch == 2

            # The fourth witness signs two different epoch-4 votes and sends both to node 0.
            fork_a, fork_b = tip.child("fork-a"), tip.child("fork-b")
            cheat = nodes[3]
            vote_a, vote_b = sign_vote(privs[3], tip, fork_a), sign_vote(privs[3], tip, fork_b)
            assert await cheat.send_attestation(nodes[0].address, vote_a,
                                                checkpoints=[fork_a]) == "kept"
            assert await cheat.send_attestation(nodes[0].address, vote_b,
                                                checkpoints=[fork_b]) == "slashable"
            evidence = nodes[0].gadget.evidence[pubs[3]]
            assert evidence.offence == DOUBLE_VOTE

            # The observer saw neither vote; the evidence alone convinces it, once.
            forged = VoteSlashing(pubs[0], evidence.offence, evidence.vote_a, evidence.vote_b, "x")
            with pytest.raises(P2PError, match="unverified-evidence"):
                await nodes[0].gossip_slashing_evidence(observer.address, forged)
            assert slashed == []
            for peer in [observer] + nodes[1:3]:
                assert await nodes[0].gossip_slashing_evidence(peer.address, evidence)
            assert await nodes[1].gossip_slashing_evidence(observer.address, evidence)
            assert [ev.author_pub for ev in slashed] == [pubs[3]]

            # Removal waits for finality: the next checkpoint declares the set without the key.
            send = AsyncioP2PNode(account=alice)
            knit = await send.send_knit(observer.address, observer.account.pub, "PLS", 25,
                                        timestamp=1)
            debit = [DebitWitness(p, genesis={alice.pub: {"PLS": 100}}).attest_debit(knit)
                     for p in privs]
            relay = AsyncioP2PNode()
            assert await relay.send_attestation(observer.address, debit[3]) == "pending"

            proposal = nodes[0].gadget.propose(tip, "head-4")
            assert proposal.witnesses == tuple(sorted(pubs[:3]))
            await epoch(proposal)
            assert pubs[3] in observer.account.finality.witnesses   # not final yet
            await epoch(nodes[0].gadget.propose(proposal, "head-5"))
            for n in nodes + [observer]:
                assert n.gadget.last_finalised == proposal
            assert observer.account.finality.witnesses == frozenset(pubs[:3])

            # The kept attestation of the removed witness no longer counts toward the quorum.
            assert await relay.send_attestation(observer.address, debit[0]) == "pending"
            assert await relay.send_attestation(observer.address, debit[1]) == "pending"
            assert observer.account.pending_balance("PLS") == 25
            with pytest.raises(P2PError, match="not a trusted witness"):
                await relay.send_attestation(observer.address, debit[3])
            assert await relay.send_attestation(observer.address, debit[2]) == "confirmed"
            assert observer.account.balance("PLS") == 25

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_node_without_a_gadget_refuses_checkpoint_votes():
    async def scenario():
        priv = _priv(9)
        target = GENESIS.child("head-1")
        vote = CheckpointWitness(priv).vote(GENESIS, target)
        plain, sender = AsyncioP2PNode(account=AccountNode()), AsyncioP2PNode()
        async with plain:
            with pytest.raises(P2PError, match="tracks no checkpoints"):
                await sender.send_attestation(plain.address, vote, checkpoints=[target])

    asyncio.run(scenario())
