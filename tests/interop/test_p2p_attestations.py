"""Witness and work attestations delivered over the p2p wire.

A Knit received from a remote sender stays pending until a witness quorum attests the
sender's debit (#386), and a verified job's reward stays in escrow until nodes of other
owners attest a re-execution (#387). Here the attestations travel as ``attestation``
messages between in-process nodes, and the receiving node settles once enough distinct
attesters have arrived.
"""

import asyncio

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.attest import attest
from knitweb.ledger.finality import DebitAttestation, DebitWitness, FinalityPolicy
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError
from knitweb.p2p.owner import delegation_record, profile_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work

FAR = 2**53  # delegation expiry, in ms


def run(coro):
    return asyncio.run(coro)


def _owned_by(account: AccountNode, owner_priv: str) -> tuple[dict, dict]:
    """A node profile for ``account``'s key naming a delegation from ``owner_priv``."""
    delegation = delegation_record(owner_priv, account.pub, not_before=0, expires=FAR)
    return profile_record(account.priv, delegation, created_at=1), delegation


def _attester(owner_priv: str) -> AsyncioP2PNode:
    node = AsyncioP2PNode(account=AccountNode())
    node.profile, node.delegation = _owned_by(node.account, owner_priv)
    return node


def _escrowed_job(treasury: Treasury):
    """Run one verified job; return the treasury's node, worker, job, proof and issuance."""
    consumer, worker = AccountNode(genesis_balances={NATIVE: 100}), AccountNode()
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(
        asset={"origintrail_id": 1, "originator": "org-1",
               "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
        originator_pub=pub,
    )
    proof = execute(job, priv)
    issuance = treasury.reward_verified_work(consumer, worker, 10, job, proof, timestamp=1)
    assert issuance.cid in treasury.pending_rewards
    hub = AsyncioP2PNode(treasury=treasury)
    consumer_owner, worker_owner = crypto.generate_keypair()[0], crypto.generate_keypair()[0]
    assert hub.learn_owner(*_owned_by(consumer, consumer_owner))
    assert hub.learn_owner(*_owned_by(worker, worker_owner))
    return hub, worker, worker_owner, job, proof, issuance


@pytest.mark.interop
def test_witness_attestations_over_the_wire_confirm_a_pending_transfer():
    async def scenario():
        alice = AccountNode(genesis_balances={"PLS": 100})
        bob, carol = AccountNode(), AccountNode()
        witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis={alice.pub: {"PLS": 100}})
                     for _ in range(4)]
        bob.finality = FinalityPolicy([w.pub for w in witnesses])
        assert bob.finality.required == 3
        a = AsyncioP2PNode(account=alice)
        b, c = AsyncioP2PNode(account=bob), AsyncioP2PNode(account=carol)
        senders = [AsyncioP2PNode() for _ in witnesses]

        async with b, c:
            knit = await a.send_knit(b.address, bob.pub, "PLS", 25, timestamp=1)
            assert (bob.balance("PLS"), bob.pending_balance("PLS")) == (0, 25)

            atts = [w.attest_debit(knit) for w in witnesses]  # each witness saw the debit
            assert await senders[0].send_attestation(b.address, atts[0]) == "pending"
            assert await senders[1].send_attestation(b.address, atts[1]) == "pending"
            # Below the quorum the credit is still pending and cannot be spent.
            assert (bob.balance("PLS"), bob.pending_balance("PLS")) == (0, 25)
            with pytest.raises(P2PError, match="overdraft"):
                await b.send_knit(c.address, carol.pub, "PLS", 10, timestamp=2)

            assert await senders[2].send_attestation(b.address, atts[2]) == "confirmed"
            assert (bob.balance("PLS"), bob.pending_balance("PLS")) == (25, 0)
            assert b.attestations == {}
            with pytest.raises(P2PError, match="unknown-subject"):
                await senders[3].send_attestation(b.address, atts[3])

            # Confirmed credit is spendable onward; carol's copy is pending in turn.
            await b.send_knit(c.address, carol.pub, "PLS", 10, timestamp=2)
            assert bob.balance("PLS") == 15 and carol.pending_balance("PLS") == 10

        assert alice.braid.validate() and bob.braid.validate()

    run(scenario())


@pytest.mark.interop
def test_duplicate_and_untrusted_witness_attestations_do_not_count():
    async def scenario():
        alice = AccountNode(genesis_balances={"PLS": 100})
        bob = AccountNode()
        witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis={alice.pub: {"PLS": 100}})
                     for _ in range(3)]
        bob.finality = FinalityPolicy([w.pub for w in witnesses], quorum=2)
        a, b, sender = AsyncioP2PNode(account=alice), AsyncioP2PNode(account=bob), AsyncioP2PNode()
        outsider = DebitWitness(crypto.generate_keypair()[0], genesis={alice.pub: {"PLS": 100}})

        async with b:
            knit = await a.send_knit(b.address, bob.pub, "PLS", 25, timestamp=1)
            first = witnesses[0].attest_debit(knit)
            assert await sender.send_attestation(b.address, first) == "pending"
            # The same witness again, also re-signed (a new signature), counts once.
            assert await sender.send_attestation(b.address, first) == "duplicate"
            resigned = DebitAttestation(
                first.record, first.author_pub,
                crypto.sign(witnesses[0].priv, canonical.encode(first.record)),
            )
            assert resigned.sig != first.sig
            assert await sender.send_attestation(b.address, resigned) == "duplicate"
            # A valid attestation from a key outside the witness set is refused.
            with pytest.raises(P2PError, match="bad-attestation"):
                await sender.send_attestation(b.address, outsider.attest_debit(knit))
            assert bob.pending_balance("PLS") == 25 and len(b.attestations[knit.id]) == 1

            assert await sender.send_attestation(b.address, witnesses[1].attest_debit(knit)) \
                == "confirmed"
            assert bob.balance("PLS") == 25

    run(scenario())


@pytest.mark.interop
def test_foreign_owner_work_attestation_releases_escrow():
    async def scenario():
        t = Treasury()
        hub, worker, _worker_owner, job, proof, iss = _escrowed_job(t)
        attester = _attester(crypto.generate_keypair()[0])
        before = worker.balance(NATIVE)

        async with hub:
            att = attest_useful_work(job, proof, iss, attester.account.priv)
            assert await attester.send_attestation(hub.address, att) == "released"

        assert worker.balance(NATIVE) == before + iss.amount
        assert t.total_pending == 0 and iss.cid not in t.pending_rewards
        assert hub.attestations == {}

    run(scenario())


@pytest.mark.interop
def test_same_owner_or_unowned_work_attestation_does_not_release():
    async def scenario():
        t = Treasury()
        hub, worker, worker_owner, job, proof, iss = _escrowed_job(t)
        same_owner = _attester(worker_owner)
        unowned = AsyncioP2PNode(account=AccountNode())  # no profile: owner unknown
        before = worker.balance(NATIVE)

        async with hub:
            att = attest_useful_work(job, proof, iss, same_owner.account.priv)
            assert await same_owner.send_attestation(hub.address, att) == "pending"
            with pytest.raises(P2PError, match="unknown-owner"):
                await unowned.send_attestation(
                    hub.address, attest_useful_work(job, proof, iss, unowned.account.priv))

        assert worker.balance(NATIVE) == before
        assert iss.cid in t.pending_rewards and t.total_pending == iss.amount

    run(scenario())


@pytest.mark.interop
def test_duplicate_work_attestations_do_not_double_count():
    async def scenario():
        t = Treasury(attestations_required=2)
        hub, worker, _worker_owner, job, proof, iss = _escrowed_job(t)
        owner_c, owner_d = crypto.generate_keypair()[0], crypto.generate_keypair()[0]
        x, y, z = _attester(owner_c), _attester(owner_c), _attester(owner_d)
        before = worker.balance(NATIVE)

        async with hub:
            assert await x.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, x.account.priv)) == "pending"
            # Re-attesting signs again (a new signature); it is still one attester.
            assert await x.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, x.account.priv)) == "duplicate"
            # Another node of the same owner is a second attester but not a second owner.
            assert await y.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, y.account.priv)) == "pending"
            assert worker.balance(NATIVE) == before and iss.cid in t.pending_rewards
            assert await z.send_attestation(
                hub.address, attest_useful_work(job, proof, iss, z.account.priv)) == "released"

        assert worker.balance(NATIVE) == before + iss.amount

    run(scenario())


@pytest.mark.interop
def test_attestation_for_an_unknown_subject_or_kind_is_refused():
    async def scenario():
        hub = AsyncioP2PNode(account=AccountNode(), treasury=Treasury())
        attester = _attester(crypto.generate_keypair()[0])
        record = {"kind": "something-else", "attester": attester.account.address}

        async with hub:
            with pytest.raises(P2PError, match="bad-attestation"):
                await attester.send_attestation(
                    hub.address, attest(record, attester.account.priv, author_field="attester"))
            work = {"kind": "pls-work-attestation", "issuance": "bafy-unknown",
                    "attester": attester.account.address}
            with pytest.raises(P2PError, match="unknown-subject"):
                await attester.send_attestation(
                    hub.address, attest(work, attester.account.priv, author_field="attester"))
        assert hub.attestations == {} and hub.owner_of == {}

    run(scenario())
