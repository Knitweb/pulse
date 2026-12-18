"""Checkpoint catch-up (#447): a peer's chain is replayed and checked, never taken as given."""
from __future__ import annotations

import asyncio
import hashlib

import pytest

from knitweb.core import crypto
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import CheckpointWitness, FinalityGadget, sign_vote
from knitweb.fabric.equivocation import prove_vote_slashing
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, catchup
from knitweb.p2p.checkpoint_duty import CheckpointDuty, epoch_state, genesis_checkpoint
from knitweb.p2p.transport import PeerAddress
from knitweb.p2p.wire import attestation_from_record, attestation_to_record

N = 4


def _priv(tag: str) -> str:
    return hashlib.sha256(f"checkpoint-sync:{tag}".encode()).hexdigest()


PRIVS = [_priv(str(i)) for i in range(N)]
KEYS = sorted(crypto.public_from_private(p) for p in PRIVS)


def _gadget() -> FinalityGadget:
    return FinalityGadget(genesis_checkpoint(1, KEYS, None, 0, 100), KEYS, network=1)


def _finalise(gadget: FinalityGadget, epochs: int, privs=PRIVS) -> None:
    """Every witness votes each epoch from the last justified checkpoint."""
    witnesses = [CheckpointWitness(p, network=1) for p in privs]
    for epoch in range(1, epochs + 1):
        source = gadget.last_justified
        target = gadget.propose(source, epoch_state(1, epoch))
        gadget.add_checkpoint(target)
        for w in witnesses:
            gadget.add_vote(w.vote(source, target))


def _ask(gadget: FinalityGadget, client: FinalityGadget) -> dict:
    final = client.last_finalised
    return catchup.sync_reply(gadget, {"network": 1, "after": final.epoch, "cid": final.cid})


def test_a_fresh_gadget_replays_the_chain_with_a_quorum_of_votes_per_checkpoint():
    server, client = _gadget(), _gadget()
    _finalise(server, 10)
    assert server.last_finalised.epoch == 9
    reply = _ask(server, client)
    assert reply["kind"] == catchup.CHAIN_KIND and not reply["more"]
    assert len(reply["checkpoints"]) == 10
    assert len(reply["votes"]) == 10 * 3          # a quorum (3 of 4), not every vote
    kept = catchup.apply_chain(client, reply)
    assert kept == 30
    assert client.last_finalised.cid == server.last_finalised.cid
    assert client.last_justified.cid == server.last_justified.cid
    assert catchup.apply_chain(client, reply) == 0   # replayed votes are skipped unchecked


def test_a_long_chain_comes_in_pages():
    server, client = _gadget(), _gadget()
    _finalise(server, 12)
    old = catchup.MAX_SYNC_JUSTIFIED
    catchup.MAX_SYNC_JUSTIFIED = 5
    try:
        pages = 0
        while client.last_finalised.cid != server.last_finalised.cid:
            reply = _ask(server, client)
            catchup.apply_chain(client, reply)
            pages += 1
            assert pages < 10
        assert pages == 3
    finally:
        catchup.MAX_SYNC_JUSTIFIED = old


def test_a_sub_quorum_chain_does_not_advance_finality():
    server, client = _gadget(), _gadget()
    _finalise(server, 6, privs=PRIVS)
    reply = _ask(server, client)
    by_target: dict[str, list] = {}
    for rec in reply["votes"]:
        by_target.setdefault(rec["record"]["target"]["cid"], []).append(rec)
    reply["votes"] = [v for votes in by_target.values() for v in votes[:2]]   # 2 of 4
    catchup.apply_chain(client, reply)
    assert client.last_finalised.epoch == 0 and client.last_justified.epoch == 0


def test_votes_by_keys_outside_the_witness_set_do_not_count():
    server, client = _gadget(), _gadget()
    outsiders = [_priv(f"x{i}") for i in range(N)]
    # A web of outsiders with the same genesis: valid signatures, wrong keys.
    forged = FinalityGadget(server.genesis, [crypto.public_from_private(p) for p in outsiders],
                            network=1)
    _finalise(forged, 6, privs=outsiders)
    reply = _ask(forged, client)
    assert len(reply["votes"]) == 6 * 3
    assert catchup.apply_chain(client, reply) == 0
    assert client.last_finalised.epoch == 0


def test_a_forged_or_tampered_vote_is_skipped():
    server, client = _gadget(), _gadget()
    _finalise(server, 4)
    reply = _ask(server, client)
    first = reply["votes"][0]
    reply["votes"][0] = {**first, "sig": reply["votes"][1]["sig"]}   # another vote's signature
    catchup.apply_chain(client, reply)
    # The first checkpoint lacks a quorum now, so nothing above it is justified either.
    assert client.last_justified.epoch == 0


def test_checkpoints_declaring_a_new_set_need_the_old_set_to_hand_over():
    server, client = _gadget(), _gadget()
    outsiders = [_priv(f"y{i}") for i in range(N)]
    out_keys = sorted(crypto.public_from_private(p) for p in outsiders)
    # Epoch 1 declares a set of outsiders; only the outsiders vote for it.
    target = server.genesis.child(epoch_state(1, 1), out_keys)
    server.add_checkpoint(target)
    votes = [sign_vote(p, server.genesis, target, 1) for p in outsiders]
    reply = {"kind": catchup.CHAIN_KIND, "checkpoints": [target.to_record()],
             "votes": [attestation_to_record(v) for v in votes], "evidence": [], "more": False}
    catchup.apply_chain(client, reply)
    assert client.last_justified.epoch == 0


def test_the_server_refuses_unknown_off_chain_or_foreign_requests():
    server, client = _gadget(), _gadget()
    _finalise(server, 3)
    g = server.genesis
    assert catchup.sync_reply(server, {"network": 2, "after": 0, "cid": g.cid})["code"] \
        == "bad-request"
    assert catchup.sync_reply(server, {"network": 1, "after": 1, "cid": g.cid})["code"] \
        == "unknown-checkpoint"
    fork = g.child("another state")
    server.add_checkpoint(fork)
    assert catchup.sync_reply(server, {"network": 1, "after": 1, "cid": fork.cid})["code"] \
        == "not-on-chain"


def test_evidence_rides_along_and_is_checked_by_the_receiver():
    server, client = _gadget(), _gadget()
    _finalise(server, 3)
    g = server.genesis
    cheat = PRIVS[3]
    ev = prove_vote_slashing(sign_vote(cheat, g, g.child("a"), 1),
                             sign_vote(cheat, g, g.child("b"), 1), reporter="r")
    assert server.add_evidence(ev)
    reply = _ask(server, client)
    assert len(reply["evidence"]) == 1
    seen = []
    catchup.apply_chain(client, reply, on_evidence=seen.append)
    assert seen == reply["evidence"]


def _daemon(priv, gadget):
    account = AccountNode(priv, crypto.public_from_private(priv))
    return AsyncioP2PNode(account=account, gadget=gadget)


def test_a_restarted_witness_catches_up_and_votes_from_a_justified_source():
    server = _gadget()
    _finalise(server, 8)
    p2p = _daemon(PRIVS[0], _gadget())
    p2p.checkpoint_peers = [PeerAddress("127.0.0.1", 1)]

    async def roundtrip(peer, msg):
        if msg["kind"] != catchup.SYNC_KIND:   # the vote push of the tick
            return {"kind": "attestation-ack", "status": "kept"}
        return p2p_server._route(msg["kind"], msg)

    p2p_server = _daemon(PRIVS[1], server)
    p2p._roundtrip = roundtrip
    witness = CheckpointWitness(PRIVS[0], network=1)
    witness.last = (4, 5)   # voted before the restart
    duty = CheckpointDuty(p2p, genesis_ms=0, epoch_ms=100, witness=witness)

    async def run():
        assert await duty.catch_up(950)                 # epoch 9: behind, so it pulls
        assert p2p.gadget.last_justified.epoch == 8
        vote = await duty.tick(950)
        assert vote is not None and vote.record["source"]["epoch"] == 8
        assert vote.record["target"]["epoch"] == 9
        assert not await duty.catch_up(1050)            # caught up: no request

    asyncio.run(run())
    assert p2p.gadget.evidence == {}


def test_a_vote_from_an_unjustified_source_sets_the_sync_hint():
    server = _gadget()
    _finalise(server, 5)
    p2p = _daemon(PRIVS[0], _gadget())
    for cp in server.path(server.last_justified, server.genesis):
        p2p.gadget.add_checkpoint(cp)
    last = server.last_justified
    vote = sign_vote(PRIVS[1], server.checkpoints[last.parent], last, 1)
    reply = p2p._route("attestation", {"attestation": attestation_to_record(vote)})
    assert reply["kind"] == "attestation-ack"
    assert p2p.sync_hint == 4 > p2p.gadget.last_justified.epoch
    assert attestation_from_record(attestation_to_record(vote)).verify(author_field="witness")


@pytest.mark.parametrize("bad", [{"checkpoints": "x"}, {"votes": None}, {"evidence": 3}])
def test_malformed_replies_change_nothing(bad):
    server, client = _gadget(), _gadget()
    _finalise(server, 3)
    reply = {**_ask(server, client), **bad}
    assert catchup.apply_chain(client, reply) == 0
    assert client.last_justified.epoch == 0


def test_a_chain_across_a_witness_set_change_replays_with_the_old_set_handing_over():
    # Five keys: the old quorum is 4, the declared set of four keeps a quorum of 3. The slashed
    # key sorts last, so a prefix that is a quorum of the new set alone misses the old one.
    privs = sorted((_priv(f"five{i}") for i in range(5)),
                   key=lambda p: crypto.public_from_private(p))
    keys = [crypto.public_from_private(p) for p in privs]
    genesis = genesis_checkpoint(1, keys, None, 0, 100)
    server = FinalityGadget(genesis, keys, network=1)
    _finalise(server, 3, privs=privs)
    g = server.genesis
    ev = prove_vote_slashing(sign_vote(privs[4], g, g.child("a"), 1),
                             sign_vote(privs[4], g, g.child("b"), 1), reporter="r")
    assert server.add_evidence(ev)
    witnesses = [CheckpointWitness(p, network=1) for p in privs[:4]]
    for w, last in zip(witnesses, [(2, 3)] * 4):
        w.last = last
    for epoch in range(4, 10):
        source = server.last_justified
        target = server.propose(source, epoch_state(1, epoch))
        server.add_checkpoint(target)
        for w in witnesses:
            server.add_vote(w.vote(source, target))
    assert server.last_finalised.epoch == 8
    assert any(cp.witnesses for cp in server.checkpoints.values())   # a set was declared
    client = FinalityGadget(genesis, keys, network=1)
    while True:
        before = client.last_finalised.epoch
        catchup.apply_chain(client, _ask(server, client))
        if client.last_finalised.epoch == before:
            break
    assert client.last_finalised.cid == server.last_finalised.cid
    assert client.policy().witnesses == frozenset(keys[:4])
