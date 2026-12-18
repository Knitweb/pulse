"""Daemon side of the finality gadget (#417): config, epoch duty, witness memory, double debits."""
from __future__ import annotations

import asyncio
import hashlib

import pytest

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import canonical, crypto
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import CheckpointWitness, FinalityGadget, sign_vote
from knitweb.fabric.equivocation import (
    DOUBLE_DEBIT,
    VoteSlashing,
    prove_vote_slashing,
    slashable_offence,
    verify_vote_slashing,
)
from knitweb.ledger import knit as K
from knitweb.ledger.finality import DebitAttestation, DebitWitness, FinalityError, debit_record
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError
from knitweb.p2p.checkpoint_duty import CheckpointDuty, epoch_state, genesis_checkpoint
from knitweb.p2p.transport import PeerAddress
from knitweb.p2p.wire import vote_slashing_from_record


def _priv(tag: str) -> str:
    return hashlib.sha256(f"checkpoint-daemon:{tag}".encode()).hexdigest()


def _pub(tag: str) -> str:
    return crypto.public_from_private(_priv(tag))


def _debit(priv: str, knit) -> DebitAttestation:
    pub = crypto.public_from_private(priv)
    record = debit_record(knit, crypto.address(pub))
    return DebitAttestation(record, pub, crypto.sign(priv, canonical.encode(record)))


def _twins():
    """Two fully signed Knits from one sender with the same nonce, to different receivers."""
    payer, bob, carol = AccountNode(), AccountNode(), AccountNode()
    k1 = K.sign_to(K.sign_from(K.build(payer.pub, bob.pub, "PLS", 5, 0, 1), payer.priv), bob.priv)
    k2 = K.sign_to(K.sign_from(K.build(payer.pub, carol.pub, "PLS", 6, 0, 1), payer.priv),
                   carol.priv)
    return payer, k1, k2


# -- config ----------------------------------------------------------------------------------


def test_checkpoints_are_off_by_default():
    assert NodeConfig().checkpoints is False
    assert NodeConfig.from_env({}).checkpoints is False
    args = cli._build_parser().parse_args(["node", "--wallet", "w.cbor"])
    assert args.checkpoints is None   # an absent flag must not override PULSE_CHECKPOINTS


def test_checkpoint_settings_from_env_and_flags():
    keys = [_pub(str(i)) for i in range(4)]
    env = {
        "PULSE_WITNESSES": ",".join(keys),
        "PULSE_CHECKPOINTS": "on",
        "PULSE_CHECKPOINT_GENESIS_MS": "1000",
        "PULSE_CHECKPOINT_PEERS": "127.0.0.1:9101, tcp://10.0.0.2:9100",
    }
    config = NodeConfig.from_env(env, checkpoints=None)
    assert config.checkpoints and config.checkpoint_genesis_ms == 1000
    assert config.epoch_length_ms == 60_000
    assert config.checkpoint_peers == ("127.0.0.1:9101", "tcp://10.0.0.2:9100")
    config = NodeConfig.from_env({**env, "PULSE_EPOCH_MS": "500"}, epoch_ms=250)
    assert config.epoch_length_ms == 250   # the flag wins
    assert not NodeConfig.from_env({**env, "PULSE_CHECKPOINTS": "0",
                                    "PULSE_CHECKPOINT_GENESIS_MS": "",
                                    "PULSE_CHECKPOINT_PEERS": ""}).checkpoints


@pytest.mark.parametrize("kwargs, message", [
    ({"checkpoints": True, "checkpoint_genesis_ms": 0}, "witness keys"),
    ({"witnesses": ("W",), "checkpoints": True}, "genesis time"),
    ({"witnesses": ("W",), "checkpoints": True, "checkpoint_genesis_ms": 0, "epoch_ms": 0},
     "epoch_ms"),
    ({"witnesses": ("W",), "epoch_ms": 100}, "need --checkpoints"),
    ({"witnesses": ("W",), "checkpoint_genesis_ms": 0}, "need --checkpoints"),
    ({"witnesses": ("W",), "checkpoints": True, "checkpoint_genesis_ms": 0,
      "checkpoint_peers": ("no-port",)}, "HOST:PORT"),
])
def test_invalid_checkpoint_settings_stop_the_daemon(kwargs, message):
    if kwargs.get("witnesses") == ("W",):
        kwargs = {**kwargs, "witnesses": (_pub("w"),)}
    with pytest.raises(ValueError, match=message):
        NodeConfig(**kwargs)
    with pytest.raises(ValueError, match="PULSE_CHECKPOINTS"):
        NodeConfig.from_env({"PULSE_CHECKPOINTS": "maybe"})


def test_genesis_is_shared_by_configuration_only():
    keys = [_pub(str(i)) for i in range(3)]
    g = genesis_checkpoint(1, keys, None, 1000, 500)
    assert g == genesis_checkpoint(1, list(reversed(keys)), None, 1000, 500)
    assert g.epoch == 0 and g.parent is None
    for other in [genesis_checkpoint(2, keys, None, 1000, 500),
                  genesis_checkpoint(1, keys[:2], None, 1000, 500),
                  genesis_checkpoint(1, keys, 3, 1000, 500),
                  genesis_checkpoint(1, keys, None, 1001, 500),
                  genesis_checkpoint(1, keys, None, 1000, 501)]:
        assert other.cid != g.cid


def test_witness_memory_round_trips(tmp_path):
    path = str(tmp_path / "w.cbor.checkpoint")
    assert store.load_witness_memory(path) is None
    store.save_witness_memory(path, (3, 4))
    assert store.load_witness_memory(path) == (3, 4)
    (tmp_path / "bad").write_bytes(canonical.encode({"kind": "checkpoint-witness",
                                                     "source": -1, "target": 2}))
    with pytest.raises(store.StoreError):
        store.load_witness_memory(str(tmp_path / "bad"))


# -- the epoch duty --------------------------------------------------------------------------


def _duty(tag: str, keys, *, priv=None, persisted=None, saved=None):
    genesis = genesis_checkpoint(1, keys, None, 0, 100)
    gadget = FinalityGadget(genesis, keys)
    priv = priv or _priv(tag)
    account = AccountNode(priv, crypto.public_from_private(priv))
    p2p = AsyncioP2PNode(account=account, gadget=gadget)
    witness = CheckpointWitness(priv)
    witness.last = persisted
    duty = CheckpointDuty(p2p, genesis_ms=0, epoch_ms=100, witness=witness,
                          persist=None if saved is None else saved.append)
    return duty, p2p, gadget


def test_every_daemon_builds_the_same_target_and_converges_on_evidence():
    keys = sorted(_pub(str(i)) for i in range(4))
    a, _, ga = _duty("a", keys)
    b, _, gb = _duty("b", keys)
    assert a.target(5).cid == b.target(5).cid
    assert a.target(5).state == epoch_state(1, 5)
    g = ga.genesis
    cheat = _priv("3")
    ev = prove_vote_slashing(sign_vote(cheat, g, g.child("a")), sign_vote(cheat, g, g.child("b")),
                             reporter="r")
    assert ga.add_evidence(ev)
    assert a.target(6).cid != b.target(6).cid       # only a knows the evidence
    assert a.target(1).witnesses == tuple(k for k in keys if k != _pub("3"))
    assert gb.add_evidence(ev)
    assert a.target(7).cid == b.target(7).cid       # converged again


def test_duty_votes_once_per_epoch_and_persists_before_sending():
    keys = sorted(_pub(str(i)) for i in range(4))
    saved = []
    duty, p2p, gadget = _duty("x", keys, priv=_priv("0"), saved=saved)

    async def run():
        assert await duty.tick(50) is None           # epoch 0: nothing to vote for
        vote = await duty.tick(150)                  # epoch 1
        assert vote is not None and vote.record["target"]["epoch"] == 1
        assert saved == [(0, 1)]
        assert await duty.tick(199) is None          # still epoch 1
        assert (await duty.tick(420)).record["target"]["epoch"] == 4

    asyncio.run(run())
    assert saved == [(0, 1), (0, 4)]


def test_a_vote_that_failed_to_send_is_retried_next_epoch():
    keys = sorted(_pub(str(i)) for i in range(4))
    duty, p2p, _ = _duty("retry", keys, priv=_priv("0"))
    p2p.checkpoint_peers = [PeerAddress("127.0.0.1", 1)]
    delivered, failures = [], [1]

    async def send(peer, vote, *, checkpoints=()):
        if failures:
            failures.pop()
            raise P2PError("unreachable")
        delivered.append((vote.record["target"]["epoch"], [c.epoch for c in checkpoints]))
        return "kept"

    p2p.send_attestation = send

    async def run():
        await duty.tick(150)                         # epoch 1: the send fails
        assert delivered == []
        await duty.tick(250)                         # epoch 2: the epoch-1 vote goes first
        assert delivered == [(1, [1]), (2, [1, 2])]
        await duty.tick(350)                         # acknowledged votes are not resent
        assert [t for t, _ in delivered] == [1, 2, 3]

    asyncio.run(run())


def test_a_restarted_witness_never_signs_a_slashable_vote():
    keys = sorted(_pub(str(i)) for i in range(4))
    # It had voted 5 -> 6 before the restart; the fresh gadget knows only genesis.
    duty, _, _ = _duty("r", keys, priv=_priv("0"), persisted=(5, 6))

    async def run():
        assert await duty.tick(650) is None          # epoch 6: already voted
        assert await duty.tick(950) is None          # epoch 9: source would be genesis < 5

    asyncio.run(run())
    assert duty.witness.last == (5, 6)


def test_an_observer_daemon_does_not_vote():
    keys = sorted(_pub(str(i)) for i in range(4))
    duty, _, _ = _duty("observer", keys)
    assert asyncio.run(duty.tick(500)) is None


# -- double debits ---------------------------------------------------------------------------


def test_a_double_debit_makes_verifiable_evidence():
    _, k1, k2 = _twins()
    priv = _priv("cheat")
    a, b = _debit(priv, k1), _debit(priv, k2)
    ev = prove_vote_slashing(a, b, reporter="r")
    assert ev is not None and ev.offence == DOUBLE_DEBIT and verify_vote_slashing(ev)
    assert prove_vote_slashing(b, a, reporter="r").cid == ev.cid
    parsed = vote_slashing_from_record(canonical.decode(canonical.encode(ev.to_record())))
    assert parsed == ev and verify_vote_slashing(parsed)
    tampered = {**ev.vote_a["record"], "from_nonce": 1}
    assert not verify_vote_slashing(
        VoteSlashing(ev.author_pub, ev.offence, {**ev.vote_a, "record": tampered}, ev.vote_b, "r"))


def test_pairs_that_are_not_a_double_debit():
    _, k1, k2 = _twins()
    priv = _priv("cheat")
    a = _debit(priv, k1)
    assert prove_vote_slashing(a, _debit(priv, k1), "r") is None          # same knit, re-signed
    assert prove_vote_slashing(a, _debit(_priv("other"), k2), "r") is None  # another witness
    later = dict(a.record, knit="other", from_nonce=1)
    assert slashable_offence(a.record, later) is None                     # another nonce
    g = genesis_checkpoint(1, [_pub("0")], None, 0, 100)
    vote = sign_vote(priv, g, g.child("s1"))
    assert slashable_offence(a.record, vote.record) is None               # a vote and a debit
    assert slashable_offence(vote.record, a.record) is None


def test_an_honest_debit_witness_never_attests_two_knits_for_one_nonce():
    payer, k1, k2 = _twins()
    witness = DebitWitness(_priv("honest"), genesis={payer.pub: {"PLS": 100}})
    witness.attest_debit(k1)
    with pytest.raises(FinalityError):
        witness.attest_debit(k2)


def test_gadget_indexes_only_held_slots_and_slashes_once():
    _, k1, k2 = _twins()
    cheat, honest = _priv("cheat"), _priv("honest")
    keys = sorted(crypto.public_from_private(p) for p in (cheat, honest, _priv("c")))
    calls = []
    gadget = FinalityGadget(genesis_checkpoint(1, keys, None, 0, 100), keys,
                            on_slash=calls.append)
    assert gadget.observe_debit(_debit(cheat, k2), index=False) is None
    assert gadget.observe_debit(_debit(cheat, k1), index=False) is None   # nothing indexed
    assert gadget.observe_debit(_debit(cheat, k2), index=True) is None
    ev = gadget.observe_debit(_debit(cheat, k1), index=False)
    assert ev is not None and ev.offence == DOUBLE_DEBIT
    assert gadget.observe_debit(_debit(cheat, k1), index=False) is not None
    assert [e.offence for e in calls] == [DOUBLE_DEBIT]                    # the hook ran once
    outsider = _priv("outsider")
    assert gadget.observe_debit(_debit(outsider, k2), index=True) is None
    assert gadget.observe_debit(_debit(outsider, k1), index=False) is None  # not a witness
    forged = Attestation(_debit(honest, k1).record, crypto.public_from_private(honest), "00")
    assert gadget.observe_debit(forged, index=True) is None
    assert set(gadget.evidence) == {crypto.public_from_private(cheat)}
