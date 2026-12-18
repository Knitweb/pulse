"""Protocol v2 (KIP-0002): activation at a finalised epoch, low-s as an ingest policy, and
witnessed issuance as a rule from that epoch.

The default must change nothing: with no activation epoch a node accepts both signature
spellings and credits rewards as before. With one, a *new* signature that a message introduces
must be low-s, while replay, snapshots and other history keep both forms.
"""
from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from knitweb.app.cli import NodeConfig, activation_start_lines
from knitweb.core import activation as act
from knitweb.core import canonical, crypto
from knitweb.core.activation import (
    MIN_MARGIN_MS,
    PROTOCOL_V2,
    Activation,
    low_s_required,
    near_warning,
    release_activation,
    signature_accepted,
    warning_level,
)
from knitweb.fabric.attest import Attestation
from knitweb.fabric.checkpoint import CheckpointWitness, FinalityGadget, sign_vote
from knitweb.fabric.coop import CoopConfig, CoopVerifier
from knitweb.ledger.finality import DebitWitness
from knitweb.ledger.knit import build, sign_from
from knitweb.ledger.lock import Lock, LockBook
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, catchup
from knitweb.p2p.checkpoint_duty import CheckpointDuty, epoch_state, genesis_checkpoint
from knitweb.p2p.wire import attestation_to_record, knit_to_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work

_N = crypto._ORDER
DAY_MS = 24 * 3600 * 1000


def high(sig: str) -> str:
    """The high-s twin of a low-s signature."""
    r, s = decode_dss_signature(bytes.fromhex(sig))
    assert s <= crypto._HALF_ORDER
    return encode_dss_signature(r, _N - s).hex()


def _priv(tag: str) -> str:
    return hashlib.sha256(f"protocol-v2:{tag}".encode()).hexdigest()


PRIVS = [_priv(str(i)) for i in range(4)]
KEYS = sorted(crypto.public_from_private(p) for p in PRIVS)


def _gadget() -> FinalityGadget:
    return FinalityGadget(genesis_checkpoint(1, KEYS, None, 0, 100), KEYS, network=1)


def _finalise(gadget: FinalityGadget, epochs: int, privs) -> None:
    witnesses = [CheckpointWitness(p, network=1) for p in privs]
    for epoch in range(1, epochs + 1):
        source = gadget.last_justified
        target = gadget.propose(source, epoch_state(1, epoch))
        gadget.add_checkpoint(target)
        for w in witnesses:
            gadget.add_vote(w.vote(source, target))


def _node(activation: "Activation | None", finalised: int = 0, **kw) -> AsyncioP2PNode:
    """A node whose gadget has finalised epoch ``finalised`` (three of four witnesses voted)."""
    gadget = _gadget()
    if finalised:
        _finalise(gadget, finalised + 1, PRIVS[:3])
        assert gadget.last_finalised.epoch == finalised
    node = AsyncioP2PNode(account=AccountNode(), gadget=gadget, **kw)
    node.activation = activation
    return node


# -- the table, the margin and the warnings (pure) ---------------------------------------------------


def test_the_release_table_is_inactive_by_default():
    assert release_activation(1).epoch(PROTOCOL_V2) is None and not release_activation(1).configured
    assert not release_activation(77).configured          # an unlisted network has nothing active
    assert act.RELEASE_MS is None and act.RELEASE_ACTIVATION[1] == {PROTOCOL_V2: None}
    assert not Activation().active(PROTOCOL_V2, 10**9)
    assert not low_s_required(None, 10**9) and not low_s_required(Activation(), 10**9)


def test_a_feature_is_active_from_its_finalised_epoch_on():
    a = Activation({PROTOCOL_V2: 100})
    assert [a.active(PROTOCOL_V2, e) for e in (0, 99, 100, 101)] == [False, False, True, True]
    assert low_s_required(a, 100) and not low_s_required(a, 99)
    assert Activation({PROTOCOL_V2: 0}).active(PROTOCOL_V2, 0)


def test_the_table_is_validated():
    for bad in ({"nope": 1}, {PROTOCOL_V2: -1}, {PROTOCOL_V2: True}, {PROTOCOL_V2: 1.5}, {PROTOCOL_V2: "9"}):
        with pytest.raises(ValueError):
            Activation(bad)
    with pytest.raises(ValueError):
        Activation({}, released_ms=-1)
    assert release_activation(1, {PROTOCOL_V2: 5}).epoch(PROTOCOL_V2) == 5   # the operator's entry wins
    assert release_activation(1, {PROTOCOL_V2: None}, released_ms=3).released_ms == 3


def test_the_epoch_must_be_a_week_of_epochs_after_the_release():
    epoch_ms, genesis, released = 60_000, 1_000_000, 5_000_000
    week = MIN_MARGIN_MS // epoch_ms                       # 10,080 epochs of one minute
    first = (released + MIN_MARGIN_MS - genesis + epoch_ms - 1) // epoch_ms
    ok = Activation({PROTOCOL_V2: first}, released)
    assert ok.problems(checkpoints=True, genesis_ms=genesis, epoch_ms=epoch_ms) == []
    early = Activation({PROTOCOL_V2: first - 1}, released)
    (problem,) = early.problems(checkpoints=True, genesis_ms=genesis, epoch_ms=epoch_ms)
    assert "less than a week" in problem and f"at least epoch {first}" in problem
    assert week == 10_080
    # An unset table never has a problem, and a set one needs its release time.
    assert Activation().problems(checkpoints=False, genesis_ms=None, epoch_ms=epoch_ms) == []
    assert "release time" in Activation({PROTOCOL_V2: first}).problems(
        checkpoints=True, genesis_ms=genesis, epoch_ms=epoch_ms)[0]


def test_an_activation_epoch_without_checkpoints_is_refused_with_a_clear_message():
    (problem,) = Activation({PROTOCOL_V2: 10}, 0).problems(checkpoints=False, genesis_ms=None, epoch_ms=60_000)
    assert "--checkpoints" in problem and "witnessed issuance" in problem
    with pytest.raises(ValueError, match="--checkpoints"):
        NodeConfig(activation=("protocol_v2=100000",), released_ms=0)
    with pytest.raises(ValueError, match="a week"):          # with checkpoints, but too soon
        NodeConfig(activation=("protocol_v2=5",), released_ms=0, witnesses=tuple(KEYS),
                   checkpoints=True, checkpoint_genesis_ms=0)
    with pytest.raises(ValueError, match="release time"):    # no release time, no margin check
        NodeConfig(activation=("protocol_v2=100000",), witnesses=tuple(KEYS), checkpoints=True,
                   checkpoint_genesis_ms=0)


def test_the_default_config_has_no_activation_and_the_flags_parse():
    cfg = NodeConfig()
    assert cfg.activation == () and cfg.released_ms is None
    assert not cfg.activation_table(1).configured
    ok = dict(released_ms=0, witnesses=tuple(KEYS), checkpoints=True, checkpoint_genesis_ms=0)
    cfg = NodeConfig(activation=("protocol_v2=100000",), **ok)
    assert cfg.activation == ((PROTOCOL_V2, 100000),) and cfg.activation_table(1).epoch(PROTOCOL_V2) == 100000
    env = {"PULSE_ACTIVATION": "protocol_v2=100000", "PULSE_RELEASED_MS": "0",
           "PULSE_WITNESSES": ",".join(KEYS), "PULSE_CHECKPOINTS": "1", "PULSE_CHECKPOINT_GENESIS_MS": "0"}
    assert NodeConfig.from_env(env).activation == ((PROTOCOL_V2, 100000),)
    assert NodeConfig(activation={PROTOCOL_V2: None}).activation == ((PROTOCOL_V2, None),)   # "none" clears
    assert NodeConfig(activation=("protocol_v2=none",)).activation_table(1).epoch(PROTOCOL_V2) is None
    for bad in ("protocol_v2", "protocol_v2=soon", "other=1", "=1"):
        with pytest.raises(ValueError):
            NodeConfig(activation=(bad,))


def test_the_near_warning_is_pure_and_levels_only_rise():
    epoch_ms = 60_000
    assert near_warning(PROTOCOL_V2, None, 0, epoch_ms) is None
    assert near_warning(PROTOCOL_V2, 100, 100, epoch_ms) is None          # already active
    assert near_warning(PROTOCOL_V2, 10_000_000, 0, epoch_ms) is None     # far away
    text = near_warning(PROTOCOL_V2, 1_000, 0, epoch_ms)                  # 1,000 minutes
    assert text.startswith("WARNING") and "1000 epoch(s)" in text and "16 h 40 min" in text
    week = act.WARN_AT_MS[0]
    levels = [warning_level(ms) for ms in (week + 1, week, 3 * DAY_MS, DAY_MS, 3_600_000, 1, 0, -5)]
    assert levels == [None, 0, 1, 2, 4, 4, None, None]
    assert [warning_level(ms) for ms in range(week, 0, -week // 50)] == sorted(
        [warning_level(ms) for ms in range(week, 0, -week // 50)])


def test_start_lines_warn_loudly_when_a_node_cannot_be_credited_or_the_epoch_is_near():
    a = Activation({PROTOCOL_V2: 1_000}, 0)
    kw = dict(checkpoints_genesis_ms=0, epoch_ms=60_000, now_ms=0)
    lines = activation_start_lines(a, witness_role=False, witness_peers=False, **kw)
    assert any("neither a witness nor has --witness-peer" in line for line in lines)
    assert any("activates at finalised epoch 1000" in line for line in lines)
    assert any("WARNING: protocol_v2 activates" in line for line in lines)    # within a week
    quiet = activation_start_lines(a, witness_role=True, witness_peers=False, **kw)
    assert not any("neither" in line for line in quiet)
    far = activation_start_lines(Activation({PROTOCOL_V2: 10**7}, 0), witness_role=True,
                                 witness_peers=False, **kw)
    assert len(far) == 1                                                       # no warning yet
    late = activation_start_lines(a, witness_role=True, witness_peers=True, checkpoints_genesis_ms=0,
                                  epoch_ms=60_000, now_ms=2_000 * 60_000)
    assert any("active by the wall clock" in line for line in late)
    assert activation_start_lines(Activation(), witness_role=False, witness_peers=False, **kw) == []


def test_the_duty_announces_each_threshold_and_the_switch_once():
    node = _node(Activation({PROTOCOL_V2: 5}))
    duty = CheckpointDuty(node, genesis_ms=0, epoch_ms=3_600_000)        # one-hour epochs
    first = duty.activation_notices()
    assert len(first) == 1 and first[0].startswith("WARNING")           # 5 h left: inside the 6 h level
    assert duty.activation_notices() == []                               # once per level
    _finalise(node.gadget, 5, PRIVS[:3])                                 # finalised epoch 4: 1 h left
    (second,) = duty.activation_notices()
    assert "1 epoch(s)" in second
    _finalise_more(node.gadget, 1)
    (switch,) = duty.activation_notices()
    assert "is active from finalised epoch 5" in switch and duty.activation_notices() == []
    quiet = CheckpointDuty(_node(None), genesis_ms=0, epoch_ms=3_600_000)
    assert quiet.activation_notices() == []


def _finalise_more(gadget: FinalityGadget, n: int) -> None:
    witnesses = [CheckpointWitness(p, network=1) for p in PRIVS[:3]]
    for w in witnesses:
        w.last = None
    start = gadget.last_justified.epoch
    for epoch in range(start + 1, start + 1 + n):
        source = gadget.last_justified
        target = gadget.propose(source, epoch_state(1, epoch))
        gadget.add_checkpoint(target)
        for w in witnesses:
            gadget.add_vote(w.vote(source, target))


# -- the rule: low-s at ingest, both forms as history ----------------------------------------------------


def test_signature_accepted_is_the_ingest_rule_and_verify_is_untouched():
    priv = _priv("signer")
    pub, msg = crypto.public_from_private(priv), b"a statement"
    low = crypto.sign(priv, msg)
    twin = high(low)
    kw = dict(finalised_epoch=100, activation_epoch=100)
    assert signature_accepted(pub, msg, low, context="ingest", **kw)
    assert not signature_accepted(pub, msg, twin, context="ingest", **kw)
    assert signature_accepted(pub, msg, twin, context="historical", **kw)
    assert signature_accepted(pub, msg, twin, context="ingest", finalised_epoch=99, activation_epoch=100)
    assert signature_accepted(pub, msg, twin, context="ingest", finalised_epoch=10**9, activation_epoch=None)
    assert crypto.verify(pub, msg, twin) and crypto.verify(pub, msg, low)   # history never changes
    assert crypto.is_high_s(twin) and not crypto.is_high_s(low)
    assert not crypto.is_high_s("zz") and not crypto.is_high_s(twin.upper())   # not well-formed: not high-s
    with pytest.raises(ValueError):
        signature_accepted(pub, msg, low, context="elsewhere", **kw)


def test_the_verified_signature_cache_cannot_carry_a_historical_pass_into_ingest():
    priv = _priv("cache")
    pub, msg = crypto.public_from_private(priv), b"cached"
    twin = high(crypto.sign(priv, msg))
    crypto.clear_caches()
    assert crypto.verify(pub, msg, twin) and crypto.verify(pub, msg, twin)   # the second one is a hit
    assert crypto.verify_cache_info()["hits"] >= 1
    assert not crypto.verify_ingest(pub, msg, twin, require_low_s=True)
    assert crypto.verify_ingest(pub, msg, twin, require_low_s=False)


def test_a_signature_and_its_twin_are_one_identity():
    priv = _priv("identity")
    low = crypto.sign(priv, b"x")
    assert crypto.signature_identity(low) == crypto.signature_identity(high(low)) == low
    assert crypto.signature_identity("not a signature") == "not a signature"


def _vote_message(priv: str, twin: bool, source, target) -> dict:
    att = sign_vote(priv, source, target, network=1)
    if twin:
        att = Attestation(att.record, att.author_pub, high(att.sig))
    return {"attestation": attestation_to_record(att), "checkpoints": []}


def test_a_pushed_high_s_vote_is_refused_from_the_activation_epoch_and_kept_before_it():
    # Witness 3 is the one that did not vote while the node finalised epochs 1..4.
    laggard = PRIVS[3]
    for activation, expect_refused in ((Activation({PROTOCOL_V2: 3}), True),    # finalised epoch 3: active
                                       (Activation({PROTOCOL_V2: 4}), False),   # not yet
                                       (None, False)):                          # the default
        node = _node(activation, finalised=3)
        gadget = node.gadget
        cps = {cp.epoch: cp for cp in gadget.checkpoints.values()}
        reply = node._handle_attestation(_vote_message(laggard, True, cps[3], cps[4]))
        if expect_refused:
            assert reply["kind"] == "error" and reply["code"] == "high-s-signature"
            low = node._handle_attestation(_vote_message(laggard, False, cps[3], cps[4]))
            assert low["kind"] == "attestation-ack" and low["status"] == "kept"   # its low-s twin is kept
        else:
            assert reply["kind"] == "attestation-ack" and reply["status"] == "kept"


def test_a_malformed_signature_is_left_to_the_existing_check():
    node = _node(Activation({PROTOCOL_V2: 0}))
    cps = {cp.epoch: cp for cp in node.gadget.checkpoints.values()}
    msg = _vote_message(PRIVS[3], False, cps[0], cps[0].child(epoch_state(1, 1)))
    msg["attestation"]["sig"] = "00"
    assert node._handle_attestation(msg)["code"] == "bad-attestation"   # not "high-s-signature"


def test_replay_of_high_s_votes_after_activation_still_finalises():
    server = _gadget()
    _finalise(server, 6, PRIVS)
    client = _gadget()
    final = client.last_finalised
    reply = catchup.sync_reply(server, {"network": 1, "after": final.epoch, "cid": final.cid})
    twins = 0
    for rec in reply["votes"]:
        rec["sig"] = high(rec["sig"])
        twins += 1
    assert twins == len(reply["votes"]) > 0
    node = _node(Activation({PROTOCOL_V2: 0}))
    node.gadget = client
    assert node.protocol_v2_active()
    assert catchup.apply_chain(client, reply) == twins                 # every high-s vote is kept
    assert client.last_finalised.cid == server.last_finalised.cid and client.last_finalised.epoch == 5


def test_a_knit_proposal_with_a_high_s_sender_signature_is_refused_from_the_activation_epoch():
    sender, receiver = AccountNode(genesis_balances={NATIVE: 100}), AccountNode()
    knit = sign_from(build(sender.pub, receiver.pub, NATIVE, 10, 0, 1, sender.network), sender.priv)
    twin = knit.__class__(**{**knit.__dict__, "from_sig": high(knit.from_sig)})
    for activation, refused in ((Activation({PROTOCOL_V2: 0}), True), (None, False)):
        node = AsyncioP2PNode(account=receiver)
        node.activation = activation
        reply = node._handle_knit_proposal({"knit": knit_to_record(twin)})
        assert (reply.get("code") == "high-s-signature") is refused
        if not refused:
            assert reply["kind"] == "knit-accepted"   # before activation both spellings are accepted
    node = AsyncioP2PNode(account=receiver)
    node.activation = Activation({PROTOCOL_V2: 0})
    assert node._handle_knit_proposal({"knit": knit_to_record(knit)})["kind"] == "knit-accepted"   # low-s


def test_a_lock_request_and_a_release_claim_with_a_high_s_outer_signature_are_refused():
    owner_priv, owner_pub = crypto.generate_keypair()
    witness_priv = _priv("lock-witness")
    view = DebitWitness(witness_priv, network=1, genesis={owner_pub: {NATIVE: 100}})
    unsigned = Lock(owner_pub, 10, "attester-bond", 5, 0, 1, 1)
    lock = Lock(**{**unsigned.__dict__, "sig": crypto.sign(owner_priv, canonical.encode(unsigned.to_record()))})
    twin = Lock(**{**lock.__dict__, "sig": high(lock.sig)})
    for activation, refused in ((Activation({PROTOCOL_V2: 0}), True), (None, False)):
        node = AsyncioP2PNode(account=AccountNode())
        node.activation = activation
        node.lock_book = LockBook(DebitWitness(witness_priv, network=1, genesis={owner_pub: {NATIVE: 100}}))
        reply = node._handle_lock_request({"lock": twin.to_wire()})
        assert (reply.get("code") == "high-s-signature") is refused
        if not refused:
            assert reply["kind"] == "witness-attestation"
        else:   # the low-s original is debited
            assert node._handle_lock_request({"lock": lock.to_wire()})["kind"] == "witness-attestation"
    # The claim is checked before anything inside it: the outer signature is the one that is new.
    from types import SimpleNamespace
    node = AsyncioP2PNode(account=AccountNode())
    node.debit_witness, node.claim_check = view, SimpleNamespace(bonds=None)
    junk = Attestation({"kind": "pls-release-claim"}, owner_pub, high(crypto.sign(owner_priv, b"x")))
    node.activation = Activation({PROTOCOL_V2: 0})
    assert node._handle_issuance_claim({"claim": attestation_to_record(junk)})["code"] == "high-s-signature"
    node.activation = None
    assert node._handle_issuance_claim({"claim": attestation_to_record(junk)})["code"] != "high-s-signature"


def test_the_twin_of_a_batch_is_a_duplicate_for_cooperative_verification():
    privs = [_priv(f"coop{i}") for i in range(3)]
    pubs = [crypto.public_from_private(p) for p in privs]
    nodes = [CoopVerifier(p, pubs, CoopConfig(), seed=bytes([i]) * 32) for i, p in enumerate(privs)]
    peer = nodes[1]
    body = {"kind": "records-verified", "network": peer.config.network, "witness": peer.address,
            "batch": [crypto.sha256_hex(b"one envelope id")]}
    att = Attestation(body, peer.pub, crypto.sign(peer.priv, canonical.encode(body)))
    twin = Attestation(body, peer.pub, high(att.sig))
    assert nodes[0].add_attestation(att) == "kept"
    assert nodes[0].add_attestation(twin) == "duplicate"
    assert nodes[2].add_attestation(twin) == "kept" and nodes[2].add_attestation(att) == "duplicate"


# -- witnessed issuance as a rule from the activation epoch -------------------------------------------------


def _job():
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 1, "originator": "org-1",
                                    "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
                             originator_pub=pub)
    return job, execute(job, priv)


def test_a_released_reward_waits_for_the_witnesses_from_the_activation_epoch():
    flag = [False]
    outcomes = []
    for active in (False, True):
        flag[0] = active
        t = Treasury(attestations_required=1)
        t.witnessed_when = lambda: flag[0]
        consumer, worker = AccountNode(genesis_balances={NATIVE: 10**6}), AccountNode()
        job, proof = _job()
        iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1)
        attester = AccountNode()
        owners = {consumer.address: "c", worker.address: "w", attester.address: "a"}
        before = worker.balance(NATIVE)
        assert t.release(iss.cid, [attest_useful_work(job, proof, iss, attester.priv)], owners)
        outcomes.append((worker.balance(NATIVE) - before, t.witnessed, iss.cid in t.awaiting_witness))
    assert outcomes[0] == (iss.amount, False, False)       # before: credited at once, as ever
    assert outcomes[1] == (0, True, True)                  # from the epoch: held for the witnesses
    assert Treasury().witnessed is False and Treasury(witnessed=True).witnessed is True


def test_the_daemon_wires_the_gate_to_the_finalised_epoch(tmp_path):
    import asyncio
    from knitweb import store
    from knitweb.app.cli import run_node

    async def scenario():
        path = str(tmp_path / "wallet")
        store.save_node(AccountNode(), path)
        cfg = NodeConfig(witnesses=tuple(KEYS), checkpoints=True, checkpoint_genesis_ms=2**40,
                         epoch_ms=60_000, activation=("protocol_v2=100000",), released_ms=0)
        stop, ready, started = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(run_node(path, ("127.0.0.1", 0), config=cfg, ready=ready, stop=stop,
                                            on_start=started.append))
        await asyncio.wait_for(ready.wait(), 10)
        (p2p,) = started
        assert p2p.activation.epoch(PROTOCOL_V2) == 100000
        assert not p2p.protocol_v2_active() and not p2p.treasury.witnessed   # nothing changes before E
        assert p2p.treasury.bonded is not None and p2p.bonds is not None     # ready for the rule
        p2p.activation = Activation({PROTOCOL_V2: 0})
        assert p2p.protocol_v2_active() and p2p.treasury.witnessed
        assert not p2p.treasury.bonded("02" + "00" * 32)                     # only bonded attesters count
        stop.set()
        await asyncio.wait_for(task, 10)

    asyncio.run(scenario())


def test_a_default_daemon_has_no_activation_and_credits_as_before(tmp_path):
    import asyncio
    from knitweb import store
    from knitweb.app.cli import run_node

    async def scenario():
        path = str(tmp_path / "wallet")
        store.save_node(AccountNode(), path)
        stop, ready, started = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(run_node(path, ("127.0.0.1", 0), config=NodeConfig(), ready=ready,
                                            stop=stop, on_start=started.append))
        await asyncio.wait_for(ready.wait(), 10)
        (p2p,) = started
        assert p2p.activation is None and p2p.treasury.witnessed_when is None
        assert not p2p.treasury.witnessed and p2p.treasury.bonded is None and p2p.bonds is None
        assert p2p._high_s_refusal(high(crypto.sign(_priv("d"), b"x"))) is None
        stop.set()
        await asyncio.wait_for(task, 10)

    asyncio.run(scenario())


def test_a_daemon_configured_with_an_epoch_but_without_checkpoints_does_not_start(tmp_path):
    import asyncio
    from knitweb import store
    from knitweb.app import cli

    path = str(tmp_path / "wallet")
    store.save_node(AccountNode(), path)
    network = store.load_node(path).network
    # The release's own table can carry an epoch; the daemon then refuses to start without checkpoints.
    saved = dict(act.RELEASE_ACTIVATION)
    act.RELEASE_ACTIVATION = {network: {PROTOCOL_V2: 100_000}}
    try:
        with pytest.raises(ValueError, match="--checkpoints"):
            asyncio.run(cli.run_node(path, ("127.0.0.1", 0), config=NodeConfig()))
    finally:
        act.RELEASE_ACTIVATION = saved
