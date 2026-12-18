"""Devnet chaos scenarios: partitions, latency and loss, crashes, clock skew, relay loss.

Each scenario runs a fresh multi-process devnet, injects faults through the chaos proxy
or by killing processes, heals, and then checks every registered invariant
(``tools/devnet/invariants.py``). They take minutes, so they only run when
``PULSE_DEVNET_CHAOS=1``: in the nightly / manually triggered ``devnet-chaos`` workflow.
"""

from __future__ import annotations

import asyncio
import copy
import os
import random
import time

import pytest

from knitweb.fabric.node import PEER_BACKOFF_MAX_S
from knitweb.p2p import AsyncioP2PNode, P2PError
from tools.devnet import Devnet, DevnetConfig, DevnetError, assert_invariants, check

pytestmark = [
    pytest.mark.devnet,
    pytest.mark.skipif(os.environ.get("PULSE_DEVNET_CHAOS") != "1",
                       reason="long devnet chaos scenarios: set PULSE_DEVNET_CHAOS=1"),
]

SEED = int(os.environ.get("PULSE_DEVNET_SEED", "400"))
ROUNDS = int(os.environ.get("PULSE_DEVNET_ROUNDS", "4"))  # the nightly job raises it


def _devnet(tmp_path, **overrides) -> Devnet:
    return Devnet(DevnetConfig(**({"autosave_s": 0.5} | overrides)), tmp_path / "devnet")


def _note(d: Devnet, name: str, **fields) -> str:
    return d.weave(name, {"kind": "note", "by": name, **fields})


def test_partitions_heal_to_one_cid_set(tmp_path):
    """Random two-way splits with writes on both sides; each side converges, then all do."""
    rng = random.Random(SEED)
    with _devnet(tmp_path) as d:
        for name in d.names:  # confirmed balance, so node payments below are real
            d.attest(d.pay(name, 100))
        for round_ in range(ROUNDS):
            names = d.names[:]
            rng.shuffle(names)
            cut = rng.randint(1, len(names) - 1)
            side_a, side_b = sorted(names[:cut]), sorted(names[cut:])
            d.partition(side_a, side_b)
            for name in d.names:
                _note(d, name, round=round_)
            d.settle(side_a)
            d.settle(side_b)
            assert not d.converged()
            # A payment across the partition fails at the proxy; inside a side it works.
            with pytest.raises(DevnetError) as refused:
                d.node_pay(side_a[0], side_b[0], 1, timestamp=round_)
            assert "overdraft" not in str(refused.value)
            bigger = side_a if len(side_a) > 1 else side_b
            knit = d.node_pay(bigger[0], bigger[1], 1, timestamp=round_)
            assert knit in d.node(bigger[1])["account"]["pending"]
            d.heal()
            assert_invariants(d)

        # One payer double-spends a nonce across two sides: at most one becomes spendable.
        d.partition(["n1", "n2"])
        first, second = d.double_spend("n1", "n4", 50)
        d.attest(first)
        d.attest(second)
        d.heal()
        assert_invariants(d)
        credited = [k for k, n in ((first, "n1"), (second, "n4"))
                    if k in d.node(n)["account"]["changes"]]
        assert credited == [first]


def test_latency_and_message_loss(tmp_path):
    """Slow, lossy links: reconcile still converges every fabric; nothing forged gets in."""
    with _devnet(tmp_path) as d:
        d.degrade(latency_ms=40, jitter_ms=60, drop=0.15, drop_reply=0.15, seed=SEED)
        for i in range(ROUNDS + 2):
            for name in d.names:
                try:
                    _note(d, name, i=i)
                except (DevnetError, OSError):
                    pass  # an announce leg was lost; the record is still woven locally
        d.inject_forgeries("n3")
        d.settle(timeout=90)
        counters = d.status()["proxy"]["counters"]
        assert counters["dropped"] and counters["replies_dropped"]
        d.degrade()
        assert_invariants(d)


def test_rolling_crash_and_restart(tmp_path):
    """Every node is killed and restarted in turn while the others keep working."""
    with _devnet(tmp_path) as d:
        issued = []
        for name in d.names:
            knit = d.pay(name, 20)
            d.attest(knit)
            issued.append(d.job(name))
        for i, name in enumerate(d.names):
            _note(d, name, before="crash")
            d.saved()
            d.crash(name)
            other = d.names[(i + 1) % len(d.names)]
            _note(d, other, while_down=name)
            d.pay(other, 3, payer=1)  # credit that stays pending: no attestations
            d.restart(name)
            assert_invariants(d)
        # Escrow persisted across the restarts is still releasable by another owner.
        for i, entry in enumerate(issued):
            assert d.attest_work(entry, d.names[(i + 1) % len(d.names)]) == "released"
        assert_invariants(d)


def test_clock_skew(tmp_path):
    """Skewed proof clocks change no safety property and do not stop convergence.

    The offsets are far outside any plausible freshness window on purpose: this
    scenario does not choose or assert that window (an owner decision), only that a
    skewed node falls back safely.
    """
    with _devnet(tmp_path) as d:
        d.skew("n2", 3600)
        d.skew("n3", -3600)
        for name in d.names:
            _note(d, name, skewed=True)
        knit = d.pay("n2", 15)
        d.attest(knit)
        d.inject_forgeries("n2")
        d.inject_forgeries("n3")
        assert_invariants(d)
        d.saved()
        d.crash("n3")
        d.restart("n3")  # the skew is part of its spec, so it survives the restart
        assert d.node("n3")["skew_s"] == -3600
        _note(d, "n3", after="restart")
        assert_invariants(d)


def test_relay_failover(tmp_path):
    """With the first relay killed, relayed payments still arrive through the second."""
    with _devnet(tmp_path, relays=2) as d:
        d.crash("relay1")
        knit = d.pay("n2", 9, relay=True)
        assert knit in d.node("n2")["account"]["pending"]
        d.restart("relay1")
        d.crash("relay2")
        knit = d.pay("n3", 8, relay=True, payer=1)
        assert knit in d.node("n3")["account"]["pending"]
        assert_invariants(d)


def test_acknowledged_state_survives_a_crash(tmp_path):
    """A crash right after an acknowledgement loses neither the credit nor the escrow (#404).

    A long autosave period puts the crash deterministically inside the autosave window:
    only the persist-before-ack path can have saved the state. The sender nonce of the
    credit survives too, so a second knit for it is still refused after the restart.
    """
    with _devnet(tmp_path, nodes=3, relays=0, autosave_s=30) as d:
        twin = copy.deepcopy(d.payers[0])  # same key and nonce as the payer, for later
        d.pay("n2", 25)
        d.job("n3")
        d.crash("n2")
        d.crash("n3")
        d.restart("n2")
        d.restart("n3")
        violations = check(d)
        assert not violations["credits-durable"] and not violations["escrow-conserved"], \
            violations
        with pytest.raises(P2PError, match="duplicate-nonce"):
            asyncio.run(AsyncioP2PNode(account=twin).send_knit(
                d.address("n2"), d.pub("n2"), "PLS", 40, 2))
        assert_invariants(d)


def test_a_silent_peer_does_not_stall_the_reachable_side(tmp_path):
    """A blackholed n1 costs the others at most one dial deadline, never a stall (#405).

    During the blackhole a restarted n3 re-converges with n2 and n4, and a weave on n2
    returns within one dial deadline. After the heal, n1 catches up although its peers
    backed off from it.
    """
    with _devnet(tmp_path, nodes=4, relays=0) as d:
        for name in d.names:
            _note(d, name)
        d.settle()
        d.partition(["n1"], mode="blackhole")
        d.crash("n3")
        d.restart("n3")
        d.settle(["n2", "n3", "n4"], timeout=15)
        for i in range(2):
            start = time.monotonic()
            _note(d, "n2", seq=i)
            assert time.monotonic() - start < d.config.dial_timeout_s + 1.5
        d.settle(["n2", "n3", "n4"], timeout=15)
        d.heal()
        d.settle(timeout=PEER_BACKOFF_MAX_S + 15)
        assert_invariants(d)
