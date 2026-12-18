"""Devnet smoke scenario: five ``pulse node`` processes, a chaos proxy and a relay.

Runs in normal CI (under a minute). The longer fault scenarios are in
``test_devnet_chaos.py`` and run in the nightly devnet workflow.
"""

from __future__ import annotations

import pytest

from tools.devnet import Devnet, DevnetConfig, DevnetError, assert_invariants

pytestmark = pytest.mark.devnet


def test_devnet_smoke(tmp_path):
    config = DevnetConfig(nodes=5, relays=1, autosave_s=0.5,
                          plugins=("tests.devnet.status_plugin",))
    with Devnet(config, tmp_path / "devnet") as d:
        # A plugin module adds a status section on every node (the finality seam).
        assert d.node("n3")["example"] == {"name": "n3", "pending": 0}

        # Every node authors records; the fabrics converge on the union.
        for name in d.names:
            for i in range(2):
                d.weave(name, {"kind": "note", "by": name, "i": i})
        d.settle()

        # Credit is not spendable before its witness quorum.
        knit = d.pay("n1", 30)
        assert d.attest(knit, witnesses=list(range(d.config.quorum - 1)))[-1] == "pending"
        assert d.node("n1")["account"]["balance"] == 0
        with pytest.raises(DevnetError, match="overdraft"):
            d.node_pay("n1", "n2", 30)
        assert "confirmed" in d.attest(knit)
        assert d.node("n1")["account"]["balance"] == 30
        onward = d.node_pay("n1", "n2", 10)  # through the proxy
        assert onward in d.node("n2")["account"]["pending"]

        # A payment reaches a daemon through the local relay.
        relayed = d.pay("n3", 5, payer=1, relay=True)
        assert relayed in d.node("n3")["account"]["pending"]

        # An escrowed reward is released only by another owner's attestation.
        issued = d.job("n4")
        assert issued["cid"] in d.node("n4")["escrow"]["escrowed"]
        assert d.attest_work(issued, "n5") == "released"

        # Forged records are refused.
        answers = d.inject_forgeries("n2")
        assert answers["bad-sig-record"]["kind"] == "error"
        assert answers["bad-sig-proposal"]["kind"] == "error"
        assert answers["bad-sig-finalize"]["kind"] == "error"

        # A partition with writes on both sides, then heal: one CID set again.
        d.partition(["n1", "n2"])
        d.weave("n1", {"kind": "note", "side": "a"})
        d.weave("n4", {"kind": "note", "side": "b"})
        d.settle(["n1", "n2"])
        d.settle(["n3", "n4", "n5"])
        assert not d.converged()
        d.heal()

        # A crashed node restarts from its data dir and catches up.
        d.saved()
        d.crash("n4")
        d.weave("n5", {"kind": "note", "while": "n4 down"})
        d.restart("n4")
        assert_invariants(d)
        assert d.node("n4")["account"]["balance"] == 10 + issued["amount"]
