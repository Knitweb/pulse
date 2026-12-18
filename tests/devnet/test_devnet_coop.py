"""Devnet scenario: cooperative verification in running fabrics (#430).

The same workload runs twice on a fresh devnet, with ``coop`` off and on. With coop on each
fabric checks the author signatures of its share of records only (``r = 3`` assigned
verifiers per record and a 5 % spot check), and weaves the rest once the assigned verifiers'
batches arrive. The scenario reports the ECDSA verifications of each node process (the
verified-signature cache misses) and checks that every node still holds every record and no
forged one. It starts two devnets, so it runs with the chaos scenarios
(``PULSE_DEVNET_CHAOS=1``); ``PULSE_DEVNET_COOP_NODES`` and ``PULSE_DEVNET_COOP_RECORDS``
(per node) size it.
"""

from __future__ import annotations

import os
import time

import pytest

from knitweb.fabric.coop import BEACON_DELAY
from tools.devnet import Devnet, DevnetConfig

pytestmark = [
    pytest.mark.devnet,
    pytest.mark.skipif(os.environ.get("PULSE_DEVNET_CHAOS") != "1",
                       reason="two full devnets: set PULSE_DEVNET_CHAOS=1"),
]

NODES = int(os.environ.get("PULSE_DEVNET_COOP_NODES", "10"))
RECORDS = int(os.environ.get("PULSE_DEVNET_COOP_RECORDS", "50"))


def _run(base, coop: bool) -> dict:
    config = DevnetConfig(nodes=NODES, relays=0, autosave_s=0.5, coop=coop)
    with Devnet(config, base) as d:
        # Both runs wait as long before the first record: with the beacon, the committee's
        # first commits must be out (a record of an epoch without commits is checked by all).
        time.sleep(2 * config.coop_epoch_s)
        start = time.monotonic()
        for i in range(RECORDS):
            for name in d.names:
                d.weave(name, {"kind": "note", "by": name, "i": i})
        forged = d.inject_forgeries(d.names[1])
        total = NODES * RECORDS
        d.wait_until(lambda: all(len(c) >= total for c in d.cid_sets().values()),
                     timeout=60 + total // 5, what="every record on every node")
        d.settle(timeout=60)
        seconds = time.monotonic() - start
        # Both runs idle as long: the forged record waits for the beacon of its epoch
        # (BEACON_DELAY epochs) and two epochs more until its window closes and it is dropped,
        # and the idle reconcile rounds cost the same in both runs.
        time.sleep((BEACON_DELAY + 2) * config.coop_epoch_s + 1)
        if coop:
            d.wait_until(lambda: not any(s["fabric"]["parked"] for s in d.snapshot().values()),
                         timeout=60, what="no parked records")
        status = d.snapshot()
        held = set().union(*d.cid_sets().values())
        assert not held & d.ledger.forged["cids"]           # no forged record anywhere
        return {"status": status, "seconds": seconds, "held": len(held)}


def test_coop_cuts_ecdsa_checks_per_node(tmp_path):
    off = _run(tmp_path / "off", coop=False)
    on = _run(tmp_path / "on", coop=True)
    total = NODES * RECORDS
    rows = []
    for name in sorted(on["status"]):
        a, b = off["status"][name], on["status"][name]
        stats = b["coop"]
        record_off = a["fabric"]["metrics"].get("record_sig_checks", 0)
        record_on = (stats.get("record_checks", 0) + stats.get("batch_checks", 0)
                     + stats.get("share_checks", 0)
                     + 2 * stats.get("evidence_checks", 0)
                     + b["fabric"]["metrics"].get("record_sig_checks", 0))
        # Public-key work of the process: ECDSA verifications plus ECDH (#443).
        rows.append((name, a["ecdsa"] + a.get("ecdh", 0), b["ecdsa"] + b.get("ecdh", 0),
                     record_off, record_on))

    def mean(i):
        return sum(r[i] for r in rows) / len(rows)

    print(f"\n{NODES} nodes, {total} records; per node, coop off -> on: "
          f"record-path signature checks {mean(3):.0f} -> {mean(4):.0f} "
          f"({mean(4) / mean(3):.0%}), all ECDSA verifications and ECDH of the process "
          f"{mean(1):.0f} -> {mean(2):.0f} ({mean(2) / mean(1):.0%}); "
          f"all records everywhere after {off['seconds']:.0f} s -> {on['seconds']:.0f} s")
    for row in rows:
        print("  {}: process {} -> {}, records {} -> {}".format(*row))
    assert off["held"] >= total and on["held"] >= total
    for status in on["status"].values():
        assert status["fabric"]["parked"] == 0
    assert mean(4) < mean(3) * 0.7       # r/N + s = 35 %, plus batches and beacon shares
    assert mean(2) < mean(1)
