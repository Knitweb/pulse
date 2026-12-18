"""Scenario 2 (demos/p2p_strength, part of #400): cooperative verification savings, live.

The same workload -- every node weaves the same number of records into the fabric -- runs
twice on a fresh devnet: once with cooperative verification (``coop``, #430/#435/#446) off,
once on. With coop on, each fabric checks the author signatures of only its assigned share of
records (``r`` verifiers per record, plus a small spot check) and weaves the rest once the
assigned verifiers' batches arrive. Both runs print the real ECDSA verification count of every
node process (``core.crypto``'s cache misses), measured live in this run, not pasted from an
earlier one. A forged record is injected in both runs; neither run ever holds it.
"""

from __future__ import annotations

import time

from . import common  # noqa: F401
from knitweb.fabric.coop import BEACON_DELAY
from tools.devnet import Devnet, DevnetConfig

NODES = {"full": 10, "ci": 6}
RECORDS = {"full": 50, "ci": 12}
COOP_EPOCH_S = {"full": 5, "ci": 2}


def _run_once(base, nodes: int, records: int, coop: bool, coop_epoch_s: int) -> dict:
    config = DevnetConfig(nodes=nodes, relays=0, autosave_s=0.5, coop=coop,
                          coop_epoch_s=coop_epoch_s)
    with Devnet(config, base) as d:
        # Both runs wait as long before weaving: with the beacon on, the committee's first
        # commits must be out so a record of an epoch without commits is not checked by all.
        time.sleep(2 * config.coop_epoch_s)
        start = time.monotonic()
        for i in range(records):
            for name in d.names:
                d.weave(name, {"kind": "note", "by": name, "i": i})
        forged = d.inject_forgeries(d.names[1])
        total = nodes * records
        d.wait_until(lambda: all(len(c) >= total for c in d.cid_sets().values()),
                     timeout=60 + total // 5, what="every record on every node")
        d.settle(timeout=60)
        seconds = time.monotonic() - start
        # Both runs idle as long afterwards: the forged record waits out its window either way.
        time.sleep((BEACON_DELAY + 2) * config.coop_epoch_s + 1)
        if coop:
            d.wait_until(lambda: not any(s["fabric"]["parked"] for s in d.snapshot().values()),
                         timeout=60, what="no parked records")
        status = d.snapshot()
        held = set().union(*d.cid_sets().values())
        assert not held & d.ledger.forged["cids"], "no forged record should be held anywhere"
        _ = forged
        return {"status": status, "seconds": seconds, "held": len(held)}


def run(scale: str = "full") -> dict:
    nodes = NODES.get(scale, NODES["full"])
    records = RECORDS.get(scale, RECORDS["full"])
    coop_epoch_s = COOP_EPOCH_S.get(scale, COOP_EPOCH_S["full"])
    total = nodes * records
    print("-- scenario 2: cooperative verification savings, live --")
    print(f"{nodes} nodes weave {records} records each ({total} total), run twice: coop off, "
          f"then coop on; signature-check counts below are measured live in this run")
    off = _run_once(None, nodes, records, coop=False, coop_epoch_s=coop_epoch_s)
    on = _run_once(None, nodes, records, coop=True, coop_epoch_s=coop_epoch_s)

    rows = []
    for name in sorted(on["status"]):
        a, b = off["status"][name], on["status"][name]
        stats = b["coop"] or {}
        record_off = a["fabric"]["metrics"].get("record_sig_checks", 0)
        record_on = (stats.get("record_checks", 0) + stats.get("batch_checks", 0)
                    + stats.get("share_checks", 0) + 2 * stats.get("evidence_checks", 0)
                    + b["fabric"]["metrics"].get("record_sig_checks", 0))
        rows.append((name, a["ecdsa"] + a.get("ecdh", 0), b["ecdsa"] + b.get("ecdh", 0),
                     record_off, record_on))

    def mean(i: int) -> float:
        return sum(r[i] for r in rows) / len(rows)

    record_off_mean, record_on_mean = mean(3), mean(4)
    all_off_mean, all_on_mean = mean(1), mean(2)
    print(f"{nodes} nodes, {total} records; per node, coop off -> on: record-path signature "
          f"checks {record_off_mean:.0f} -> {record_on_mean:.0f} "
          f"({record_on_mean / record_off_mean:.0%} of the off case), all ECDSA "
          f"verifications and ECDH of the process {all_off_mean:.0f} -> {all_on_mean:.0f} "
          f"({all_on_mean / all_off_mean:.0%}); all records everywhere after "
          f"{off['seconds']:.1f} s -> {on['seconds']:.1f} s")
    for row in rows:
        print("  {}: process {} -> {}, record-path checks {} -> {}".format(*row))
    assert off["held"] >= total and on["held"] >= total
    for status in on["status"].values():
        assert status["fabric"]["parked"] == 0

    return {
        "nodes": nodes, "records_per_node": records, "total_records": total,
        "record_checks_off_mean": record_off_mean, "record_checks_on_mean": record_on_mean,
        "record_checks_ratio": record_on_mean / record_off_mean,
        "process_pubkey_ops_off_mean": all_off_mean, "process_pubkey_ops_on_mean": all_on_mean,
        "seconds_off": off["seconds"], "seconds_on": on["seconds"],
        "held_off": off["held"], "held_on": on["held"],
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    summary = common.run_and_record("coop_verification", run, args.scale, args.out)
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
