#!/usr/bin/env python3
"""In-process benchmark of cooperative verification (``docs/COOPERATIVE_VERIFICATION.md``).

``N`` :class:`~knitweb.fabric.coop.CoopVerifier` nodes in one process, ``B = ⌊N·f⌋`` of them
byzantine, one epoch of ``M`` signed fabric records with a share of bad ones (a broken author
signature). Real keys, real ECDSA, real canonical CIDs; delivery is a direct call.

* **before**: what every node does today (``FabricNode._ingest_signed``): recompute the CID and
  verify the author signature of every record.
* **after**: honest nodes run :class:`CoopVerifier`; byzantine nodes check nothing, attest every
  record assigned to them (bad ones too), never spot-check and never report fraud.

One epoch: every node receives every record, then every node's batch attestations reach every
honest node, then fraud evidence is gossiped until no new evidence appears, then the epoch's
checkpoint is finalised. A bad record is **detected** when no honest node holds it as
``final``. ``random``: bad records are random. ``grinding``: the author varies a nonce until the
record's slot lands on byzantine verifiers only (skipped when no slot has only byzantine
verifiers, for example when ``B < r``).

``--beacon`` adds the commit-reveal beacon (#431): every node is in the committee, records
arrive in epoch 1 and get their slots from the beacon of epoch 1, which exists only once every
member revealed (two epochs later). A grinding author can then only grind against the CID-only
slot, so its bad records land at random. Byzantine members reveal like the others (withholding
would only void the beacon, and every node would check everything). The run needs four rounds of
shares for its one epoch of records; in steady state each epoch has one round (``N − 1`` share
checks per node), so one round is counted.

Signature checks and CID recomputes are exact counts; CPU time is ``time.process_time`` and
varies by machine. Each node runs with its own verified-signature cache (``crypto._verified``),
as it would in its own process, so one node's check never answers another's. ``python3 tools/coop_bench.py`` prints the table; ``--json`` the raw rows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from knitweb.core import canonical, crypto  # noqa: E402
from knitweb.fabric import coop  # noqa: E402
from knitweb.fabric.attest import Attestation  # noqa: E402

AUTHORS = 4


def _key(seed: int, label: str) -> tuple[str, str]:
    priv = hashlib.sha256(f"coop-bench|{seed}|{label}".encode()).hexdigest()
    return priv, crypto.public_from_private(priv)


def _signed(priv: str, record: dict) -> str:
    return crypto.sign(priv, coop.RECORD_TAG + canonical.encode(record))


def make_records(seed: int, m: int, bad_bps: int, grind=None) -> list[tuple[str, dict, str, bool]]:
    """``m`` envelopes ``(author, record, sig, bad)``; a bad one carries a signature over other
    bytes. ``grind(cid)`` (grinding mode) must accept a bad record's CID; the nonce is varied."""
    rng = random.Random(seed)
    authors = [_key(seed, f"author{i}") for i in range(AUTHORS)]
    out = []
    for i in range(m):
        priv, pub = authors[i % AUTHORS]
        bad = rng.randrange(coop.BPS) < bad_bps
        record = {"kind": "bench-record", "n": i, "nonce": 0, "body": "x" * 200}
        if bad and grind is not None:
            while not grind(canonical.cid(record)):
                record["nonce"] += 1
        sig = _signed(priv, {"forged": i} if bad else record)
        out.append((pub, record, sig, bad))
    return out


def baseline(records) -> dict:
    """Today's work per node: one CID recompute and one signature check per record."""
    saved, crypto._verified = crypto._verified, OrderedDict()   # a fresh node's cache
    try:
        start = time.process_time()
        for author, record, sig, _ in records:
            canonical.cid(record)
            coop.envelope_ok(author, record, sig)
        cpu = time.process_time() - start
    finally:
        crypto._verified = saved
    return {"sig_checks": len(records), "cids": len(records), "cpu_ms": cpu * 1000}


def _byzantine_batches(priv, pub, assign, records, config, beacon=None) -> list[Attestation]:
    """A lazy liar: attest every record assigned to this key without checking it."""
    address = crypto.address(pub)
    entries = sorted(
        coop.envelope_id(canonical.cid(rec), author, sig)
        for author, rec, sig, _ in records if pub in assign(canonical.cid(rec), beacon)
    )
    out = []
    for i in range(0, len(entries), config.batch_max):
        body = {"kind": coop.RECORDS_VERIFIED_KIND, "network": config.network,
                "witness": address, "batch": entries[i:i + config.batch_max]}
        out.append(Attestation(body, pub, crypto.sign(priv, canonical.encode(body))))
    return out


def run(n: int, byzantine_bps: int, *, m: int = 2000, bad_bps: int = 200, mode: str = "random",
        config: coop.CoopConfig = coop.CoopConfig(), seed: int = 1,
        beacon: bool = False) -> dict | None:
    """One scenario; None in grinding mode when no slot has only byzantine verifiers."""
    keys = [_key(seed, f"node{i}") for i in range(n)]
    pubs = [pub for _, pub in keys]
    order = list(range(n))
    random.Random(seed).shuffle(order)
    b = n * byzantine_bps // coop.BPS
    byz = set(order[:b])
    assign = coop.assignment(frozenset(pubs), config.replication)
    byz_keys = {pubs[i] for i in byz}
    grind = None
    if mode == "grinding":
        target = {slot for slot in range(coop.SLOTS) if assign.of_slot(slot) <= byz_keys}
        if not target:   # no slot has only byzantine verifiers: nothing to grind for
            return None
        grind = lambda cid: coop.slot_of(cid) in target  # noqa: E731
    records = make_records(seed, m, bad_bps, grind)

    committee = pubs if beacon else None
    honest = {i: coop.CoopVerifier(keys[i][0], pubs, config, committee=committee,
                                   seed=hashlib.sha256(f"spot|{seed}|{i}".encode()).digest())
              for i in range(n) if i not in byz}
    members = {i: coop.CoopVerifier(keys[i][0], pubs, config, committee=committee)
               for i in byz} if beacon else {}   # byzantine keys only share
    cpu = {i: 0.0 for i in honest}
    caches = {i: OrderedDict() for i in honest}   # one verified-signature cache per node

    def timed(i, fn, *args):
        saved, crypto._verified = crypto._verified, caches[i]
        start = time.process_time()
        try:
            return fn(*args)
        finally:
            cpu[i] += time.process_time() - start
            crypto._verified = saved

    def epoch(t: int) -> None:                                   # beacon shares of epoch t
        for node in (*honest.values(), *members.values()):
            node.epoch = t
        shares = [node.share() for node in (*honest.values(), *members.values())]
        for att in shares:
            for i, node in honest.items():
                timed(i, node.add_share, att)

    if beacon:
        epoch(0)
        epoch(1)
    for author, record, sig, _ in records:                       # 1. records arrive
        for i, node in honest.items():
            timed(i, node.receive, author, record, sig)
    seed_of_epoch = None
    if beacon:                                                   # their beacon, two epochs on
        epoch(2)
        epoch(1 + coop.BEACON_DELAY)
        seed_of_epoch = next(iter(honest.values())).beacons[1]
    bad_eids = [coop.envelope_id(canonical.cid(rec), a, sig)
                for a, rec, sig, is_bad in records if is_bad]
    direct = sum(1 for eid in bad_eids
                 if any(node.records[eid].checked is False for node in honest.values()))
    batches = []
    for i in byz:
        batches += _byzantine_batches(keys[i][0], pubs[i], assign, records, config,
                                      seed_of_epoch)
    gossiped: set[int] = set()
    rounds = 0
    while True:                                                  # 2. batches and evidence
        batches += [att for i, node in honest.items() for att in timed(i, node.flush)]
        evidence = [ev for node in honest.values() for ev in node.outbox if id(ev) not in gossiped]
        if not batches and not evidence:
            break
        rounds += 1
        for att in batches:
            for i, node in honest.items():
                timed(i, node.add_attestation, att)
        for ev in evidence:
            gossiped.add(id(ev))
            for i, node in honest.items():
                timed(i, node.add_evidence, ev)
        batches = []
    for i, node in honest.items():                               # 3. checkpoint finalised
        if beacon:
            node.epoch = 2 + coop.BEACON_DELAY + 1
            node.finalise(node.epoch)
        else:
            node.finalise(1)

    bad = [canonical.cid(rec) for _, rec, _, is_bad in records if is_bad]
    good = [canonical.cid(rec) for _, rec, _, is_bad in records if not is_bad]
    missed = sum(1 for cid in bad
                 if any(node.status(cid).state == coop.FINAL for node in honest.values()))
    final_good = sum(1 for cid in good
                     if all(node.status(cid).state == coop.FINAL for node in honest.values()))
    rounds_of_shares = 2 + coop.BEACON_DELAY if beacon else 1
    per_node = [
        {"sig_checks": node.stats["record_checks"] + node.stats["batch_checks"]
         + 2 * node.stats["evidence_checks"] + node.stats["share_checks"] // rounds_of_shares,
         "record_checks": node.stats["record_checks"],
         "share_checks": node.stats["share_checks"] // rounds_of_shares,
         "batch_checks": node.stats["batch_checks"], "signs": node.stats["signs"],
         "cids": node.stats["cids"], "cpu_ms": cpu[i] * 1000}
        for i, node in honest.items()
    ]
    before = baseline(records)
    mean = {k: sum(row[k] for row in per_node) / len(per_node) for k in per_node[0]}
    predicted = coop.undetected_risk(n, byzantine_bps, config.replication, config.spot_bps,
                                     grinding=(mode == "grinding" and not beacon))
    return {
        "n": n, "byzantine": b, "mode": mode, "beacon": beacon, "records": m, "bad": len(bad),
        "r": config.replication, "k": config.quorum, "s_bps": config.spot_bps,
        "before": before, "after_mean": mean,
        "after_max_sig_checks": max(row["sig_checks"] for row in per_node),
        "sig_ratio": mean["sig_checks"] / before["sig_checks"],
        "cpu_ratio": mean["cpu_ms"] / before["cpu_ms"],
        "target_ratio": config.replication / n + config.spot_bps / coop.BPS,
        "detected": (len(bad) - missed) / len(bad) if bad else 1.0,
        "direct": direct / len(bad) if bad else 1.0,
        "rounds": rounds,
        "predicted_detection": float(1 - predicted),
        "good_final": final_good / len(good) if good else 1.0,
    }


def _table(rows: list[dict]) -> str:
    head = ("| N | byz | mode | seed | sig checks/node before → after | ratio | target r/N+s "
            "| CPU ratio | caught by own checks | predicted | not final (detected) | good final |")
    lines = [head, "|" + "---|" * 12]
    for row in rows:
        lines.append(
            f"| {row['n']} | {row['byzantine']} | {row['mode']} | "
            f"{'beacon' if row.get('beacon') else 'CID'} | {row['before']['sig_checks']} → "
            f"{row['after_mean']['sig_checks']:.0f} | {row['sig_ratio']:.1%} | "
            f"{row['target_ratio']:.1%} | {row['cpu_ratio']:.1%} | {row['direct']:.1%} | "
            f"{row['predicted_detection']:.2%} | {row['detected']:.1%} of {row['bad']} | "
            f"{row['good_final']:.1%} |"
        )
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--nodes", default="10,30,100")
    ap.add_argument("--byzantine-bps", default="0,1000,3000")
    ap.add_argument("--records", type=int, default=2000)
    ap.add_argument("--bad-bps", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--beacon", choices=("off", "on", "both"), default="off",
                    help="seed the slots with the commit-reveal beacon (#431)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    beacons = {"off": (False,), "on": (True,), "both": (False, True)}[args.beacon]
    rows = []
    for f in (int(x) for x in args.byzantine_bps.split(",")):
        for n in (int(x) for x in args.nodes.split(",")):
            for mode in ("random", "grinding"):
                for beacon in beacons:
                    row = run(n, f, m=args.records, bad_bps=args.bad_bps, mode=mode,
                              seed=args.seed, beacon=beacon)
                    if row is not None:
                        rows.append(row)
    print(json.dumps(rows, indent=2) if args.json else _table(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
