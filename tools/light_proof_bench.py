#!/usr/bin/env python3
"""Size and verification time of a light-client finality proof (#453, docs/LIGHT_CLIENT.md).

    python tools/light_proof_bench.py                      # the table in docs/LIGHT_CLIENT.md
    python tools/light_proof_bench.py --dump DIR           # also write each proof for the JS bench
    node tools/light_proof_bench.mjs DIR/*.json            # the same proofs in web/lightnode.js

Each row is a witness set of n keys with the default quorum and a state of `leaves` items (records
plus one feed head). The proof is for one record. Times are the median of `--repeat` runs, each
with the signature caches of ``core.crypto`` emptied first, as for a proof a client sees once.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from knitweb.core import canonical, crypto  # noqa: E402
from knitweb.fabric.checkpoint import Checkpoint, CheckpointWitness, FinalityGadget  # noqa: E402
from knitweb.fabric.feed import Feed  # noqa: E402
from knitweb.fabric.finality_proof import StateTree, export_proof, verify_proof  # noqa: E402
from knitweb.ledger.finality import FinalityPolicy  # noqa: E402
from knitweb.ledger.knit import MAINNET  # noqa: E402

ROWS = ((4, 6), (7, 10_000), (21, 100_000))


def _priv(tag: str) -> str:
    return hashlib.sha256(f"light-proof-bench:{tag}".encode()).hexdigest()


def build(n: int, leaves: int) -> tuple[dict, str]:
    witnesses = [CheckpointWitness(_priv(f"w{i}")) for i in range(n)]
    gadget = FinalityGadget(Checkpoint(0, None, "genesis"), [w.pub for w in witnesses])
    feed = Feed(_priv("feed"))
    head = feed.append({"kind": "reading", "value": 1})
    tree = StateTree(records=[{"kind": "note", "i": i} for i in range(leaves - 1)], heads=[head])
    chain = [gadget.genesis]
    for state in (tree.cid, "next"):
        cp = chain[-1].child(state)
        gadget.add_checkpoint(cp)
        for w in witnesses:
            gadget.add_vote(w.vote(gadget.source_for(cp), cp))
        chain.append(cp)
    trusted = FinalityPolicy(frozenset(w.pub for w in witnesses)).set_id(MAINNET)
    return export_proof(gadget, chain[1], tree, {"kind": "note", "i": 0}), trusted


def median_ms(fn, repeat: int) -> float:
    """Cold: the verified-signature and public-key caches are emptied before every run."""
    times = []
    for _ in range(repeat):
        crypto.clear_caches()
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return statistics.median(times) * 1000


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeat", type=int, default=50)
    ap.add_argument("--dump", type=Path, help="write each proof and its pinned set id as JSON here")
    args = ap.parse_args(argv)
    print("| witnesses n | quorum q | state leaves | path length | proof, canonical CBOR | proof, JSON "
          "| verify (Python) |")
    print("|---|---|---|---|---|---|---|")
    for n, leaves in ROWS:
        proof, trusted = build(n, leaves)
        assert verify_proof(proof, trusted_set=trusted).ok
        ms = median_ms(lambda: verify_proof(proof, trusted_set=trusted), args.repeat)
        print(f"| {n} | {proof['quorum']} | {leaves:,} | {len(proof['path'])} "
              f"| {len(canonical.encode(proof)):,} B | {len(json.dumps(proof, separators=(',', ':'))):,} B "
              f"| {ms:.2f} ms |")
        if args.dump:
            args.dump.mkdir(parents=True, exist_ok=True)
            (args.dump / f"proof-n{n}-leaves{leaves}.json").write_text(
                json.dumps({"proof": proof, "trusted_set": trusted, "network": MAINNET}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
