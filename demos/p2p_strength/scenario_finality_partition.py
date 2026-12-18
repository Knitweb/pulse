"""Scenario 1 (demos/p2p_strength, part of #400): finality under partition, and recovery.

Real ``pulse node`` checkpoint daemons (``tools/devnet``) vote on a real finality gadget
(``docs/FINALITY.md``) on a local devnet. The chaos proxy splits the network so a quorum still
exists on one side: that side keeps finalising checkpoints while the minority stalls flat with
no quorum of its own. Healing the partition lets the minority catch up on the checkpoints it
missed (the catch-up path of #450, also exercised by ``tests/devnet/test_devnet_catch_up.py``)
and vote again: the majority recognises its votes in new checkpoints, and no node holds any
slashing evidence throughout.
"""

from __future__ import annotations

from . import common  # noqa: F401  (import side effect: repo src/ on sys.path)
from tools.devnet import Devnet, DevnetConfig

EPOCH_MS = 400


def _finality(d: Devnet, names: list[str]) -> dict:
    return {n: d.node(n)["checkpoints"] for n in names}


def run(scale: str = "full") -> dict:
    nodes = 7 if scale == "full" else 5
    cfg = DevnetConfig(nodes=nodes, relays=0, checkpoints=True, epoch_ms=EPOCH_MS, autosave_s=0.5)
    quorum = cfg.quorum
    print(f"-- scenario 1: finality under partition and recovery --")
    print(f"starting a {nodes}-node devnet, real finality checkpoints every {EPOCH_MS} ms "
          f"(quorum {quorum} of {nodes})")
    with Devnet(cfg) as d:
        names = d.names
        d.wait_until(lambda: all(_finality(d, names)[n]["finalised"] >= 2 for n in names),
                     timeout=60, what="finality on every node")
        baseline = min(_finality(d, names)[n]["finalised"] for n in names)
        print(f"finality established: every node has finalised epoch {baseline} or later")

        majority, minority = names[:quorum], names[quorum:]
        print(f"partitioning the network: majority side {majority} ({len(majority)} of "
              f"{nodes} nodes, meets the quorum) vs minority side {minority} "
              f"({len(minority)} node(s))")
        d.partition(majority, mode="refuse")
        start = max(_finality(d, names)[n]["finalised"] for n in majority)
        d.wait_until(lambda: all(_finality(d, names)[n]["finalised"] >= start + 2
                                 for n in majority), timeout=60,
                     what="the majority finalising without the minority")
        majority_epochs = {n: _finality(d, names)[n]["finalised"] for n in majority}
        minority_epochs = {n: _finality(d, names)[n]["finalised"] for n in minority}
        gained = min(majority_epochs.values()) - start
        print(f"while partitioned: majority side finalised {gained} more epoch(s), now at "
              f"{dict(sorted(majority_epochs.items()))}; minority side made no progress, "
              f"flat at {dict(sorted(minority_epochs.items()))}")
        assert len(set(minority_epochs.values())) == 1, "the minority alone has no quorum"

        d.heal()
        print("partition healed")
        missed = min(majority_epochs.values())
        d.wait_until(lambda: all(_finality(d, names)[n]["finalised"] >= missed for n in minority),
                     timeout=60, what="the minority catching up")
        caught_up_to = min(_finality(d, names)[n]["finalised"] for n in minority)
        print(f"minority caught up: every minority node is now finalised at epoch {caught_up_to} "
              f"or later (it had missed up to {missed})")

        minority_pubs = [d.pub(n) for n in minority]
        d.wait_until(lambda: all(all(_finality(d, names)[n]["voted"].get(pub, 0) > missed
                                    for pub in minority_pubs) for n in majority),
                     timeout=60, what="the minority's votes justifying new checkpoints")
        status = _finality(d, names)
        evidence = {n: len(status[n]["evidence"]) for n in names}
        final_epochs = {n: status[n]["finalised"] for n in names}
        print(f"the minority's votes now justify checkpoints past epoch {missed} on the "
              f"majority side; slashing evidence per node: {evidence}")
        print(f"final epoch across all {nodes} nodes once healed: {final_epochs}")
        assert all(count == 0 for count in evidence.values())

    return {
        "nodes": nodes, "quorum": quorum, "epoch_ms": EPOCH_MS,
        "majority_size": len(majority), "minority_size": len(minority),
        "epochs_finalised_while_partitioned": gained,
        "minority_caught_up_to_epoch": caught_up_to,
        "evidence_total": sum(evidence.values()),
        "final_epochs_per_node": final_epochs,
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    summary = common.run_and_record("finality_partition", run, args.scale, args.out)
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
