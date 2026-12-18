"""Scenario 3 (demos/p2p_strength, part of #400): a node rejoins via snapshot, not replay.

One real devnet node is killed (``SIGKILL``, no clean shutdown, no final save) after many
checkpoint epochs, while real payer transfers have been witnessed by every daemon. The other
nodes keep finalising without it. A late joiner then reaches the same witness view two ways,
both over the real wire protocol against the live daemons: a full replay of the finalised
checkpoint chain plus every record behind it, and a fast sync (offer, finality link, manifest,
chunks, restore -- #460/#467) anchored at a finalised snapshot and a short catch-up above it.
Both are driven exactly as ``tools/snapshot_bench.py`` and
``tests/devnet/test_devnet_fast_sync.py`` already do, so the bytes and time below are the same
real measurement those tools make, just produced live here. The killed node's identity is not
reused for the joins (a literal restart only replays from its own disk, which proves nothing
about the wire paths); it demonstrates the same capability a node that was offline this long
would use to come back.
"""

from __future__ import annotations

import asyncio
import time

from . import common  # noqa: F401
from knitweb.core import crypto
from tools.devnet import Devnet, DevnetConfig
from tools.snapshot_bench import _replay, _send_history, _snapshot_sync

NODES = 4
EPOCH_MS = {"full": 300, "ci": 300}
EPOCHS = {"full": 30, "ci": 10}
SNAPSHOT_EVERY = {"full": 5, "ci": 3}
DEBITS = {"full": 80, "ci": 20}


def run(scale: str = "full") -> dict:
    epoch_ms = EPOCH_MS.get(scale, 300)
    epochs = EPOCHS.get(scale, 30)
    snapshot_every = SNAPSHOT_EVERY.get(scale, 5)
    debits = DEBITS.get(scale, 80)
    print("-- scenario 3: a node dies and comes back via snapshot, not replay --")
    cfg = DevnetConfig(nodes=NODES, relays=0, checkpoints=True, epoch_ms=epoch_ms,
                       snapshot_every=snapshot_every, autosave_s=0.5, genesis=max(1000, debits))
    print(f"starting a {NODES}-node devnet, checkpoints every {epoch_ms} ms, a snapshot every "
          f"{snapshot_every} epoch(s)")
    with Devnet(cfg) as d:
        names = d.names
        d.wait_until(lambda: all(d.node(n)["checkpoints"]["finalised"] >= 2 for n in names),
                     timeout=60, what="finality on every node")
        knits = asyncio.run(_send_history(d, debits, 4))
        print(f"sent {debits} real payer transfers; every daemon witnessed each one")

        victim = names[-1]
        pid_before = d.state["pids"][victim]
        d.crash(victim)
        print(f"killed node {victim} (pid {pid_before}) with SIGKILL -- no clean shutdown")
        others = [n for n in names if n != victim]
        start = max(d.node(n)["checkpoints"]["finalised"] for n in others)
        d.wait_until(lambda: all(d.node(n)["checkpoints"]["finalised"] >= start + 2
                                 for n in others), timeout=60,
                     what="the others finalising without the killed node")
        print(f"the other {len(others)} nodes kept finalising without it: now at epoch "
              f"{min(d.node(n)['checkpoints']['finalised'] for n in others)} or later")

        sent_at = max(d.node(n)["checkpoints"]["justified"] for n in others)
        d.wait_until(lambda: all(d.node(n)["checkpoints"]["finalised"] >= epochs for n in others),
                     timeout=epochs * epoch_ms / 1000 * 3 + 60,
                     what=f"{epochs} finalised epochs")
        d.wait_until(lambda: all(
            any(e > sent_at for e in d.node(n)["snapshots"]["offered"]) for n in others),
            timeout=60, what="a finalised snapshot after the transfers")
        top = max(d.node(n)["checkpoints"]["finalised"] for n in others)
        print(f"{top} epochs finalised; a snapshot of a finalised checkpoint after the "
              f"transfers is now offered by every live node")

        crypto.clear_caches()
        replay = asyncio.run(_replay(d, knits))
        crypto.clear_caches()
        synced = asyncio.run(_snapshot_sync(d))

        a = replay["joiner"].p2p.debit_witness.state_items()
        b = synced["joiner"].p2p.debit_witness.state_items()
        assert a == b, "replay and fast sync must end with the same witness view"
        assert synced["bytes"] < replay["bytes"], "fast sync must move fewer bytes than replay"

        print(f"a late joiner reaches the identical witness view ({len(a)} state items) two "
              f"ways over the real wire protocol against the {len(others)} live daemons:")
        print(f"  full replay:  {replay['seconds'] * 1000:.0f} ms, {replay['bytes']:,} bytes "
              f"(chain {replay['chain_bytes']:,} B + records behind it {replay['view_bytes']:,} B)")
        print(f"  fast sync:    {synced['seconds'] * 1000:.0f} ms, {synced['bytes']:,} bytes "
              f"(snapshot {synced['snapshot_bytes']:,} B anchored at epoch {synced['anchor']} "
              f"in {synced['chunks']} chunk(s), tail {synced['tail_bytes']:,} B)")
        print(f"  fast sync moved {synced['bytes'] / replay['bytes']:.0%} of the replay's bytes "
              f"in {synced['seconds'] / replay['seconds']:.0%} of its time")

    return {
        "nodes": NODES, "epoch_ms": epoch_ms, "epochs_finalised": top, "debits": debits,
        "snapshot_every": snapshot_every, "killed_node_pid": pid_before,
        "replay_seconds": replay["seconds"], "replay_bytes": replay["bytes"],
        "fast_sync_seconds": synced["seconds"], "fast_sync_bytes": synced["bytes"],
        "fast_sync_anchor_epoch": synced["anchor"], "fast_sync_chunks": synced["chunks"],
        "bytes_ratio": synced["bytes"] / replay["bytes"],
        "seconds_ratio": synced["seconds"] / replay["seconds"],
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    summary = common.run_and_record("fast_sync_rejoin", run, args.scale, args.out)
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
