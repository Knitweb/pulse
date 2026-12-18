"""Write a sample devnet event log for the explorer (``web/explorer.html?src=...``).

Runs a small, fast devnet scenario on the real harness (``tools/devnet``, see
``docs/DEVNET.md``) with checkpoints, cooperative verification and snapshots all on, and
records it with :class:`tools.devnet.events.EventRecorder`:

* a run of fabric records on every node, enough for the coop verifier to assign, sample and
  absorb (``docs/COOPERATIVE_VERIFICATION.md``);
* a run of witness-attested debits, so the checkpoints have something to vote on;
* a crash and a restart of one node (a peer leave and a rejoin);
* the finality gadget finalising a few epochs and a state snapshot being cut and held
  (``docs/FAST_SYNC.md``).

``python -m tools.devnet.export_demo_events`` (from the repository root) writes
``web/sample_devnet_events.jsonl``, the file ``explorer.html`` reads with no setup. See
``docs/EXPLORER.md``. This never touches a network; everything is on 127.0.0.1.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for extra in (ROOT / "src", ROOT):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from tools.devnet import Devnet, DevnetConfig  # noqa: E402
from tools.devnet.events import EventRecorder, wait_and_record  # noqa: E402
from tools.snapshot_bench import _send_history  # noqa: E402

DEFAULT_OUT = ROOT / "web" / "sample_devnet_events.jsonl"


def run(base_dir, out_path, *, nodes: int = 3, epoch_ms: int = 400, snapshot_every: int = 3,
       records_per_node: int = 8, debits: int = 10, wait_timeout: float = 45.0) -> Path:
    """Run the scenario once; return the path written. ``base_dir`` and ``out_path`` are
    caller-owned (a fresh temp dir and the sample file, or any other pair)."""
    out_path = Path(out_path)
    out_path.unlink(missing_ok=True)
    config = DevnetConfig(nodes=nodes, relays=0, checkpoints=True, epoch_ms=epoch_ms,
                          snapshot_every=snapshot_every, coop=True, coop_epoch_s=1,
                          autosave_s=0.3, plugins=("tools.devnet.explorer_plugin",))
    with Devnet(config, base_dir) as d:
        names = d.names
        recorder = EventRecorder(d, out_path, pub_names={d.pub(n): n for n in names})
        recorder.meta(checkpoints=True, coop=True, epoch_ms=epoch_ms,
                      snapshot_every=snapshot_every, nodes=nodes)

        wait_and_record(recorder, lambda: all(
            d.node(n)["checkpoints"]["finalised"] >= 1 for n in names),
            timeout=wait_timeout, what="the first finalised epoch")

        # The coop beacon committee's first commits must be out before a record is woven,
        # or every record waits for a slot assignment that never completes in a short run
        # (the same wait `test_devnet_coop.py` uses before its first record).
        beacon_wait = 2 * config.coop_epoch_s
        deadline = time.monotonic() + beacon_wait
        while time.monotonic() < deadline:
            recorder.poll()
            time.sleep(0.2)

        for i in range(records_per_node):
            for name in names:
                d.weave(name, {"kind": "demo-note", "by": name, "i": i})
        recorder.poll()

        asyncio.run(_send_history(d, debits, len(names)))
        recorder.poll()

        leaver = names[-1]
        d.saved()
        d.crash(leaver)
        recorder.poll()                      # peer_left
        d.weave(names[0], {"kind": "demo-note", "while": f"{leaver} down"})
        d.restart(leaver)                    # waits for it to be ready again
        recorder.poll()                      # peer_joined

        wait_and_record(recorder, lambda: all(
            d.node(n)["snapshots"]["held"] for n in names),
            timeout=wait_timeout, what="a snapshot held on every node")

        # Let the beacon (BEACON_DELAY epochs) and the batches it unlocks land, so some
        # records reach "sampled" or "final" here instead of staying "received"
        # (docs/COOPERATIVE_VERIFICATION.md "States").
        from knitweb.fabric.coop import BEACON_DELAY

        settle_wait = (BEACON_DELAY + 2) * config.coop_epoch_s + 1
        deadline = time.monotonic() + settle_wait
        while time.monotonic() < deadline:
            recorder.poll()
            time.sleep(0.3)
        recorder.close()
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.devnet.export_demo_events")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output JSONL path")
    parser.add_argument("--nodes", type=int, default=3)
    args = parser.parse_args(argv)
    import tempfile

    with tempfile.TemporaryDirectory(prefix="pulse-devnet-demo-") as tmp:
        path = run(Path(tmp) / "devnet", args.out, nodes=args.nodes)
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
