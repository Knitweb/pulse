"""Fast sync benchmark on the devnet: a node that joins after N epochs, replay versus snapshot.

``python -m tools.snapshot_bench`` starts a devnet of real ``pulse node`` daemons with
checkpoints and ``--snapshot-every``, lets harness payers send ``--debits`` transfers that every
daemon attests (so each witness view holds that many attested debits), runs until ``--epochs``
epochs are finalised and a snapshot of a finalised checkpoint is offered, and then joins a
fresh node twice:

* **full replay**: the checkpoint chain from genesis (``checkpoint-sync``, #447), plus the
  work to rebuild the witness view from the records behind it, which no peer serves today. For
  that part the table counts the canonical bytes of the Knits and the time to attest them all
  again in a fresh view, so it is a lower bound on a real replay;
* **snapshot sync**: ``fast_sync`` (offer, finality link, manifest, chunks, restore), then
  ``checkpoint-sync`` above the anchor.

Times are wall-clock in this process with the signature caches emptied before each run; bytes
are the canonical encoding of every request and reply, not counting frame headers. Both joiners
must end with the same witness view, which the tool asserts. See ``docs/FAST_SYNC.md``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "src", ROOT):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from knitweb.core import canonical, crypto  # noqa: E402
from knitweb.fabric.checkpoint import FinalityGadget  # noqa: E402
from knitweb.fabric.state_snapshot import state_items  # noqa: E402
from knitweb.ledger.finality import DebitWitness  # noqa: E402
from knitweb.ledger.lock import LockBook  # noqa: E402
from knitweb.ledger.node import AccountNode  # noqa: E402
from knitweb.p2p import AsyncioP2PNode  # noqa: E402
from knitweb.p2p.catchup import catch_up  # noqa: E402
from knitweb.p2p.checkpoint_duty import genesis_checkpoint  # noqa: E402
from knitweb.p2p.fastsync import fast_sync  # noqa: E402
from knitweb.p2p.wire import knit_from_record, knit_to_record  # noqa: E402

from tools.devnet import Devnet, DevnetConfig  # noqa: E402


async def _send_history(net: Devnet, debits: int, receivers: int) -> list:
    """Send ``debits`` payer-signed Knits to every daemon as a ``debit-request``."""
    client = AsyncioP2PNode()
    sinks = [AccountNode() for _ in range(receivers)]
    knits = []
    for i in range(debits):
        payer = net.payers[i % len(net.payers)]
        knit = sinks[i % receivers].accept(payer.propose(sinks[i % receivers].pub, "PLS", 1, 1))
        payer.apply_sent(knit)
        knits.append(knit)
        replies = await asyncio.gather(*[
            client._roundtrip(net.address(n), {"kind": "debit-request",
                                               "knit": knit_to_record(knit)})
            for n in net.names])
        bad = [r for r in replies if r.get("kind") != "witness-attestation"]
        if bad:
            raise RuntimeError(f"a witness refused debit {i}: {bad[0]}")
    return knits


class _Joiner:
    """A fresh node that joins the web: a gadget at genesis and an empty witness view."""

    def __init__(self, net: Devnet) -> None:
        state, cfg = net.state, net.config
        witnesses = sorted(n["pub"] for n in state["nodes"].values())
        genesis = genesis_checkpoint(1, witnesses, cfg.witness_quorum or None,
                                     state["genesis_ms"], cfg.epoch_ms)
        self.gadget = FinalityGadget(genesis, witnesses, cfg.witness_quorum or None, network=1)
        self.witness_genesis = {pub: {"PLS": cfg.genesis} for _, pub in state["payers"]}
        self.p2p = AsyncioP2PNode(gadget=self.gadget)
        self.p2p.debit_witness = DebitWitness(crypto.generate_keypair()[0],
                                              genesis=self.witness_genesis, network=1)
        self.p2p.lock_book = LockBook(self.p2p.debit_witness)
        self.p2p.checkpoint_peers = [net.address(n) for n in net.names]
        self.bytes = 0
        inner = self.p2p._roundtrip

        async def counted(peer, msg):
            reply = await inner(peer, msg)
            self.bytes += len(canonical.encode(msg)) + len(canonical.encode(reply))
            return reply

        self.p2p._roundtrip = counted

    async def chain(self) -> None:
        """The existing path: the finalised chain above this node's last finalised checkpoint."""
        while await catch_up(self.p2p, self.p2p.checkpoint_peers, timeout_s=5.0):
            pass


async def _replay(net: Devnet, knits: list) -> dict:
    crypto.clear_caches()
    joiner = _Joiner(net)
    started = time.perf_counter()
    await joiner.chain()
    chain_s, chain_bytes = time.perf_counter() - started, joiner.bytes
    # The view behind the chain: the records a peer would have to send, and their checks.
    started = time.perf_counter()
    wire = [knit_to_record(k) for k in knits]
    record_bytes = sum(len(canonical.encode(r)) for r in wire)
    for record in wire:
        joiner.p2p.debit_witness.attest_debit(knit_from_record(record))
    view_s = time.perf_counter() - started
    return {"seconds": chain_s + view_s, "bytes": chain_bytes + record_bytes,
            "chain_seconds": chain_s, "chain_bytes": chain_bytes,
            "view_seconds": view_s, "view_bytes": record_bytes,
            "finalised": joiner.gadget.last_finalised.epoch, "joiner": joiner}


async def _snapshot_sync(net: Devnet) -> dict:
    crypto.clear_caches()
    joiner = _Joiner(net)
    started = time.perf_counter()
    result = await fast_sync(joiner.p2p, joiner.p2p.checkpoint_peers, timeout_s=5.0)
    sync_s, sync_bytes = time.perf_counter() - started, joiner.bytes
    if not result.ok:
        raise RuntimeError(f"fast sync failed: {result.reason} {result.bad_peers}")
    started = time.perf_counter()
    await joiner.chain()
    tail_s, tail_bytes = time.perf_counter() - started, joiner.bytes - sync_bytes
    return {"seconds": sync_s + tail_s, "bytes": sync_bytes + tail_bytes,
            "snapshot_seconds": sync_s, "snapshot_bytes": sync_bytes,
            "tail_seconds": tail_s, "tail_bytes": tail_bytes, "anchor": result.epoch,
            "chunks": result.chunks, "finalised": joiner.gadget.last_finalised.epoch,
            "joiner": joiner}


def _median(rows: list[dict], key: str) -> float:
    return statistics.median(r[key] for r in rows)


def run(args) -> dict:
    cfg = DevnetConfig(nodes=args.nodes, relays=0, checkpoints=True, epoch_ms=args.epoch_ms,
                       snapshot_every=args.snapshot_every, autosave_s=1.0,
                       genesis=max(1000, args.debits))
    with Devnet(cfg, tempfile.mkdtemp(prefix="pulse-snapbench-")) as net:
        net.wait_until(lambda: all(net.node(n)["checkpoints"]["finalised"] >= 2
                                   for n in net.names), timeout=60, what="finality")
        knits = asyncio.run(_send_history(net, args.debits, args.receivers))
        # The snapshot must be cut after the debits and finalised: wait for the epochs, then
        # for a snapshot of an epoch after the last debit that every node offers.
        sent_at = max(net.node(n)["checkpoints"]["justified"] for n in net.names)
        net.wait_until(lambda: all(net.node(n)["checkpoints"]["finalised"] >= args.epochs
                                   for n in net.names), timeout=args.epochs * args.epoch_ms
                       / 1000 * 3 + 60, what=f"{args.epochs} finalised epochs")
        net.wait_until(lambda: all(
            any(e > sent_at for e in net.node(n)["snapshots"]["offered"]) for n in net.names),
            timeout=60, what="a finalised snapshot after the debits")
        offered = {n: net.node(n)["snapshots"]["offered"] for n in net.names}
        replays, syncs = [], []
        for _ in range(args.runs):
            replays.append(asyncio.run(_replay(net, knits)))
            syncs.append(asyncio.run(_snapshot_sync(net)))
        # Both joiners hold the web's view: the same balances, nonces, supply and issued work.
        for r, s in zip(replays, syncs):
            a = r["joiner"].p2p.debit_witness.state_items()
            b = s["joiner"].p2p.debit_witness.state_items()
            if a != b:
                raise RuntimeError("replay and snapshot sync ended with different views")
        items = state_items(syncs[0]["joiner"].p2p.debit_witness)
        top = max(net.node(n)["checkpoints"]["finalised"] for n in net.names)
    return {
        "nodes": args.nodes, "epoch_ms": args.epoch_ms, "snapshot_every": args.snapshot_every,
        "epochs_finalised": top, "debits": args.debits, "state_items": len(items),
        "offered": offered, "runs": args.runs,
        "replay": {k: _median(replays, k) for k in
                   ("seconds", "bytes", "chain_seconds", "chain_bytes", "view_seconds",
                    "view_bytes")},
        "snapshot": {k: _median(syncs, k) for k in
                     ("seconds", "bytes", "snapshot_seconds", "snapshot_bytes", "tail_seconds",
                      "tail_bytes", "anchor", "chunks")},
    }


def table(r: dict) -> str:
    a, b = r["replay"], r["snapshot"]
    rows = [
        ("checkpoint chain", f"{a['chain_seconds'] * 1000:.0f} ms", f"{a['chain_bytes']:,} B",
         f"{b['tail_seconds'] * 1000:.0f} ms", f"{b['tail_bytes']:,} B"),
        ("view: records behind it / snapshot", f"{a['view_seconds'] * 1000:.0f} ms",
         f"{a['view_bytes']:,} B", f"{b['snapshot_seconds'] * 1000:.0f} ms",
         f"{b['snapshot_bytes']:,} B"),
        ("**total**", f"**{a['seconds'] * 1000:.0f} ms**", f"**{a['bytes']:,} B**",
         f"**{b['seconds'] * 1000:.0f} ms**", f"**{b['bytes']:,} B**"),
    ]
    head = ("| part | replay time | replay bytes | snapshot time | snapshot bytes |\n"
            "|---|---|---|---|---|\n")
    return head + "\n".join("| " + " | ".join(row) + " |" for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.snapshot_bench",
                                     description="replay versus snapshot sync on the devnet")
    parser.add_argument("--nodes", type=int, default=5)
    parser.add_argument("--epochs", type=int, default=50, help="finalised epochs before joining")
    parser.add_argument("--epoch-ms", type=int, default=400)
    parser.add_argument("--snapshot-every", type=int, default=10)
    parser.add_argument("--debits", type=int, default=400, help="attested transfers of history")
    parser.add_argument("--receivers", type=int, default=100, help="distinct payee accounts")
    parser.add_argument("--runs", type=int, default=3, help="joins per mode; the median counts")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = run(args)
    if args.json:
        print(json.dumps(result, indent=1, sort_keys=True))
    else:
        print(table(result))
        b = result["snapshot"]
        print(f"\n{result['nodes']} nodes, epoch {result['epoch_ms']} ms, {result['epochs_finalised']} "
              f"epochs finalised, {result['debits']} debits to {args.receivers} payees, "
              f"{result['state_items']} state items; snapshot of epoch {b['anchor']:.0f} in "
              f"{b['chunks']:.0f} chunk(s); median of {result['runs']} joins")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
