"""Devnet scenario: a node that joins late takes a snapshot instead of replaying (#460).

Real ``pulse node`` daemons run with checkpoints and ``snapshot_every``. Harness payers send
transfers that every daemon attests, so each witness view holds the history. Once a snapshot
of a finalised checkpoint is offered, a fresh node joins twice: by replaying the chain and the
records behind it, and by fast sync. Both end with the same witness view, and the snapshot
takes fewer bytes because the history is longer than the state. It runs with the chaos
scenarios (``PULSE_DEVNET_CHAOS=1``).
"""

from __future__ import annotations

import asyncio
import os

import pytest

from tools.devnet import Devnet, DevnetConfig
from tools.snapshot_bench import _replay, _send_history, _snapshot_sync

pytestmark = [
    pytest.mark.devnet,
    pytest.mark.skipif(os.environ.get("PULSE_DEVNET_CHAOS") != "1",
                       reason="long devnet scenario: set PULSE_DEVNET_CHAOS=1"),
]

EPOCH_MS = int(os.environ.get("PULSE_DEVNET_EPOCH_MS", "400"))


def test_a_late_node_fast_syncs_to_the_same_view_with_fewer_bytes(tmp_path):
    config = DevnetConfig(nodes=4, relays=0, checkpoints=True, epoch_ms=EPOCH_MS,
                          snapshot_every=3, autosave_s=0.5)
    with Devnet(config, tmp_path / "devnet") as d:
        names = d.names
        d.wait_until(lambda: all(d.node(n)["checkpoints"]["finalised"] >= 2 for n in names),
                     timeout=60, what="finality on every node")
        knits = asyncio.run(_send_history(d, 60, 4))
        sent_at = max(d.node(n)["checkpoints"]["justified"] for n in names)
        d.wait_until(lambda: all(
            any(e > sent_at for e in d.node(n)["snapshots"]["offered"]) for n in names),
            timeout=90, what="a finalised snapshot cut after the transfers")
        status = d.snapshot()
        assert all(not s["checkpoints"]["evidence"] for s in status.values())

        replay = asyncio.run(_replay(d, knits))
        synced = asyncio.run(_snapshot_sync(d))
        assert synced["anchor"] > sent_at
        a = replay["joiner"].p2p.debit_witness.state_items()
        b = synced["joiner"].p2p.debit_witness.state_items()
        assert a == b                                   # the same view, by either way in
        assert synced["finalised"] >= synced["anchor"]  # and it caught up above the anchor
        # No epoch below the anchor was replayed.
        gadget = synced["joiner"].gadget
        assert {cp.epoch for cp in gadget.checkpoints.values() if cp.epoch} \
            <= set(range(synced["anchor"], 10_000))
        assert synced["bytes"] < replay["bytes"]
