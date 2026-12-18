"""Devnet explorer event log: the committed sample parses, and the export script
reproduces the same event *types* (docs/EXPLORER.md). Exact counts and timing vary
between runs; the set of ``type`` values is what ``web/explorer.html`` relies on.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.devnet.export_demo_events import run

pytestmark = pytest.mark.devnet

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "web" / "sample_devnet_events.jsonl"

EXPECTED_TYPES = {"meta", "checkpoint_finalized", "vote", "snapshot_held",
                  "peer_left", "peer_joined", "coop_decision", "coop_stats"}


def _event_types(path: Path) -> set[str]:
    types: set[str] = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            assert isinstance(event, dict) and "type" in event and "t_ms" in event
            types.add(event["type"])
    return types


def test_sample_events_parse():
    assert SAMPLE.exists(), "web/sample_devnet_events.jsonl is missing; regenerate it with " \
        "`python -m tools.devnet.export_demo_events` (docs/EXPLORER.md)"
    types = _event_types(SAMPLE)
    assert types == EXPECTED_TYPES, (
        f"web/sample_devnet_events.jsonl event types changed: {sorted(types)} != "
        f"{sorted(EXPECTED_TYPES)}. If export_demo_events.py changed on purpose, "
        f"update EXPECTED_TYPES here too.")
    meta = json.loads(next(iter(open(SAMPLE, encoding="utf-8"))))
    assert meta["type"] == "meta" and meta["names"]
    # No private material: the sample never carries a devnet dir, a key or a balance.
    text = SAMPLE.read_text(encoding="utf-8")
    for forbidden in ("priv", "wallet", "balance", "/private/", "/tmp/"):
        assert forbidden not in text, f"{forbidden!r} leaked into the committed sample"


def test_export_reproduces_event_types(tmp_path):
    out = run(tmp_path / "devnet", tmp_path / "events.jsonl", nodes=3)
    assert out == tmp_path / "events.jsonl"
    types = _event_types(out)
    assert types == EXPECTED_TYPES
