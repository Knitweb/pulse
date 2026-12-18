"""Shared plumbing for the p2p strength demo scripts (part of #400).

Each scenario module exposes ``run(scale)`` -- real work against ``tools.devnet`` or the
knitweb library, printing a plain narration and returning a small dict of the numbers it
measured. This module only tees that narration to a transcript file and dumps the dict as
JSON next to it; it does not touch cli.py, p2p/node.py or checkpoint_duty.py, and nothing
here fabricates a number that was not just measured.
"""

from __future__ import annotations

import json
import sys
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _extra in (ROOT / "src", ROOT):
    _s = str(_extra)
    if _s not in sys.path:
        sys.path.insert(0, _s)

HERE = Path(__file__).resolve().parent
TRANSCRIPTS = HERE / "transcripts"


class _Tee:
    def __init__(self, *streams):
        self._streams = streams

    def write(self, data: str) -> int:
        for s in self._streams:
            s.write(data)
        return len(data)

    def flush(self) -> None:
        for s in self._streams:
            s.flush()


@contextmanager
def transcript(name: str, out_dir: Path | None = None):
    """Tee stdout to ``<out_dir>/<name>.txt`` for the body of the ``with`` block."""
    out_dir = Path(out_dir) if out_dir else TRANSCRIPTS
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.txt"
    real_stdout = sys.stdout
    with open(path, "w", encoding="utf-8") as fh:
        sys.stdout = _Tee(real_stdout, fh)
        try:
            yield path
        finally:
            sys.stdout.flush()
            sys.stdout = real_stdout


def write_summary(name: str, summary: dict, out_dir: Path | None = None) -> Path:
    out_dir = Path(out_dir) if out_dir else TRANSCRIPTS
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.json"
    path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def run_and_record(name: str, fn, scale: str, out_dir: Path | None = None) -> dict:
    """Run scenario ``fn(scale)``, tee its narration and write its summary. Returns the summary."""
    with transcript(name, out_dir):
        summary = fn(scale)
    write_summary(name, summary, out_dir)
    return summary
