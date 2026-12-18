"""Devnet event log for the explorer (additive; no existing devnet file changes for this).

:class:`EventRecorder` polls a running :class:`~tools.devnet.harness.Devnet` over its
existing control port (``Devnet.node``, ``Devnet.alive``) and appends one JSON line per
state change it observes to a file: checkpoints finalised, which witness voted for which
epoch, slashable evidence, peer joins and leaves (a crash or a restart), the
cooperative-verification state of newly-seen records (``docs/COOPERATIVE_VERIFICATION.md``),
and new state snapshots held (``docs/FAST_SYNC.md``).

The per-checkpoint vote detail and the per-record coop states come from the ``explorer``
status section of :mod:`tools.devnet.explorer_plugin`; list it under ``plugins`` in the
devnet config to get them. Without it, the recorder still emits checkpoint-finalised, peer
and snapshot events from the core ``status`` every devnet already has.

See ``web/explorer.html`` and ``docs/EXPLORER.md``. Nothing here writes to the devnet itself,
and :mod:`tools.devnet.invariants` is untouched.
"""

from __future__ import annotations

import json
import time
from pathlib import Path


class EventRecorder:
    def __init__(self, devnet, path, *, pub_names: dict[str, str] | None = None):
        self.devnet = devnet
        self.path = Path(path)
        self.pub_names = dict(pub_names or {})
        self._t0 = time.monotonic()
        self._fh = open(self.path, "a", encoding="utf-8")
        self._alive: dict[str, bool] = {}
        self._finalised: dict[str, int] = {}
        self._voted: dict[str, set[tuple[int, str]]] = {}
        self._evidence: dict[str, set[str]] = {}
        self._held: dict[str, set[int]] = {}
        self._coop_seen: dict[str, set[str]] = {}
        self._coop_last: dict[str, dict] = {}

    def name_of(self, pub: str) -> str:
        return self.pub_names.get(pub, pub[:10])

    def meta(self, **extra) -> None:
        self._emit({"type": "meta", "names": list(self.devnet.names), **extra})

    def _emit(self, event: dict) -> None:
        event.setdefault("t_ms", int((time.monotonic() - self._t0) * 1000))
        self._fh.write(json.dumps(event, sort_keys=True) + "\n")
        self._fh.flush()

    def poll(self) -> None:
        """One round: every live node's status, diffed against the last round."""
        for name in self.devnet.names:
            alive = self.devnet.alive(name)
            was = self._alive.get(name)
            if was is not None and was != alive:
                self._emit({"type": "peer_joined" if alive else "peer_left", "node": name})
            self._alive[name] = alive
            if not alive:
                continue
            try:
                status = self.devnet.node(name)
            except Exception:
                continue  # mid-restart: skip this node this round, not the whole poll
            self._poll_checkpoints(name, status)
            self._poll_coop(name, status)
            self._poll_snapshots(name, status)

    def _poll_checkpoints(self, name: str, status: dict) -> None:
        cp = status.get("checkpoints")
        if not cp:
            return
        finalised = cp.get("finalised", 0)
        if finalised > self._finalised.get(name, -1):
            self._emit({"type": "checkpoint_finalized", "node": name, "epoch": finalised})
            self._finalised[name] = finalised
        explorer = status.get("explorer") or {}
        seen_votes = self._voted.setdefault(name, set())
        for epoch_str, voters in (explorer.get("votes") or {}).items():
            epoch = int(epoch_str)
            for voter in voters:
                key = (epoch, voter)
                if key not in seen_votes:
                    seen_votes.add(key)
                    self._emit({"type": "vote", "node": name, "epoch": epoch,
                               "voter": self.name_of(voter)})
        seen_ev = self._evidence.setdefault(name, set())
        for pub, offence in (explorer.get("evidence") or {}).items():
            if pub not in seen_ev:
                seen_ev.add(pub)
                self._emit({"type": "slash", "node": name, "offender": self.name_of(pub),
                           "offence": offence})
        for pub in cp.get("evidence", []):  # the core field, when the plugin is absent
            if pub not in seen_ev:
                seen_ev.add(pub)
                self._emit({"type": "slash", "node": name, "offender": self.name_of(pub),
                           "offence": "unknown"})

    def _poll_coop(self, name: str, status: dict) -> None:
        explorer = status.get("explorer") or {}
        seen = self._coop_seen.setdefault(name, set())
        for rec in explorer.get("coop_records") or ():
            cid = rec["cid"]
            if cid in seen:
                continue
            seen.add(cid)
            self._emit({"type": "coop_decision", "node": name, "cid": cid[:16],
                       "state": rec["state"], "checked": rec["checked"]})
        coop = status.get("coop")
        if not coop:
            return
        counts = {k: coop.get(k, 0) for k in
                  ("cids", "record_checks", "batch_checks", "share_checks",
                   "evidence_checks", "signs")}
        if counts != self._coop_last.get(name):
            self._coop_last[name] = counts
            self._emit({"type": "coop_stats", "node": name, **counts})

    def _poll_snapshots(self, name: str, status: dict) -> None:
        snaps = status.get("snapshots")
        if not snaps:
            return
        held = self._held.setdefault(name, set())
        for epoch in snaps.get("held", []):
            if epoch not in held:
                held.add(epoch)
                self._emit({"type": "snapshot_held", "node": name, "epoch": epoch})

    def close(self) -> None:
        self._fh.close()


def wait_and_record(recorder: EventRecorder, predicate, timeout: float = 30.0,
                    what: str = "condition", interval: float = 0.2):
    """Like ``Devnet.wait_until``, but polls ``recorder`` every round so nothing in between
    is missed. Raises :class:`TimeoutError` if ``predicate`` never becomes true."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        recorder.poll()
        try:
            last = predicate()
        except Exception:
            last = None
        if last:
            return last
        time.sleep(interval)
    raise TimeoutError(f"timed out after {timeout}s waiting for {what}")
