"""Devnet configuration: one small TOML file, every key optional (see ``devnet.toml``)."""

from __future__ import annotations

import tomllib
from dataclasses import asdict, dataclass, fields
from pathlib import Path

DEFAULT_CONFIG = Path(__file__).with_name("devnet.toml")


@dataclass(frozen=True)
class DevnetConfig:
    nodes: int = 5
    relays: int = 1
    genesis: int = 1000
    witness_quorum: int = 0
    attestations_required: int = 1
    autosave_s: float = 2.0
    reconcile_s: int = 1
    anti_entropy: bool = False
    dial_timeout_s: int = 2
    coop: bool = False
    coop_epoch_s: int = 5
    coop_committee: int = 4
    checkpoints: bool = False
    epoch_ms: int = 1000
    snapshot_every: int = 0
    plugins: tuple[str, ...] = ()
    # Opt-in (default None, unchanged checkpoint behaviour): fixed records every witness folds
    # into a real StateTree (fabric.finality_proof) for its epoch's checkpoint state, instead
    # of the default marker. Lets a light-client demo ask a real node for a finality proof of
    # one of these items (docs/LIGHT_CLIENT.md).
    proof_items: tuple[dict, ...] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "plugins", tuple(self.plugins))
        if self.proof_items is not None:
            object.__setattr__(self, "proof_items", tuple(self.proof_items))
        if not 2 <= self.nodes <= 32:
            raise ValueError("nodes must be in 2..32")
        if not 0 <= self.relays <= 2:
            raise ValueError("relays must be in 0..2")
        if self.coop_committee < 0:
            raise ValueError("coop_committee must be >= 0 (0: no beacon)")
        if not 0 <= self.witness_quorum <= self.nodes:
            raise ValueError("witness_quorum must be in 0..nodes (0: supermajority)")
        if (self.attestations_required < 1 or self.reconcile_s < 1 or self.autosave_s <= 0
                or self.dial_timeout_s < 1 or self.coop_epoch_s < 1):
            raise ValueError("attestations_required, reconcile_s, autosave_s, "
                             "dial_timeout_s and coop_epoch_s must be positive")
        if self.epoch_ms < 100:
            raise ValueError("epoch_ms must be at least 100")
        if self.snapshot_every < 0 or (self.snapshot_every and not self.checkpoints):
            raise ValueError("snapshot_every must be >= 0 and needs checkpoints")

    @property
    def names(self) -> list[str]:
        return [f"n{i}" for i in range(1, self.nodes + 1)]

    @property
    def quorum(self) -> int:
        """Witness confirmations a received credit needs (one witness key per node)."""
        return self.witness_quorum or (2 * self.nodes) // 3 + 1

    def to_dict(self) -> dict:
        return asdict(self) | {"plugins": list(self.plugins),
                               "proof_items": (list(self.proof_items)
                                              if self.proof_items is not None else None)}

    @classmethod
    def load(cls, path: str | Path | None = None, **overrides) -> "DevnetConfig":
        """Read ``path`` (default ``devnet.toml``); unknown keys are an error."""
        with open(path or DEFAULT_CONFIG, "rb") as fh:
            values = tomllib.load(fh)
        known = {f.name for f in fields(cls)}
        unknown = set(values) - known
        if unknown:
            raise ValueError(f"unknown devnet config keys: {sorted(unknown)}")
        values.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**values)
