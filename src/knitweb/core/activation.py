"""Activation of protocol upgrades at a finalised checkpoint epoch (KIP-0002).

A feature of the protocol does not switch on at a date or at a release. It switches on at a
**finalised epoch number** ``E``: a node treats the feature as active once the last checkpoint it
has finalised has epoch ``E`` or more (``Activation.active``). Epochs are agreed by the finality
gadget (``docs/FINALITY.md``), so every node counts the same epochs, and a node that is behind
switches on later than one that is ahead, by the finality lag, not by its clock.

The table of epochs is part of the *release*: ``RELEASE_ACTIVATION`` below is what a release
ships, and every entry is ``None`` (inactive) until the owner's release sets one. A node can also
be given a table by its operator (``NodeConfig.activation``, for a devnet or a testnet), which
replaces the release's entry for that feature.

**One bundled upgrade.** ``protocol_v2`` is one switch. At its epoch two rules start together:

* *low-s at ingest*: a new signature that a message introduces must be in the low-s form. Replay,
  snapshots, finality proofs and stored records keep accepting both forms
  (:func:`signature_accepted`, ``crypto.verify_ingest``);
* *mandatory witnessed issuance*: a released reward is credited only once a quorum of the web's
  witnesses has checked its release claim (``Treasury.witnessed_when``). That needs
  ``--checkpoints``, so a node configured with an activation epoch and no checkpoints refuses to
  start (:meth:`Activation.problems`).

**Constraints**, enforced here and at start:

* ``E`` lies at least :data:`MIN_MARGIN_MS` (one week) of epochs after the release
  (``genesis_ms + E * epoch_ms >= released_ms + MIN_MARGIN_MS``);
* a node warns loudly when ``E`` is near (:func:`near_warning`, :func:`warning_level`);
* the soak rule (:data:`SOAK_MS`, two weeks on a devnet or testnet before a release sets a
  mainnet epoch) is a process rule for the owner's release, written in the KIP: code cannot know
  how long a testnet ran.

Pure and integer-only: no clock, no network, no floats.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from . import crypto

__all__ = [
    "PROTOCOL_V2",
    "FEATURES",
    "MIN_MARGIN_MS",
    "SOAK_MS",
    "WARN_AT_MS",
    "RELEASE_MS",
    "RELEASE_ACTIVATION",
    "CONTEXT_INGEST",
    "CONTEXT_HISTORICAL",
    "Activation",
    "release_activation",
    "low_s_required",
    "signature_accepted",
    "near_warning",
    "warning_level",
]

PROTOCOL_V2 = "protocol_v2"
FEATURES = (PROTOCOL_V2,)

DAY_MS = 24 * 3600 * 1000
MIN_MARGIN_MS = 7 * DAY_MS       # E is at least a week of epochs after the release
SOAK_MS = 14 * DAY_MS            # a devnet or testnet runs the release this long before a mainnet E
# Remaining time at which a node warns again, largest first: a week, three days, a day, six hours,
# an hour. Within the first window it also warns at start.
WARN_AT_MS = (7 * DAY_MS, 3 * DAY_MS, DAY_MS, 6 * 3600 * 1000, 3600 * 1000)

# What a release ships. ``RELEASE_MS`` is the time (Unix ms) of the release that sets an epoch below;
# it stays ``None`` while no epoch is set. The network ids are those of ``Knit.network``
# (1 = mainnet). A network that is not listed has nothing active.
RELEASE_MS: Optional[int] = None
RELEASE_ACTIVATION: Mapping[int, Mapping[str, Optional[int]]] = {
    1: {PROTOCOL_V2: None},
}

CONTEXT_INGEST = "ingest"          # a new signature that a message introduces
CONTEXT_HISTORICAL = "historical"  # replay, snapshots, finality proofs, stored records


def _is_epoch(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


@dataclass(frozen=True)
class Activation:
    """Which finalised epoch switches each feature on. ``None`` (or absent) means inactive."""

    epochs: Mapping[str, Optional[int]] = field(default_factory=dict)
    released_ms: Optional[int] = None   # when the release that sets these epochs is published

    def __post_init__(self) -> None:
        epochs = dict(self.epochs)
        for feature, epoch in epochs.items():
            if feature not in FEATURES:
                raise ValueError(f"unknown feature {feature!r}: one of {', '.join(FEATURES)}")
            if epoch is not None and not _is_epoch(epoch):
                raise ValueError(f"the activation epoch of {feature} must be an integer >= 0 or None")
        if self.released_ms is not None and not _is_epoch(self.released_ms):
            raise ValueError("released_ms must be an integer >= 0 or None")
        object.__setattr__(self, "epochs", epochs)

    def epoch(self, feature: str) -> Optional[int]:
        return self.epochs.get(feature)

    @property
    def configured(self) -> bool:
        """True iff some feature has an activation epoch."""
        return any(e is not None for e in self.epochs.values())

    def active(self, feature: str, finalised_epoch: int) -> bool:
        """True iff ``feature`` has an epoch ``E`` and the last finalised epoch is at least ``E``."""
        e = self.epochs.get(feature)
        return e is not None and finalised_epoch >= e

    def problems(self, *, checkpoints: bool, genesis_ms: Optional[int], epoch_ms: int) -> list[str]:
        """Why this table cannot start a node: an empty list means it can.

        * an activation epoch needs ``--checkpoints`` (witnessed issuance releases bonds at
          finalised epochs, and the epoch is a finalised epoch);
        * an activation epoch needs ``released_ms``, and ``genesis_ms + E * epoch_ms`` must be at
          least :data:`MIN_MARGIN_MS` after it.
        """
        out: list[str] = []
        for feature in FEATURES:
            e = self.epochs.get(feature)
            if e is None:
                continue
            if not checkpoints:
                out.append(f"{feature} activates at finalised epoch {e}, so this node needs "
                           "--checkpoints (the finality gadget) to know when: mandatory witnessed "
                           "issuance releases attester bonds at finalised epochs")
                continue
            if self.released_ms is None:
                out.append(f"{feature} has an activation epoch but no release time "
                           "(released_ms): the one-week margin cannot be checked")
                continue
            if genesis_ms is None:
                out.append(f"{feature} needs the shared checkpoint genesis time to be checked")
                continue
            start_ms = genesis_ms + e * epoch_ms
            if start_ms < self.released_ms + MIN_MARGIN_MS:
                missing = (self.released_ms + MIN_MARGIN_MS - start_ms + epoch_ms - 1) // epoch_ms
                out.append(f"{feature} activates at epoch {e}, less than a week after the release: "
                           f"set at least epoch {e + missing}")
        return out


def release_activation(
    network: int,
    overrides: Optional[Mapping[str, Optional[int]]] = None,
    released_ms: Optional[int] = None,
) -> Activation:
    """The table in force for ``network``: the release's, with the operator's entries on top.

    ``released_ms`` is the operator's release time; the release's own (:data:`RELEASE_MS`) is used
    when the operator gives none.
    """
    epochs = dict(RELEASE_ACTIVATION.get(network, {}))
    epochs.update(overrides or {})
    return Activation(epochs, released_ms if released_ms is not None else RELEASE_MS)


def low_s_required(activation: Optional[Activation], finalised_epoch: int) -> bool:
    """True iff a new signature must be low-s at this finalised epoch. ``None``: never."""
    return activation is not None and activation.active(PROTOCOL_V2, finalised_epoch)


def signature_accepted(
    pub: str,
    message: bytes,
    sig: str,
    *,
    context: str,
    finalised_epoch: int,
    activation_epoch: Optional[int],
) -> bool:
    """The reference verdict of the ``ingest_signature`` vectors (``spec/vectors/v4``).

    A signature is accepted iff it verifies and, for a signature that a message *introduces*
    (``context == "ingest"``) at or after the activation epoch, it is low-s. Historical material
    (``context == "historical"``) is judged by ``crypto.verify`` alone, at any epoch.
    """
    if context not in (CONTEXT_INGEST, CONTEXT_HISTORICAL):
        raise ValueError(f"unknown context {context!r}")
    require = (context == CONTEXT_INGEST and activation_epoch is not None
               and finalised_epoch >= activation_epoch)
    return crypto.verify_ingest(pub, message, sig, require_low_s=require)


def warning_level(remaining_ms: int) -> Optional[int]:
    """Index into :data:`WARN_AT_MS` of the smallest warning threshold ``remaining_ms`` is within,
    or ``None`` when the epoch is more than a week away (or past). The level only rises as the
    time runs down, so a caller that warns when it changes warns once per threshold."""
    if remaining_ms <= 0 or remaining_ms > WARN_AT_MS[0]:
        return None
    return max(i for i, limit in enumerate(WARN_AT_MS) if remaining_ms <= limit)


def near_warning(feature: str, epoch: Optional[int], finalised_epoch: int, epoch_ms: int) -> Optional[str]:
    """The loud warning for an activation epoch that is near, or ``None``.

    ``epoch`` is ``E`` and ``finalised_epoch`` the node's last finalised epoch. Within a week of
    ``E`` (by the epoch length) it says how many epochs and how long are left. Pure.
    """
    if epoch is None or finalised_epoch >= epoch:
        return None
    left = epoch - finalised_epoch
    remaining_ms = left * epoch_ms
    if warning_level(remaining_ms) is None:
        return None
    hours, minutes = remaining_ms // 3_600_000, remaining_ms % 3_600_000 // 60_000
    return (f"WARNING: {feature} activates at finalised epoch {epoch}, {left} epoch(s) from now "
            f"(about {hours} h {minutes} min). From then on this node refuses new high-s "
            "signatures and credits released rewards only through the witnesses. Update now.")
