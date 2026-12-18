"""Devnet plugin: checkpoint vote detail and per-record coop decisions, for the explorer.

List ``tools.devnet.explorer_plugin`` under ``plugins`` in the devnet config (see
``docs/DEVNET.md`` "Adding a check") to add an ``explorer`` section to every node's
``status``. It only reads the finality gadget and the cooperative verifier already running
in the node process (``docs/FINALITY.md``, ``docs/COOPERATIVE_VERIFICATION.md``); it writes
nothing and changes no other behaviour, invariant or existing status field.

Consumed by :mod:`tools.devnet.events` -> ``web/explorer.html`` (``docs/EXPLORER.md``).
"""

from __future__ import annotations

from tools.devnet.providers import STATUS_PROVIDERS


def _votes(gadget) -> dict[str, list[str]]:
    """Per finalised-chain epoch (above genesis), the witness keys whose vote names it as a
    link target -- the same data ``node.py``'s own ``_checkpoints`` reads for ``voted``,
    just kept per epoch instead of collapsed to each key's highest one."""
    out: dict[str, set[str]] = {}
    for (_, target), votes in gadget.link_votes.items():
        checkpoint = gadget.checkpoints.get(target)
        if checkpoint is None or checkpoint.epoch <= 0:
            continue
        out.setdefault(str(checkpoint.epoch), set()).update(votes)
    return {epoch: sorted(voters) for epoch, voters in out.items()}


def _coop_records(coop) -> list[dict]:
    """The best status of every record this fabric has received, by its own public API
    (``CoopVerifier.status``, ``docs/COOPERATIVE_VERIFICATION.md`` "States") -- never the
    verifier's private fields. ``checked`` is the work-reduction signal: ``False`` means this
    node trusted the assigned verifiers' or its own earlier work instead of checking again."""
    out = []
    for cid in coop.by_cid:
        st = coop.status(cid)
        if st is not None:
            out.append({"cid": cid, "state": st.state, "checked": st.checked,
                        "attesters": st.attesters})
    return out


def _explorer(node) -> dict:
    out: dict = {}
    gadget = getattr(node.p2p, "gadget", None)
    if gadget is not None:
        out["votes"] = _votes(gadget)
        out["evidence"] = {pub: ev.offence for pub, ev in gadget.evidence.items()}
    coop = node.fabric.coop
    if coop is not None:
        out["coop_records"] = _coop_records(coop)
    return out


STATUS_PROVIDERS["explorer"] = _explorer
