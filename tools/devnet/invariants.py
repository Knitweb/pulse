"""Invariants checked after every devnet scenario.

Each invariant is a function ``(devnet, snapshot) -> list[str]`` of violations, where
``snapshot`` maps every live node to its control ``status``. They are kept in one
registry, so another component adds its own check without touching this module::

    from tools.devnet.invariants import invariant

    @invariant("finality-safety")
    def finality_safety(devnet, snapshot):
        ...  # e.g. no two conflicting checkpoints finalized, read from status["finality"]

A node-side status section comes from a plugin module (``plugins`` in the devnet
config) that registers in :mod:`tools.devnet.providers`.
"""

from __future__ import annotations

from typing import Callable

INVARIANTS: dict[str, Callable] = {}


def invariant(name: str):
    def register(fn: Callable) -> Callable:
        INVARIANTS[name] = fn
        return fn

    return register


def check(devnet, names: list[str] | None = None) -> dict[str, list[str]]:
    """Run the invariants (default: all) on one snapshot; name -> violations."""
    snapshot = devnet.snapshot()
    return {name: fn(devnet, snapshot) for name, fn in INVARIANTS.items()
            if names is None or name in names}


def assert_invariants(devnet, *, settle: bool = True, names: list[str] | None = None) -> None:
    """Wait for the fabric to converge (unless ``settle=False``), then check everything."""
    if settle:
        devnet.settle()
    failed = {name: v for name, v in check(devnet, names).items() if v}
    if failed:
        lines = [f"{name}: {msg}" for name, msgs in failed.items() for msg in msgs]
        raise AssertionError("devnet invariants violated:\n  " + "\n  ".join(lines))


@invariant("fabric-converged")
def fabric_converged(devnet, snapshot) -> list[str]:
    """Reconciled fabrics hold one identical CID set, with every record woven so far."""
    out = []
    sets = {name: set(st["fabric"]["cids"]) for name, st in snapshot.items()}
    union = set().union(*sets.values()) if sets else set()
    for name, cids in sets.items():
        if cids != union:
            out.append(f"{name} lacks {len(union - cids)} of {len(union)} CIDs")
    missing = set(devnet.ledger.woven) - union
    if missing:
        out.append(f"{len(missing)} woven records are held by no live node")
    return out


@invariant("credit-needs-quorum")
def credit_needs_quorum(devnet, snapshot) -> list[str]:
    """A received credit is spendable only once a witness quorum attested its debit."""
    out = []
    quorum = devnet.config.quorum
    ledger = devnet.ledger
    known = set(ledger.issuances) | ledger.settlements
    for name, st in snapshot.items():
        account = st["account"]
        for cid, delta in account["changes"].items():
            if delta <= 0 or cid in known:
                continue
            knit = ledger.knits.get(cid)
            if knit is None:
                out.append(f"{name} credited an unknown knit {cid}")
            elif len(ledger.attestations.get(cid, ())) < quorum:
                out.append(f"{name} credited {cid} with "
                           f"{len(ledger.attestations.get(cid, ()))} of {quorum} attestations")
        both = set(account["pending"]) & set(account["changes"])
        if both:
            out.append(f"{name} holds {len(both)} knits both pending and applied")
    # The quorum's purpose: two knits for one sender nonce never both become spendable.
    slots: dict[tuple, str] = {}
    for st in snapshot.values():
        for cid, delta in st["account"]["changes"].items():
            knit = ledger.knits.get(cid)
            if delta <= 0 or knit is None:
                continue
            slot = (knit["from"], knit["network"], knit["from_nonce"])
            if slots.setdefault(slot, cid) != cid:
                out.append(f"double spend of nonce {slot[2]}: {slots[slot]} and {cid}")
    return out


@invariant("credits-durable")
def credits_durable(devnet, snapshot) -> list[str]:
    """A credit the payee acknowledged (``knit-finalized``) is still held after any crash."""
    out = []
    for knit_id, knit in devnet.ledger.knits.items():
        st = snapshot.get(knit["payee"])
        if st is None:
            continue  # the payee is down right now
        account = st["account"]
        if knit_id not in account["pending"] and knit_id not in account["changes"]:
            out.append(f"{knit['payee']} lost acknowledged credit {knit_id} "
                       f"({knit['amount']} PLS)")
    return out


@invariant("escrow-conserved")
def escrow_conserved(devnet, snapshot) -> list[str]:
    """Every minted reward is either still escrowed or paid out once, also after restarts."""
    out = []
    ledger = devnet.ledger
    for name, st in snapshot.items():
        escrow, changes = st["escrow"], st["account"]["changes"]
        escrowed = escrow["escrowed"]
        mine = {cid: e["amount"] for cid, e in ledger.issuances.items()
                if e["node"] == name and e["amount"] > 0}
        released = {cid: changes[cid] for cid in mine if cid in changes}
        if set(escrowed) & set(released):
            out.append(f"{name} both escrows and paid {sorted(set(escrowed) & set(released))}")
        if escrow["total_pending"] != sum(escrowed.values()):
            out.append(f"{name} total_pending {escrow['total_pending']} != escrowed "
                       f"{sum(escrowed.values())}")
        if escrow["total_minted"] != sum(escrowed.values()) + sum(released.values()):
            out.append(f"{name} minted {escrow['total_minted']} != escrowed "
                       f"{sum(escrowed.values())} + released {sum(released.values())}")
        for cid, amount in mine.items():
            held = escrowed.get(cid, released.get(cid))
            if held is None:
                out.append(f"{name} lost the reward of issuance {cid}")
            elif held != amount:
                out.append(f"{name} holds {held} for issuance {cid} of {amount}")
        unknown = set(escrowed) - set(mine)
        if unknown:
            out.append(f"{name} escrows {len(unknown)} issuances the harness never made")
        seen = ledger.history.setdefault(name, {})
        if escrow["total_minted"] < seen.get("total_minted", 0):
            out.append(f"{name} total_minted fell from {seen['total_minted']} to "
                       f"{escrow['total_minted']}")
        seen["total_minted"] = escrow["total_minted"]
    return out


@invariant("forgeries-rejected")
def forgeries_rejected(devnet, snapshot) -> list[str]:
    """No node holds a record with a bad signature or a CID that is not its content's."""
    out = []
    forged = devnet.ledger.forged
    for name, st in snapshot.items():
        cids = set(st["fabric"]["cids"])
        if st["fabric"]["bad_frames"]:
            out.append(f"{name} stores {len(st['fabric']['bad_frames'])} records under a "
                       f"CID that is not theirs")
        if cids & forged["cids"]:
            out.append(f"{name} accepted forged records {sorted(cids & forged['cids'])}")
        knits = set(st["account"]["pending"]) | set(st["account"]["changes"])
        if knits & forged["knits"]:
            out.append(f"{name} accepted forged knits {sorted(knits & forged['knits'])}")
    return out
