"""Catch-up from peers: checkpoints after a restart, and issuance credits a witness missed (#447).

A node that was offline has two gaps, and both are filled by pulling from peers. Neither pull
trusts the peer: the node checks what it receives as if it had seen it live.

**Checkpoints** (``checkpoint-sync``). A restarted daemon's gadget starts from genesis. It
cannot justify recent checkpoints from the votes peers push for the current epoch, and its
slashing protection keeps it from voting, so without help it stays an observer. It asks one
peer at a time with its last finalised checkpoint. The peer answers with the chain above it
(:func:`sync_reply`): every checkpoint up to its last justified one, for each justified
checkpoint a quorum of the votes of a link that justifies it
(:meth:`~knitweb.fabric.checkpoint.FinalityGadget.justifying_votes`), and the slashing evidence
it holds. :func:`apply_chain` replays the votes through
:meth:`~knitweb.fabric.checkpoint.FinalityGadget.add_vote`, which checks each signature, the
witness sets and the 2/3 threshold, and derives justification and finality itself. A peer
can only send what the witnesses signed: a chain without a quorum of valid votes does not
advance the node. Evidence is checked from its own bytes before it counts.

**Issuance credits** (``claim-request``). A witness that refuses a claim or a Knit because
its view is short (a missing consumer nonce, a missing credit) asks its peers which credits
for that key they hold and it lacks (:func:`claim_reply` with ``pub``), then fetches each one
(``issuance``): the issuance record and settlement Knit the peer kept with its credit, and the
peer's own ``issuance-credit`` and ``knit-debit`` attestations. It credits only once a witness
quorum signed both (:func:`~knitweb.token.issuance.credit_witnessed`). Each fetch stops at the
quorum, so a witness asks as few peers as it needs.
"""

from __future__ import annotations

import asyncio
from typing import Callable, Optional

from ..core import canonical
from ..fabric.checkpoint import Checkpoint, CheckpointError, FinalityGadget
from .wire import WireError, attestation_from_record, attestation_to_record

__all__ = [
    "CHAIN_KIND",
    "CLAIM_REQUEST_KIND",
    "SYNC_KIND",
    "apply_chain",
    "catch_up",
    "claim_reply",
    "fetch_credits",
    "sync_reply",
]

SYNC_KIND = "checkpoint-sync"
CHAIN_KIND = "checkpoint-chain"
CLAIM_REQUEST_KIND = "claim-request"
MAX_SYNC_JUSTIFIED = 64       # justified checkpoints (each with a quorum of votes) per reply
MAX_SYNC_CHECKPOINTS = 1024   # checkpoint records per reply
MAX_SYNC_PAGES = 64           # replies taken from one peer in one catch-up
MAX_SYNC_EVIDENCE = 64
MAX_LISTED_CREDITS = 64       # issuance CIDs per ``claim-request`` listing
MAX_FETCHED_CREDITS = 16      # credits fetched in one round for one key


def _error(code: str, message: str) -> dict:
    return {"kind": "error", "code": code, "message": message}


def _epochs(gadget: FinalityGadget) -> tuple[int, int]:
    return gadget.last_finalised.epoch, gadget.last_justified.epoch


# -- checkpoints ----------------------------------------------------------------------------


def sync_reply(gadget: FinalityGadget, msg: dict) -> dict:
    """Answer a ``checkpoint-sync``: the chain above the requester's last finalised checkpoint.

    ``msg`` carries ``network``, ``after`` (an epoch) and ``cid`` (the requester's last
    finalised checkpoint). The reply has the checkpoints from there up to this node's last
    justified checkpoint, oldest first, a quorum of justifying votes for each justified one,
    and this node's evidence. ``more`` is true when the reply stopped at a size cap.
    """
    if msg.get("network") != gadget.network:
        return _error("bad-request", "checkpoint sync for another web")
    after, cid = msg.get("after"), msg.get("cid")
    base = gadget.checkpoints.get(cid) if isinstance(cid, str) else None
    if base is None or base.epoch != after:
        return _error("unknown-checkpoint", "the requester's checkpoint is not known here")
    top = gadget.last_justified
    if not gadget.is_ancestor(base.cid, top.cid):
        return _error("not-on-chain", "the requester's checkpoint is not on this chain")
    checkpoints, votes, justified, more = [], [], 0, False
    for cp in gadget.path(top, base):
        if len(checkpoints) >= MAX_SYNC_CHECKPOINTS or justified >= MAX_SYNC_JUSTIFIED:
            more = True
            break
        checkpoints.append(cp.to_record())
        if cp.cid in gadget.justified:
            votes += [attestation_to_record(v)
                      for v in gadget.justifying_votes(cp.cid, since=base.cid)]
            justified += 1
    evidence = [ev.to_record() for ev in list(gadget.evidence.values())[:MAX_SYNC_EVIDENCE]]
    return {"kind": CHAIN_KIND, "checkpoints": checkpoints, "votes": votes,
            "evidence": evidence, "more": more}


def apply_chain(
    gadget: FinalityGadget,
    reply: dict,
    *,
    reporter: str = "",
    on_evidence: Optional[Callable[[dict], object]] = None,
) -> int:
    """Replay a ``checkpoint-chain`` reply into ``gadget``; return the votes it newly kept.

    Evidence goes to ``on_evidence(record)`` first, which verifies it (a node passes its
    ``slashing-evidence`` handler). Checkpoints are added oldest first and stop at the first
    one that does not chain. Every vote then goes through ``add_vote``: a malformed or
    unsigned vote, a key outside the witness sets or a vote for an unknown checkpoint is
    skipped, and justification and finality follow only from the votes that count.
    """
    records = reply.get("checkpoints")
    votes = reply.get("votes")
    evidence = reply.get("evidence") or []
    if not isinstance(records, list) or not isinstance(votes, list) \
            or not isinstance(evidence, list):
        return 0
    if on_evidence is not None:
        for rec in evidence[:MAX_SYNC_EVIDENCE]:
            on_evidence(rec)
    for rec in records[:MAX_SYNC_CHECKPOINTS]:
        try:
            gadget.add_checkpoint(Checkpoint.from_record(rec))
        except (CheckpointError, KeyError, TypeError, ValueError):
            break
    kept = 0
    limit = MAX_SYNC_JUSTIFIED * max(1, len(gadget.known_keys))
    for rec in votes[:limit]:
        try:
            vote = attestation_from_record(rec)
            if canonical.cid(vote.record) in gadget.votes.get(vote.author_pub, {}):
                continue   # already kept: skip the signature check
            gadget.add_vote(vote, reporter=reporter)
            kept += 1
        except (WireError, CheckpointError, canonical.CanonicalError, KeyError, TypeError,
                ValueError):
            continue
    return kept


async def catch_up(p2p, peers, *, timeout_s: float = 2.0) -> bool:
    """Pull the finalised chain from ``peers``, one at a time; True if this node advanced.

    It stops at the first peer that moved this node forward, and pages through that peer
    while each reply advances it.
    """
    gadget = p2p.gadget
    start = _epochs(gadget)
    for peer in peers:
        for _ in range(MAX_SYNC_PAGES):
            before, final = _epochs(gadget), gadget.last_finalised
            msg = {"kind": SYNC_KIND, "network": gadget.network, "after": final.epoch,
                   "cid": final.cid}
            try:
                reply = await asyncio.wait_for(p2p._roundtrip(peer, msg), timeout_s)
            except (asyncio.TimeoutError, OSError, ValueError, RuntimeError):
                break   # P2PError is a RuntimeError, WireError a ValueError
            if reply.get("kind") != CHAIN_KIND:
                break
            apply_chain(gadget, reply, reporter=p2p._reporter_id,
                        on_evidence=lambda rec: p2p._handle_slashing_evidence({"evidence": rec}))
            p2p._sync_witness_policy()
            if not reply.get("more") or _epochs(gadget) == before:
                break
        if _epochs(gadget) > start:
            return True
    return False


# -- issuance credits -----------------------------------------------------------------------


def claim_reply(witness, msg: dict) -> dict:
    """Answer a ``claim-request`` as a witness.

    With ``pub``: ``claim-list`` with the newest issuance CIDs this witness credited to that key
    or settled from it. With ``issuance``: ``claim-credit`` with this witness's own credit, its
    debit of the settlement, and (unless ``source`` is false) the source it kept with the
    credit: the issuance record and the settlement Knit.
    """
    if witness is None:
        return _error("not-a-witness", "this node is not a witness of the web")
    pub = msg.get("pub")
    if isinstance(pub, str):
        return {"kind": "claim-list", "issuances": witness.issued_for(pub, MAX_LISTED_CREDITS)}
    cid = msg.get("issuance")
    entry = witness.issued(cid) if isinstance(cid, str) else None
    if entry is None or entry[1] is None:
        return _error("unknown-subject", "no credit with a source for this issuance")
    credit, source = entry
    out = {"kind": "claim-credit", "issuance": cid, "credit": attestation_to_record(credit)}
    settlement = source.get("settlement")
    if isinstance(settlement, dict):
        debit = witness.debit_at(settlement.get("from"), settlement.get("network"),
                                 settlement.get("from_nonce"))
        if debit is not None:
            out["debit"] = attestation_to_record(debit)
    if msg.get("source", True):
        out["source"] = source
    return out


def _settlement_nonce(source: dict) -> int:
    settlement = source.get("settlement") if isinstance(source, dict) else None
    nonce = settlement.get("from_nonce") if isinstance(settlement, dict) else None
    return nonce if isinstance(nonce, int) else -1


async def fetch_credits(p2p, pub: str, peers, *, timeout_s: float = 2.0) -> int:
    """Fetch and check the credits for ``pub`` that this witness lacks; return those credited.

    Each peer lists the credits it holds for ``pub``. For each one missing here, peers that
    hold it are asked in turn until a witness quorum of credits and settlement debits is in;
    only the first answer carries the source. The credits are then applied in the consumers'
    nonce order, again until no more apply, so a credit that waits on an earlier one still
    goes in. Nothing is credited without :func:`~knitweb.token.issuance.credit_witnessed`.
    """
    from ..ledger.finality import FinalityError
    from ..token.issuance import ClaimError, credit_witnessed  # deferred: token imports p2p

    witness, account = p2p.debit_witness, p2p.account
    policy = account.finality if account is not None else None
    if witness is None or policy is None:
        return 0

    async def ask(peer, msg):
        try:
            return await asyncio.wait_for(p2p._roundtrip(peer, msg), timeout_s)
        except (asyncio.TimeoutError, OSError, ValueError, RuntimeError):
            return {}

    holders: dict[str, list] = {}
    for peer in peers:
        reply = await ask(peer, {"kind": CLAIM_REQUEST_KIND, "pub": pub})
        listed = reply.get("issuances") if reply.get("kind") == "claim-list" else None
        for cid in (listed if isinstance(listed, list) else [])[:MAX_LISTED_CREDITS]:
            if isinstance(cid, str) and witness.issued(cid) is None:
                holders.setdefault(cid, []).append(peer)
    pending = []
    for cid, at in list(holders.items())[:MAX_FETCHED_CREDITS]:
        source, credits, debits = None, [], []
        for peer in at:
            reply = await ask(peer, {"kind": CLAIM_REQUEST_KIND, "issuance": cid,
                                     "source": source is None})
            if reply.get("kind") != "claim-credit" or reply.get("issuance") != cid:
                continue
            try:
                credits.append(attestation_from_record(reply.get("credit")))
                if reply.get("debit") is not None:
                    debits.append(attestation_from_record(reply.get("debit")))
            except WireError:
                continue
            if source is None and isinstance(reply.get("source"), dict):
                source = reply["source"]
            if source is not None and len(credits) >= policy.required \
                    and len(debits) >= policy.required:
                break
        if source is not None:
            pending.append((source, credits, debits))
    pending.sort(key=lambda item: _settlement_nonce(item[0]))
    credited, progress = 0, True
    while pending and progress:
        progress = False
        for item in list(pending):
            try:
                credit_witnessed(witness, *item, policy)
            except (ClaimError, FinalityError):
                continue
            pending.remove(item)
            credited += 1
            progress = True
    if credited:
        p2p.save_state()
    return credited
