"""Finality gadget — checkpoints that become irreversible, in the style of Casper FFG.

The witness quorum of :mod:`knitweb.ledger.finality` confirms one received Knit at a time. This
module adds the layer on top: witnesses vote on **checkpoints**, and a checkpoint that is
*finalised* cannot be reverted unless at least ``2q − n`` witnesses (≥ n/3 at the default quorum)
sign votes that are provably slashable. The spec and the safety argument are in
``docs/FINALITY.md``.

* A :class:`Checkpoint` is a content-addressed record ``{epoch, parent, state}``. ``state`` is the
  CID of the accepted state or feed head at the epoch boundary; ``parent`` is the checkpoint of
  the previous epoch, so the checkpoints form a tree rooted at a genesis checkpoint (epoch 0). A
  checkpoint may also declare the next witness set (``witnesses``).
* A **vote** is a signed ``checkpoint-vote`` record (the fabric :class:`~.attest.Attestation`
  envelope, author field ``witness``) naming a source and a target checkpoint with their epochs.
* A target is **justified** when a quorum of the witness set votes for the link from a justified
  source that is its ancestor. The genesis checkpoint is justified and finalised by definition.
* A justified checkpoint is **finalised** when a quorum link goes from it to its direct child
  (the checkpoint of the next epoch whose ``parent`` it is).
* Two different votes for one target epoch, or a vote whose span surrounds another, by the same
  key are slashable. :class:`FinalityGadget` detects them and keeps a
  :class:`~.equivocation.VoteSlashing` record that anyone can verify. Two ``knit-debit``
  attestations by one witness for one sender nonce naming different Knits are slashable too
  (:meth:`FinalityGadget.observe_debit`).

**Witness-set changes happen only at finalised checkpoints.** A set declared in checkpoint ``f``
takes effect alone only once a checkpoint at or above ``f`` is finalised. Until then a link above
``f`` needs a quorum of both the old and the declared set, so the old set co-signs the hand-over.
A slashed key is removed this way: :meth:`FinalityGadget.propose` declares the set without it.

The justified and finalised sets are a fixpoint over all stored votes, so they do not depend on
the order in which votes arrive, and adding votes can only add to them.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from typing import Callable, Iterable, Optional

from ..core import canonical, crypto
from ..ledger.finality import FinalityPolicy
from ..ledger.knit import MAINNET
from .attest import Attestation
from .equivocation import (
    FALSE_ATTESTATION,
    FALSE_WORK,
    VOTE_KIND,
    VoteSlashing,
    debit_slot,
    prove_vote_slashing,
    verify_vote_slashing,
    vote_epochs,
)

__all__ = [
    "CHECKPOINT_KIND",
    "VOTE_KIND",
    "Checkpoint",
    "CheckpointError",
    "CheckpointWitness",
    "FinalityGadget",
    "sign_vote",
    "vote_record",
]

CHECKPOINT_KIND = "checkpoint"


class CheckpointError(ValueError):
    """A malformed checkpoint or vote, or a vote this witness refuses to sign."""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Checkpoint:
    """The state at one epoch boundary, linked to the checkpoint of the previous epoch."""

    epoch: int
    parent: Optional[str]   # CID of the epoch-1 checkpoint; None only for genesis (epoch 0)
    state: str              # CID of the accepted state or feed head at this boundary
    witnesses: Optional[tuple[str, ...]] = None   # declares the next witness set (sorted keys)

    def __post_init__(self) -> None:
        if not _is_int(self.epoch) or self.epoch < 0:
            raise CheckpointError("epoch must be a non-negative int")
        if (self.epoch == 0) != (self.parent is None):
            raise CheckpointError("only the epoch-0 checkpoint has no parent")
        if self.parent is not None and (not isinstance(self.parent, str) or not self.parent):
            raise CheckpointError("parent must be a checkpoint CID")
        if not isinstance(self.state, str) or not self.state:
            raise CheckpointError("state must be a non-empty CID")
        if self.witnesses is not None:
            keys = tuple(self.witnesses)
            if not all(isinstance(key, str) for key in keys):
                raise CheckpointError("witnesses must be public key strings")
            if not keys or list(keys) != sorted(set(keys)):
                raise CheckpointError("witnesses must be a non-empty, sorted list of unique keys")
            for key in keys:
                try:
                    crypto.address(key)
                except (TypeError, ValueError):
                    raise CheckpointError(f"not a canonical public key: {key!r}") from None
            object.__setattr__(self, "witnesses", keys)

    def to_record(self) -> dict:
        record = {
            "kind": CHECKPOINT_KIND,
            "epoch": self.epoch,
            "parent": self.parent,
            "state": self.state,
        }
        if self.witnesses is not None:
            record["witnesses"] = list(self.witnesses)
        return record

    @cached_property
    def cid(self) -> str:
        return canonical.cid(self.to_record())

    @classmethod
    def from_record(cls, record) -> "Checkpoint":
        """Parse a checkpoint record. Raises :class:`CheckpointError` when it is malformed."""
        if not isinstance(record, dict) or record.get("kind") != CHECKPOINT_KIND:
            raise CheckpointError("not a checkpoint record")
        if not set(record) <= {"kind", "epoch", "parent", "state", "witnesses"}:
            raise CheckpointError("unknown checkpoint field")
        witnesses = record.get("witnesses")
        if witnesses is not None and not isinstance(witnesses, list):
            raise CheckpointError("witnesses must be a list")
        return cls(
            epoch=record.get("epoch"),
            parent=record.get("parent"),
            state=record.get("state"),
            witnesses=None if witnesses is None else tuple(witnesses),
        )

    def child(self, state: str, witnesses: Optional[Iterable[str]] = None) -> "Checkpoint":
        """The checkpoint of the next epoch on top of this one."""
        keys = None if witnesses is None else tuple(sorted(witnesses))
        return Checkpoint(self.epoch + 1, self.cid, state, keys)


def vote_record(source: Checkpoint, target: Checkpoint, witness: str, network: int) -> dict:
    """The ``checkpoint-vote`` record a witness (by address) signs for the link source → target."""
    return {
        "kind": VOTE_KIND,
        "network": network,
        "source": {"epoch": source.epoch, "cid": source.cid},
        "target": {"epoch": target.epoch, "cid": target.cid},
        "witness": witness,
    }


def sign_vote(
    priv: str, source: Checkpoint, target: Checkpoint, network: int = MAINNET
) -> Attestation:
    """Sign a vote without any slashing protection (see :class:`CheckpointWitness`)."""
    pub = crypto.public_from_private(priv)
    record = vote_record(source, target, crypto.address(pub), network)
    return Attestation(record, pub, crypto.sign(priv, canonical.encode(record)))


class CheckpointWitness:
    """A witness key that never signs a slashable pair of votes.

    It remembers the highest source and target epoch it has signed and refuses a vote whose
    target epoch is not higher, or whose source epoch is lower. Votes signed this way never form
    a double vote (target epochs strictly increase) or a surround vote (source epochs never
    decrease). The memory is local: a witness that restarts must keep it.
    """

    def __init__(self, priv: str, network: int = MAINNET) -> None:
        self.priv = priv
        self.network = network
        self.pub = crypto.public_from_private(priv)
        self.address = crypto.address(self.pub)
        self.last: Optional[tuple[int, int]] = None   # (source epoch, target epoch) last signed

    def vote(self, source: Checkpoint, target: Checkpoint) -> Attestation:
        """Sign source → target, or raise :class:`CheckpointError` if it could be slashed."""
        if target.epoch <= source.epoch:
            raise CheckpointError("the target must be at a later epoch than the source")
        if self.last is not None:
            last_source, last_target = self.last
            if target.epoch <= last_target:
                raise CheckpointError("already voted for this target epoch or a later one")
            if source.epoch < last_source:
                raise CheckpointError("source is older than the source of an earlier vote")
        vote = sign_vote(self.priv, source, target, self.network)
        self.last = (source.epoch, target.epoch)
        return vote


class FinalityGadget:
    """Tracks checkpoints and votes; derives justified and finalised checkpoints and evidence.

    ``witnesses``/``quorum`` are the initial witness set (``quorum=None``: ``⌊2n/3⌋ + 1``). A set
    declared by a checkpoint always uses the default quorum. ``on_slash(evidence)`` is called once
    per offending key when evidence first verifies; it is the hook for an economic penalty, which
    this module does not apply. ``evidence`` is a :class:`~.equivocation.VoteSlashing`;
    ``evidence.offence`` is ``"double-vote"``, ``"surround-vote"``, ``"double-debit"`` or
    ``"false-work"`` (a registered attester, #412; the signature is unchanged).
    """

    def __init__(
        self,
        genesis: Checkpoint,
        witnesses: Iterable[str],
        quorum: Optional[int] = None,
        *,
        network: int = MAINNET,
        on_slash: Optional[Callable[[VoteSlashing], None]] = None,
        work_check: Optional[Callable[[dict, str], bool]] = None,
        min_attester_bond: int = 1,
        unit_beacon: Optional[Callable[[int], Optional[bytes]]] = None,
    ) -> None:
        if genesis.epoch != 0:
            raise CheckpointError("genesis must be the epoch-0 checkpoint")
        if genesis.witnesses is not None:
            raise CheckpointError("pass the initial witness set to the gadget, not to genesis")
        self.genesis = genesis
        self.network = network
        self.on_slash = on_slash
        # False-work evidence (#412): re-execution, injected from above the fabric layer
        # (``pouw.job.job_record_contradicts``), and the attester keys it may name.
        self.work_check = work_check
        # The seed of an epoch's work samples (#448): false work over a sampled unit verifies
        # only against it. None: such evidence does not verify here.
        self.unit_beacon = unit_beacon
        self.attesters: set[str] = set()
        if not isinstance(min_attester_bond, int) or isinstance(min_attester_bond, bool) \
                or min_attester_bond < 1:
            raise CheckpointError("min_attester_bond must be an int >= 1")
        self.min_attester_bond = min_attester_bond   # PLS-wei an attester must hold locked
        self.initial = FinalityPolicy(frozenset(witnesses), quorum)
        self.checkpoints: dict[str, Checkpoint] = {genesis.cid: genesis}
        # Every stored vote per witness key, by record CID (kept for evidence and recounting).
        self.votes: dict[str, dict[str, Attestation]] = {}
        # (source cid, target cid) -> keys that voted for that link (target descends from source).
        self.links: dict[tuple[str, str], set[str]] = {}
        # The same links with each key's vote, and the sources linked to each target: what a
        # peer that missed epochs is sent to replay the justification (:meth:`justifying_votes`).
        self.link_votes: dict[tuple[str, str], dict[str, Attestation]] = {}
        self.sources: dict[str, set[str]] = {}
        self.justified: set[str] = {genesis.cid}
        self.finalised: set[str] = {genesis.cid}
        self.evidence: dict[str, VoteSlashing] = {}   # offending key -> first verified evidence
        # (witness key, from, network, from_nonce) -> the first knit-debit attestation indexed.
        self.debits: dict[tuple[str, str, int, int], Attestation] = {}
        # Keys of the initial set and of every declared set; votes from other keys are refused.
        self.known_keys: set[str] = set(self.initial.witnesses)
        self.declared: dict[str, FinalityPolicy] = {}   # checkpoint cid -> the set it declares
        # A finalised checkpoint adopted without its ancestors (fast sync, :meth:`anchor`): its
        # cid and the witness set in force at it. Parent walks stop there.
        self._anchor: Optional[tuple[str, FinalityPolicy]] = None

    # -- checkpoints ------------------------------------------------------------------------

    def add_checkpoint(self, checkpoint: Checkpoint) -> bool:
        """Store a checkpoint whose parent is known. Returns False if it was already known."""
        cid = checkpoint.cid
        if cid in self.checkpoints:
            return False
        parent = self.checkpoints.get(checkpoint.parent) if checkpoint.parent else None
        if parent is None:
            raise CheckpointError("unknown parent checkpoint")
        if checkpoint.epoch != parent.epoch + 1:
            raise CheckpointError("a checkpoint must be one epoch after its parent")
        self.checkpoints[cid] = checkpoint
        if checkpoint.witnesses is not None:
            self.declared[cid] = FinalityPolicy(frozenset(checkpoint.witnesses))
            self.known_keys.update(checkpoint.witnesses)
        return True

    def anchor(self, checkpoint: Checkpoint, policy: FinalityPolicy) -> bool:
        """Start from ``checkpoint``, finalised elsewhere, without its ancestors (fast sync, #460).

        The caller has checked that ``checkpoint`` is finalised under ``policy``, the witness
        set in force at it (``fabric.finality_proof.verify_link``): a quorum signed the link
        to its direct child. Nothing is checked here. The checkpoint becomes justified and
        finalised, the base of every later checkpoint, and ``policy`` is the set in force at it.
        Its ancestors, and the votes that justified them, stay unknown: a vote whose source is
        below it is refused as an unknown checkpoint.

        Returns False and changes nothing when the checkpoint is not above this gadget's last
        finalised one, or when it declares a witness set (a set change is proved by a later
        checkpoint). Anchoring twice moves the base up.
        """
        if checkpoint.epoch <= self.last_finalised.epoch or checkpoint.witnesses is not None:
            return False
        if checkpoint.cid in self.checkpoints:
            return False   # the chain is known: it finalises through its votes
        self.checkpoints[checkpoint.cid] = checkpoint
        self.justified.add(checkpoint.cid)
        self.finalised.add(checkpoint.cid)
        self.known_keys.update(policy.witnesses)
        self._anchor = (checkpoint.cid, policy)
        return True

    def is_ancestor(self, ancestor: str, cid: str) -> bool:
        """True iff checkpoint ``ancestor`` is ``cid`` or lies on its parent chain."""
        a, cp = self.checkpoints.get(ancestor), self.checkpoints.get(cid)
        if a is None or cp is None:
            return False
        while cp.epoch > a.epoch:
            cp = self.checkpoints.get(cp.parent)   # None below an anchor (fast sync)
            if cp is None:
                return False
        return cp.cid == ancestor

    def path(self, target: Checkpoint, since: Checkpoint) -> list[Checkpoint]:
        """``target``'s chain above ``since.epoch``, oldest first (records a receiver may lack)."""
        chain, cp = [], target
        while cp.epoch > since.epoch:
            chain.append(cp)
            parent = self.checkpoints.get(cp.parent)
            if parent is None:
                break
            cp = parent
        return chain[::-1]

    def conflicting(self, a: str, b: str) -> bool:
        """True iff neither checkpoint is an ancestor of the other (they are on different forks)."""
        return not (self.is_ancestor(a, b) or self.is_ancestor(b, a))

    # -- witness sets -----------------------------------------------------------------------

    def _set_in_force(self, cid: str) -> FinalityPolicy:
        """The latest set declared at or below ``cid`` (the initial set if none)."""
        cp = self.checkpoints[cid]
        while True:
            if cp.cid in self.declared:
                return self.declared[cp.cid]
            if self._anchor is not None and cp.cid == self._anchor[0]:
                return self._anchor[1]
            if cp.parent is None:
                return self.initial
            cp = self.checkpoints[cp.parent]

    def _live_sets(self, source: str) -> list[FinalityPolicy]:
        """The sets a link from ``source`` needs a quorum of.

        The set in force at the latest finalised checkpoint at or below ``source``, plus every
        set declared above that checkpoint up to ``source`` (changes not yet finalised), oldest
        first, so the last entry is the newest set.
        """
        pending: list[FinalityPolicy] = []
        cp = self.checkpoints[source]
        while cp.cid not in self.finalised:
            if cp.cid in self.declared:
                pending.append(self.declared[cp.cid])
            cp = self.checkpoints[cp.parent]   # genesis is finalised, so this ends
        return [self._set_in_force(cp.cid), *reversed(pending)]

    def _supermajority(self, source: str, voters: set[str]) -> bool:
        return all(len(voters & p.witnesses) >= p.required for p in self._live_sets(source))

    def policy(self) -> FinalityPolicy:
        """The witness set in force at the latest finalised checkpoint.

        This is the set a received Knit's debit attestations are counted against
        (:class:`~knitweb.ledger.finality.FinalityPolicy`), so credits follow every witness-set
        change, but only once it is final.
        """
        return self._set_in_force(self.last_finalised.cid)

    def propose(self, parent: Checkpoint, state: str) -> Checkpoint:
        """The next checkpoint on top of ``parent``; it declares a set without slashed keys.

        A set is declared only when the newest set on ``parent``'s chain still holds a key with
        verified evidence, and only if keys remain.
        """
        newest = self._live_sets(parent.cid)[-1].witnesses
        keep = newest - set(self.evidence)
        witnesses = keep if keep and keep != newest else None
        return parent.child(state, witnesses)

    # -- votes ------------------------------------------------------------------------------

    def add_vote(
        self,
        vote: Attestation,
        checkpoints: Iterable[Checkpoint] = (),
        *,
        reporter: str = "",
    ) -> str:
        """Store a signed vote and update justification and finality.

        ``checkpoints`` may carry records the vote needs (oldest first, each with a known
        parent). Returns ``"duplicate"`` (this record was already stored), ``"slashable"`` (it
        forms a double or surround vote with an earlier vote of the same key; the evidence is in
        :attr:`evidence`) or ``"kept"``. Raises :class:`CheckpointError` for a malformed or
        unsigned vote, a key outside every known witness set, another web, or unknown checkpoints.
        """
        record = vote.record
        epochs = vote_epochs(record)
        if epochs is None:
            raise CheckpointError("not a well-formed checkpoint vote")
        if record["network"] != self.network:
            raise CheckpointError("vote is for another web")
        if epochs[0] >= epochs[1]:
            raise CheckpointError("the target must be at a later epoch than the source")
        checkpoints = list(checkpoints)
        keys = set(self.known_keys)
        for cp in checkpoints:
            keys.update(cp.witnesses or ())
        if vote.author_pub not in keys:
            raise CheckpointError("not a witness key")
        if not vote.verify(author_field="witness"):
            raise CheckpointError("vote is not signed by its witness")
        for cp in checkpoints:
            self.add_checkpoint(cp)
        source = self.checkpoints.get(record["source"]["cid"])
        target = self.checkpoints.get(record["target"]["cid"])
        if source is None or target is None:
            raise CheckpointError("unknown source or target checkpoint")
        if (source.epoch, target.epoch) != epochs:
            raise CheckpointError("vote epochs do not match its checkpoints")

        kept = self.votes.setdefault(vote.author_pub, {})
        key = canonical.cid(record)
        if key in kept:
            return "duplicate"
        status = "kept"
        for earlier in kept.values():
            evidence = prove_vote_slashing(earlier, vote, reporter)
            if evidence is not None:
                self._slash(evidence)
                status = "slashable"
                break
        kept[key] = vote
        if self.is_ancestor(source.cid, target.cid):   # a link across forks never counts
            link = (source.cid, target.cid)
            self.links.setdefault(link, set()).add(vote.author_pub)
            self.link_votes.setdefault(link, {})[vote.author_pub] = vote
            self.sources.setdefault(target.cid, set()).add(source.cid)
            self._update()
        return status

    def justifying_votes(self, cid: str, since: Optional[str] = None) -> list[Attestation]:
        """Votes of one quorum link that justifies checkpoint ``cid`` (empty if none does).

        The link is from a justified source, the parent first (that link also finalises the
        parent). The votes are a smallest prefix (by key) that makes a quorum of every set a
        peer whose last finalised checkpoint is ``since`` needs for that link: the set in force
        at ``since`` and every set declared above it up to the source. That peer has not
        finalised a hand-over yet, so the old set must co-sign it there even where this gadget
        needs only the new one. If no prefix does, all the link's votes are returned. A peer
        replaying them with :meth:`add_vote` justifies ``cid`` as well, and checks every
        signature and the quorum itself.
        """
        cp = self.checkpoints.get(cid)
        parent = cp.parent if cp is not None else None
        for source in sorted(self.sources.get(cid, ()), key=lambda s: (s != parent, s)):
            if source not in self.justified:
                continue
            sets = self._sets_since(source, since)
            votes = self.link_votes.get((source, cid), {})
            chosen: set[str] = set()
            for key in sorted(votes):
                chosen.add(key)
                if all(len(chosen & p.witnesses) >= p.required for p in sets):
                    return [votes[k] for k in sorted(chosen)]
            if votes:
                return [votes[k] for k in sorted(votes)]
        return []

    def _sets_since(self, source: str, since: Optional[str]) -> list[FinalityPolicy]:
        """The sets a link from ``source`` needs at a peer whose last finalised is ``since``."""
        anchor = self.checkpoints.get(since) if since is not None else None
        if anchor is None or not self.is_ancestor(anchor.cid, source):
            return self._live_sets(source)
        pending: list[FinalityPolicy] = []
        cp = self.checkpoints[source]
        while cp.epoch > anchor.epoch:
            if cp.cid in self.declared:
                pending.append(self.declared[cp.cid])
            cp = self.checkpoints[cp.parent]
        return [self._set_in_force(anchor.cid), *reversed(pending)]

    def observe_debit(
        self, attestation: Attestation, *, index: bool, reporter: str = ""
    ) -> Optional[VoteSlashing]:
        """Check a ``knit-debit`` attestation by a known witness against the one indexed earlier.

        Returns the evidence (and slashes the key) when this attestation and the indexed one
        name different Knits for the same ``(from, network, from_nonce)``. Otherwise it indexes
        the attestation when ``index`` is true and none is indexed for that slot yet, and
        returns None. The caller chooses which slots to index (a node indexes the slots of the
        Knits it holds pending), which keeps the index bounded. Malformed or unsigned
        attestations and keys outside every known witness set are ignored.
        """
        slot = debit_slot(attestation.record)
        if slot is None or attestation.author_pub not in self.known_keys:
            return None
        attestation = Attestation(attestation.record, attestation.author_pub, attestation.sig)
        if not attestation.verify(author_field="witness"):
            return None
        key = (attestation.author_pub, *slot)
        earlier = self.debits.get(key)
        if earlier is None:
            if index:
                self.debits[key] = attestation
            return None
        evidence = prove_vote_slashing(earlier, attestation, reporter)
        if evidence is not None:
            self._slash(evidence)
        return evidence

    def register_attester(self, pub: str, *, bond: int) -> None:
        """Make ``pub`` a key whose false-work evidence this gadget accepts (#412).

        Only a bonded attester is registered: ``bond`` is the PLS-wei ``pub`` holds locked as an
        attester bond (``ledger.lock.LockBook.bond``), and it must be at least
        ``min_attester_bond``. Its evidence then reaches ``on_slash``, where
        ``LockBook.on_slash`` burns the bond.
        """
        if not isinstance(bond, int) or isinstance(bond, bool) or bond < self.min_attester_bond:
            raise CheckpointError(f"an attester needs a bond of at least {self.min_attester_bond}")
        self.attesters.add(pub)

    def add_evidence(self, evidence: VoteSlashing, *, verifiers: Iterable[str] = ()) -> bool:
        """Accept evidence from elsewhere. True iff it verifies for a witness of this web,
        or, for false work, for a registered attester (with a ``work_check``).

        A ``false-attestation`` offender (cooperative verification, :mod:`.coop`) is usually not a
        witness: such evidence is also accepted for a key in ``verifiers``, the live verifier set
        of the caller. A slashed witness leaves the set as usual; other keys only reach
        ``on_slash``.
        """
        if not verify_vote_slashing(evidence, work_check=self.work_check,
                                    beacon=self.unit_beacon):
            return False
        key = evidence.author_pub
        if evidence.offence == FALSE_WORK:
            if key not in self.attesters:
                return False
        elif evidence.network != self.network or not (
            key in self.known_keys
            or (evidence.offence == FALSE_ATTESTATION and key in frozenset(verifiers))
        ):
            return False
        self._slash(evidence)
        return True

    def _slash(self, evidence: VoteSlashing) -> None:
        if evidence.author_pub in self.evidence:
            return
        self.evidence[evidence.author_pub] = evidence
        if self.on_slash is not None:
            self.on_slash(evidence)

    def _update(self) -> None:
        """Extend the justified and finalised sets to the fixpoint of the stored links."""
        epoch = {cid: cp.epoch for cid, cp in self.checkpoints.items()}
        order = sorted(self.links, key=lambda link: (epoch[link[1]], epoch[link[0]], link))
        changed = True
        while changed:
            changed = False
            for source, target in order:
                if source not in self.justified:
                    continue
                new_target = target not in self.justified
                new_final = (source not in self.finalised
                             and self.checkpoints[target].parent == source)
                if not (new_target or new_final):
                    continue
                if not self._supermajority(source, self.links[(source, target)]):
                    continue
                self.justified.add(target)
                if new_final:
                    self.finalised.add(source)
                changed = True

    # -- views ------------------------------------------------------------------------------

    @property
    def last_finalised(self) -> Checkpoint:
        """The finalised checkpoint with the highest epoch."""
        return self.checkpoints[max(self.finalised, key=lambda c: (self.checkpoints[c].epoch, c))]

    @property
    def last_justified(self) -> Checkpoint:
        """The justified checkpoint with the highest epoch."""
        return self.checkpoints[max(self.justified, key=lambda c: (self.checkpoints[c].epoch, c))]

    def source_for(self, target: Checkpoint) -> Checkpoint:
        """The highest justified strict ancestor of ``target``: the source an honest vote uses."""
        cp = self.checkpoints.get(target.parent) if target.parent else None
        if cp is None:
            raise CheckpointError("unknown parent checkpoint")
        while cp.cid not in self.justified:
            cp = self.checkpoints[cp.parent]
        return cp
