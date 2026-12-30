"""Versioned Knowledge Assets — tracked, revisioned contributions to the DKG.

:mod:`knitweb.anchor.origintrail` publishes a single checkpoint ``state_root`` to the
OriginTrail Decentralised Knowledge Graph as a *flat* Knowledge Asset: each submission
is an independent assertion keyed by ``(state_root, timestamp)``. That is enough to
*anchor* a root, but it cannot express what a knowledge graph is for — a body of
knowledge that **grows and is revised over time**, where a new state supersedes a prior
one and a reader can walk the lineage.

This module adds that missing layer: a **versioned Knowledge Asset**. An asset has a
stable identity (``base``) derived from immutable descriptor fields, and an append-only
chain of **states** (revisions 0, 1, 2, …). Each state commits the content id of the
contribution it carries and links the ``assertion_id`` of its predecessor, so the chain
is tamper-evident: revision *N* names exactly revision *N−1*, and a verifier can confirm
the lineage offline with no trust in the publisher. This matches OriginTrail's own model,
where a UAL addresses an asset and each asset has versioned states.

Two UALs follow from that:

* the **base UAL** ``did:dkg:knitweb/<base>`` resolves to the current head (latest state);
* the **version UAL** ``did:dkg:knitweb/<base>/<revision>`` pins one immutable state.

Both are **content-derived** (the ``base`` and every ``assertion_id`` are CIDv1s over
canonical CBOR), so a verifier recomputes and checks them without trusting the graph.

The first contributor wired in is :mod:`knitweb.quantum`: a published circuit, result or
system record becomes a versioned knowledge-graph contribution via
:func:`quantum_contribution`, so an improved circuit (v2) supersedes the one it replaces
(v1) in a chain anyone can audit — the quantum work and the knowledge-graph work are the
same ledger.

Everything on the committed path is integer/string only (canonical-CBOR determinism); no
float ever enters an assertion, and no external dependency touches the hash path. The
in-process :class:`VersionedKnowledgeGraph` proves the full publish/resolve/verify loop
today; a production backend POSTs the identical assertion to a DKG node and keeps the same
UAL contract.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..core import canonical
from .origintrail import DKG_NAMESPACE

__all__ = [
    "KnowledgeAssetState",
    "base_id",
    "genesis",
    "revise",
    "verify_chain",
    "VersionedKnowledgeGraph",
    "quantum_contribution",
    "DKG_NAMESPACE",
]


def _require_int(name: str, value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be int")


def _require_str(name: str, value: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be str")


def base_id(kind: str, subject: str, author: str) -> str:
    """Stable asset identity (CIDv1) from immutable descriptor fields.

    The ``base`` is independent of any revision's content, so every state of the
    same asset shares it — that is what makes the version UALs line up under one base.
    """
    _require_str("kind", kind)
    _require_str("subject", subject)
    _require_str("author", author)
    return canonical.cid(
        {
            "@type": "KnitwebKnowledgeAsset",
            "kind": kind,
            "subject": subject,
            "author": author,
        }
    )


# ---------------------------------------------------------------------------
# KnowledgeAssetState — one immutable revision in an asset's lineage
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KnowledgeAssetState:
    """One revision of a versioned Knowledge Asset.

    ``content_cid`` is the content id of the thing contributed at this revision (e.g. a
    quantum result record's CID, or a checkpoint ``state_root``). ``previous_assertion``
    is ``""`` at revision 0 and otherwise the ``assertion_id`` of the preceding state, so
    the states form a verifiable chain. The assertion is a schema.org JSON-LD object,
    matching :mod:`knitweb.anchor.origintrail`.
    """

    base: str
    revision: int
    kind: str
    content_cid: str
    previous_assertion: str
    author: str
    timestamp: int

    def __post_init__(self) -> None:
        _require_str("base", self.base)
        _require_int("revision", self.revision)
        _require_str("kind", self.kind)
        _require_str("content_cid", self.content_cid)
        _require_str("previous_assertion", self.previous_assertion)
        _require_str("author", self.author)
        _require_int("timestamp", self.timestamp)
        if self.revision < 0:
            raise ValueError("revision must be non-negative")
        if self.revision == 0 and self.previous_assertion != "":
            raise ValueError("revision 0 must have no previous_assertion")
        if self.revision > 0 and not self.previous_assertion:
            raise ValueError("revision > 0 must name a previous_assertion")
        if not self.content_cid:
            raise ValueError("content_cid must be non-empty")

    def to_assertion(self) -> dict:
        """The canonical JSON-LD assertion committed to the knowledge graph."""
        return {
            "@context": "https://schema.org",
            "@type": "KnitwebKnowledgeAssetState",
            "base": self.base,
            "revision": self.revision,
            "kind": self.kind,
            "contentCid": self.content_cid,
            "previousAssertion": self.previous_assertion,
            "author": self.author,
            "anchoredAt": self.timestamp,
        }

    @property
    def assertion_id(self) -> str:
        """Content id (CIDv1) of this state's assertion — its DKG state identity."""
        return canonical.cid(self.to_assertion())

    @property
    def base_ual(self) -> str:
        """UAL of the asset (resolves to the head/latest state)."""
        return f"{DKG_NAMESPACE}/{self.base}"

    @property
    def version_ual(self) -> str:
        """UAL pinning this immutable revision."""
        return f"{DKG_NAMESPACE}/{self.base}/{self.revision}"


def genesis(kind: str, subject: str, content_cid: str, author: str,
            timestamp: int) -> KnowledgeAssetState:
    """Build revision 0 of a new asset (no predecessor)."""
    return KnowledgeAssetState(
        base=base_id(kind, subject, author),
        revision=0,
        kind=kind,
        content_cid=content_cid,
        previous_assertion="",
        author=author,
        timestamp=timestamp,
    )


def revise(previous: KnowledgeAssetState, content_cid: str,
           timestamp: int) -> KnowledgeAssetState:
    """Build the next revision, superseding ``previous`` and linking its assertion."""
    return KnowledgeAssetState(
        base=previous.base,
        revision=previous.revision + 1,
        kind=previous.kind,
        content_cid=content_cid,
        previous_assertion=previous.assertion_id,
        author=previous.author,
        timestamp=timestamp,
    )


def verify_chain(states: list[KnowledgeAssetState]) -> bool:
    """True iff ``states`` is a valid lineage: contiguous revisions 0..N over one base,
    each linking its predecessor's ``assertion_id`` (no forks, no gaps)."""
    if not states:
        return False
    ordered = sorted(states, key=lambda s: s.revision)
    base = ordered[0].base
    for i, s in enumerate(ordered):
        if s.revision != i or s.base != base:
            return False
        if i == 0:
            if s.previous_assertion != "":
                return False
        elif s.previous_assertion != ordered[i - 1].assertion_id:
            return False
    return True


# ---------------------------------------------------------------------------
# VersionedKnowledgeGraph — in-process DKG that enforces the version chain
# ---------------------------------------------------------------------------

class VersionedKnowledgeGraph:
    """An append-only, versioned Knowledge-Asset store.

    ``publish`` accepts the next state of an asset only if it extends the current head
    (revision ``head+1`` linking the head's ``assertion_id``) — or is revision 0 for an
    asset not seen before. This rejects forks and non-contiguous revisions, so the graph
    never holds two conflicting heads for one asset. ``resolve`` serves a version UAL as
    that immutable state and a base UAL as the head, proving the round-trip.
    """

    target = "origintrail"

    def __init__(self) -> None:
        self._states: dict[str, dict] = {}                 # version_ual -> assertion
        self._head: dict[str, KnowledgeAssetState] = {}    # base -> head state

    def publish(self, state: KnowledgeAssetState) -> str:
        """Append ``state`` to its asset's chain; return its version UAL."""
        head = self._head.get(state.base)
        if head is None:
            if state.revision != 0 or state.previous_assertion != "":
                raise ValueError(
                    "first state of an asset must be revision 0 with no predecessor"
                )
        else:
            if state.revision != head.revision + 1:
                raise ValueError(
                    f"revision must be {head.revision + 1}, got {state.revision}"
                )
            if state.previous_assertion != head.assertion_id:
                raise ValueError("previousAssertion must link to the current head")
        self._states[state.version_ual] = state.to_assertion()
        self._head[state.base] = state
        return state.version_ual

    def head(self, base: str) -> KnowledgeAssetState | None:
        """The latest state of the asset identified by ``base`` (None if unknown)."""
        return self._head.get(base)

    def history(self, base: str) -> list[KnowledgeAssetState]:
        """Every state 0..head of the asset, in revision order (empty if unknown)."""
        head = self._head.get(base)
        if head is None:
            return []
        # Reconstruct the chain from stored assertions by following revisions.
        out: list[dict] = []
        for rev in range(head.revision + 1):
            out.append(self._states[f"{DKG_NAMESPACE}/{base}/{rev}"])
        return [
            KnowledgeAssetState(
                base=a["base"],
                revision=a["revision"],
                kind=a["kind"],
                content_cid=a["contentCid"],
                previous_assertion=a["previousAssertion"],
                author=a["author"],
                timestamp=a["anchoredAt"],
            )
            for a in out
        ]

    def resolve(self, asset_ual: str) -> dict | None:
        """Resolve a version UAL to its state, or a base UAL to the head (None if unknown)."""
        if asset_ual in self._states:
            return self._states[asset_ual]
        prefix = f"{DKG_NAMESPACE}/"
        if asset_ual.startswith(prefix):
            remainder = asset_ual[len(prefix):]
            if "/" not in remainder:  # base UAL -> head
                head = self._head.get(remainder)
                if head is not None:
                    return head.to_assertion()
        return None


# ---------------------------------------------------------------------------
# Quantum bridge — quantum records as versioned knowledge-graph contributions
# ---------------------------------------------------------------------------

def _default_subject(rec: dict) -> str:
    """A stable per-asset key so successive revisions of the same thing chain together.

    A circuit is versioned by name; a result by the circuit it executed; a system by its
    backend id. Falls back to the content id (each is then its own single-state asset).
    """
    kind = rec.get("kind", "")
    if kind == "quantum-circuit":
        return rec.get("name", "") or rec.get("circuit_cid", "")
    if kind == "quantum-result":
        return rec.get("circuit_cid", "")
    if kind == "quantum-system":
        return rec.get("backend_cid", "")
    return ""


def quantum_contribution(graph: VersionedKnowledgeGraph, record, author: str,
                         timestamp: int, subject: str | None = None
                         ) -> tuple[KnowledgeAssetState, str]:
    """Publish a quantum fabric record as the next versioned contribution to the DKG.

    ``record`` is any quantum record (``QuantumCircuitRecord`` / ``QuantumResultRecord`` /
    ``QuantumSystemRecord``). The first contribution for a subject opens the asset at
    revision 0; each later one supersedes the current head. Returns the new state and its
    version UAL. The asset's content at each revision is the record's own fabric CID, so
    the knowledge-graph lineage and the fabric records stay bound by content id.
    """
    rec = record.to_record()
    kind = rec["kind"]
    content_cid = record.cid
    subj = subject if subject is not None else _default_subject(rec)
    if not subj:
        subj = content_cid
    base = base_id(kind, subj, author)
    head = graph.head(base)
    state = (
        genesis(kind, subj, content_cid, author, timestamp)
        if head is None
        else revise(head, content_cid, timestamp)
    )
    return state, graph.publish(state)
