"""Versioned Knowledge Assets — tracked, revisioned, signed contributions to the DKG.

:mod:`knitweb.anchor.origintrail` publishes a single checkpoint ``state_root`` to the
OriginTrail Decentralised Knowledge Graph as a *flat* Knowledge Asset: each submission
is an independent assertion keyed by ``(state_root, timestamp)``. That is enough to
*anchor* a root, but it cannot express what a knowledge graph is for — a body of
knowledge that **grows and is revised over time**, where a new state supersedes a prior
one and a reader can walk the lineage.

This module adds that missing layer: a **versioned Knowledge Asset**.

* **Identity.** An asset is identified by ``base`` — a CIDv1 over its immutable
  ``(kind, subject, author)``. ``base`` is *derived*, never supplied, so a state cannot
  claim an identity its own fields do not produce.
* **Lineage.** An asset is an append-only chain of **states** (revisions 0, 1, 2, …).
  Each state commits the content id of its contribution and the ``assertion_id`` of its
  predecessor, so revision *N* names exactly revision *N−1*.
* **Authorship.** Every state is signed (secp256k1 ECDSA + SHA-256 over the canonical
  assertion) by the key whose address *is* the asset's ``author``. Because ``author`` is
  part of ``base``, only that key can open or extend the asset: nobody can squat its
  identity or append to its chain.

A verifier therefore checks a whole lineage offline, with no trust in the publisher or
in the graph that served it (:func:`verify_chain`). Two content-derived UALs follow,
matching OriginTrail's asset/state model:

* the **base UAL** ``did:dkg:knitweb/<base>`` resolves to the head (latest state);
* the **version UAL** ``did:dkg:knitweb/<base>/<revision>`` pins one immutable state.

The first contributor wired in is :mod:`knitweb.quantum`: a published circuit, result or
system record becomes a versioned, signed contribution via :func:`quantum_contribution`,
so an improved circuit (v2) supersedes the one it replaces (v1) in a chain anyone can
audit — the quantum work and the knowledge-graph work are the same ledger.

**Scope of the guarantee.** These checks defend against untrusted *data*: states,
signatures and UALs that arrive from a publisher or peer. Whatever they contain, a forged
or malformed state does not verify and is not stored, and verification never raises.
Hostile *code* already running in the same process is out of scope here, as it is for
the rest of the codebase.

Everything on the committed path is integer/string only (canonical-CBOR determinism); no
float ever enters an assertion. The in-process :class:`VersionedKnowledgeGraph` proves the
full publish/resolve/verify loop today; a production backend POSTs the identical signed
assertion to a DKG node and keeps the same UAL contract.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace

from ..core import canonical, crypto
from .origintrail import DKG_NAMESPACE

__all__ = [
    "KnowledgeAssetState",
    "SignedKnowledgeAssetState",
    "base_id",
    "genesis",
    "revise",
    "sign_state",
    "verify_chain",
    "VersionedKnowledgeGraph",
    "quantum_contribution",
    "CHECKPOINT_KIND",
    "checkpoint_contribution",
    "verify_checkpoint_contribution",
    "DKG_NAMESPACE",
]

# Canonical CBOR carries unsigned integers below 2**64; bounding here means a state
# that constructs is always encodable (it can never poison an asset's chain later).
_MAX_UINT = 2**64


def _require_str(name: str, value: str) -> None:
    # Exact type, not isinstance: a ``str`` subclass can override ``encode``/``__eq__``
    # and so compare as one value while hashing as another.
    if type(value) is not str:
        raise TypeError(f"{name} must be str")


def _require_uint(name: str, value: int) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be int")
    if not 0 <= value < _MAX_UINT:
        raise ValueError(f"{name} must be in [0, 2**64)")


def base_id(kind: str, subject: str, author: str) -> str:
    """Stable asset identity (CIDv1) from immutable descriptor fields.

    Independent of any revision's content, so every state of an asset shares it. Because
    ``author`` is committed here, a different author is by construction a different asset.
    """
    _require_str("kind", kind)
    _require_str("subject", subject)
    _require_str("author", author)
    if not kind or not subject or not author:
        raise ValueError("kind, subject and author must be non-empty")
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

@dataclass(frozen=True, slots=True)
class KnowledgeAssetState:
    """One revision of a versioned Knowledge Asset.

    ``content_cid`` is the content id of the thing contributed at this revision (e.g. a
    quantum record's fabric CID, or a checkpoint ``state_root``). ``previous_assertion``
    is ``""`` at revision 0 and otherwise the ``assertion_id`` of the preceding state.
    ``base`` is derived from ``(kind, subject, author)`` and cannot be set independently.
    """

    kind: str
    subject: str
    author: str
    revision: int
    content_cid: str
    previous_assertion: str
    timestamp: int

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        """Check every invariant. Re-run by verifiers: ``__post_init__`` alone can be
        bypassed (``object.__setattr__``), so nothing trusts construction-time checks."""
        _require_str("content_cid", self.content_cid)
        _require_str("previous_assertion", self.previous_assertion)
        _require_uint("revision", self.revision)
        _require_uint("timestamp", self.timestamp)
        base_id(self.kind, self.subject, self.author)  # validates the identity fields
        if not crypto.is_valid_address(self.author):
            raise ValueError("author must be a valid PLS address")
        if not self.content_cid:
            raise ValueError("content_cid must be non-empty")
        if self.revision == 0 and self.previous_assertion != "":
            raise ValueError("revision 0 must have no previous_assertion")
        if self.revision > 0 and not self.previous_assertion:
            raise ValueError("revision > 0 must name a previous_assertion")
        canonical.encode(self.to_assertion())  # a state that exists is always encodable

    @property
    def base(self) -> str:
        """The asset identity this state belongs to (derived, not asserted)."""
        return base_id(self.kind, self.subject, self.author)

    def to_assertion(self) -> dict:
        """The canonical JSON-LD assertion committed to the knowledge graph."""
        return {
            "@context": "https://schema.org",
            "@type": "KnitwebKnowledgeAssetState",
            "base": self.base,
            "kind": self.kind,
            "subject": self.subject,
            "author": self.author,
            "revision": self.revision,
            "contentCid": self.content_cid,
            "previousAssertion": self.previous_assertion,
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
        kind=kind, subject=subject, author=author, revision=0,
        content_cid=content_cid, previous_assertion="", timestamp=timestamp,
    )


def revise(previous: KnowledgeAssetState, content_cid: str,
           timestamp: int) -> KnowledgeAssetState:
    """Build the next revision, superseding ``previous`` and linking its assertion."""
    return KnowledgeAssetState(
        kind=previous.kind, subject=previous.subject, author=previous.author,
        revision=previous.revision + 1, content_cid=content_cid,
        previous_assertion=previous.assertion_id, timestamp=timestamp,
    )


# ---------------------------------------------------------------------------
# Signed states — authorship that a third party can check
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class SignedKnowledgeAssetState:
    """A state plus the author's signature over its canonical assertion."""

    state: KnowledgeAssetState
    author_pub: str    # compressed secp256k1 public key (hex)
    sig: str           # DER signature (hex) over canonical.encode(state.to_assertion())

    def verify(self) -> bool:
        """True iff the state is well-formed, the signing key *is* the asset's author,
        and the (low-s, hence non-malleable) signature checks. Never raises."""
        return _rebuild(self) is not None


def _rebuild(signed) -> "SignedKnowledgeAssetState | None":
    """Return a fresh, verified copy of ``signed`` built from its bare field values —
    or None if it is not an authentic signed state.

    This is the single trust boundary. Nothing here calls a method on the caller's
    objects: the state is reconstructed field by field (re-running every invariant),
    and the signature is checked against the assertion of that fresh object. So an
    object whose methods or attributes were tampered with cannot vouch for itself,
    and what the graph stores never aliases anything a caller holds.
    """
    if type(signed) is not SignedKnowledgeAssetState:
        return None
    try:
        st = signed.state               # an unset slot raises here -> not authentic
        if type(st) is not KnowledgeAssetState:
            return None
        fresh = KnowledgeAssetState(
            kind=st.kind, subject=st.subject, author=st.author, revision=st.revision,
            content_cid=st.content_cid, previous_assertion=st.previous_assertion,
            timestamp=st.timestamp,
        )
        pub, sig = signed.author_pub, signed.sig
        if type(pub) is not str or type(sig) is not str:
            return None
        if crypto.address(pub) != fresh.author or not crypto.is_low_s(sig):
            return None
        if not crypto.verify(pub, canonical.encode(fresh.to_assertion()), sig):
            return None
        return SignedKnowledgeAssetState(state=fresh, author_pub=pub, sig=sig)
    except Exception:
        return None


def sign_state(author_priv: str, state: KnowledgeAssetState) -> SignedKnowledgeAssetState:
    """Sign ``state`` with the author's key. Refuses to sign for a different author."""
    if type(state) is not KnowledgeAssetState:
        raise TypeError("sign_state requires a KnowledgeAssetState")
    state._validate()
    pub = crypto.public_from_private(author_priv)
    if crypto.address(pub) != state.author:
        raise ValueError("signing key does not match the state's author")
    sig = crypto.sign(author_priv, canonical.encode(state.to_assertion()))
    return SignedKnowledgeAssetState(state=state, author_pub=pub, sig=sig)


def _extends(prev: KnowledgeAssetState, nxt: KnowledgeAssetState) -> bool:
    """True iff ``nxt`` is the legitimate next revision after ``prev``."""
    return (
        nxt.base == prev.base
        and nxt.revision == prev.revision + 1
        and nxt.previous_assertion == prev.assertion_id
        and nxt.timestamp >= prev.timestamp
    )


def verify_chain(states: list[SignedKnowledgeAssetState]) -> bool:
    """True iff ``states`` is a complete, authentic lineage of one asset.

    Requires: every element is a correctly signed state; revisions are exactly 0..N;
    all share one ``base`` (hence one kind/subject/author); each links its predecessor's
    ``assertion_id``; timestamps never go backwards. Order of the input does not matter.
    Never raises on malformed input — returns False.
    """
    if type(states) not in (list, tuple) or not states:
        return False
    rebuilt = [_rebuild(s) for s in tuple(states)]     # one snapshot, verified copies
    if any(r is None for r in rebuilt):
        return False
    ordered = sorted(rebuilt, key=lambda r: r.state.revision)
    first = ordered[0].state
    if first.revision != 0 or first.previous_assertion != "":
        return False
    return all(
        _extends(ordered[i - 1].state, ordered[i].state) for i in range(1, len(ordered))
    )


# ---------------------------------------------------------------------------
# VersionedKnowledgeGraph — in-process DKG that enforces the version chain
# ---------------------------------------------------------------------------

def _copy(signed: SignedKnowledgeAssetState) -> SignedKnowledgeAssetState:
    """A fresh, independent copy so callers can never reach stored state."""
    return replace(signed, state=replace(signed.state))


class VersionedKnowledgeGraph:
    """An append-only store of signed, versioned Knowledge-Asset states.

    ``publish`` accepts a state only if it is authentically signed by the asset's author
    and extends the current head (or is revision 0 of an asset not seen before). Forks,
    gaps, foreign authors and unsigned states are all rejected, so the graph never holds
    two conflicting heads for one asset. Reads return fresh copies: nothing a caller does
    to a returned value can alter what the graph holds.
    """

    target = "origintrail"

    def __init__(self) -> None:
        self._chains: dict[str, list[SignedKnowledgeAssetState]] = {}   # base -> states
        # The head check and the append are one step: without the lock two threads could
        # both extend the same head and leave an asset with two revisions of one number.
        self._lock = threading.Lock()

    def publish(self, signed: SignedKnowledgeAssetState) -> str:
        """Append a signed state to its asset's chain; return its version UAL."""
        if type(signed) is not SignedKnowledgeAssetState:
            raise TypeError("publish requires a SignedKnowledgeAssetState")
        fresh = _rebuild(signed)       # verified copy; the caller's object is not used again
        if fresh is None:
            raise ValueError("state is not signed by the asset's author")
        state = fresh.state
        with self._lock:
            chain = self._chains.get(state.base)
            if chain is None:
                if state.revision != 0:
                    raise ValueError("first state of an asset must be revision 0")
            else:
                head = chain[-1].state
                if state.revision != head.revision + 1:
                    raise ValueError(
                        f"revision must be {head.revision + 1}, got {state.revision}"
                    )
                if state.previous_assertion != head.assertion_id:
                    raise ValueError("previousAssertion must link to the current head")
                if state.timestamp < head.timestamp:
                    raise ValueError("timestamp must not precede the current head")
            self._chains.setdefault(state.base, []).append(fresh)
        # The key is derived here from the state's own committed fields.
        return f"{DKG_NAMESPACE}/{state.base}/{state.revision}"

    def assets(self) -> list[str]:
        """The ``base`` of every asset the graph holds, sorted."""
        with self._lock:
            return sorted(self._chains)

    def head(self, base: str) -> SignedKnowledgeAssetState | None:
        """The latest signed state of the asset ``base`` (None if unknown)."""
        if type(base) is not str:
            return None
        with self._lock:
            chain = self._chains.get(base)
            return _copy(chain[-1]) if chain else None

    def history(self, base: str) -> list[SignedKnowledgeAssetState]:
        """Every signed state 0..head of the asset, in revision order (empty if unknown)."""
        if type(base) is not str:
            return []
        with self._lock:
            return [_copy(s) for s in self._chains.get(base, [])]

    def resolve_signed(self, asset_ual: str) -> SignedKnowledgeAssetState | None:
        """Resolve a version UAL to its state, or a base UAL to the head (None if unknown)."""
        prefix = f"{DKG_NAMESPACE}/"
        if type(asset_ual) is not str or not asset_ual.startswith(prefix):
            return None
        parts = asset_ual[len(prefix):].split("/")
        with self._lock:
            chain = self._chains.get(parts[0])
            if not chain:
                return None
            if len(parts) == 1:
                return _copy(chain[-1])
            # ASCII digits only, canonical spelling, and short enough to be a uint64.
            if (len(parts) == 2 and 0 < len(parts[1]) <= 20 and parts[1].isascii()
                    and parts[1].isdigit() and str(int(parts[1])) == parts[1]):
                rev = int(parts[1])
                if rev < len(chain):
                    return _copy(chain[rev])
        return None

    def resolve(self, asset_ual: str) -> dict | None:
        """The assertion for a version UAL, or the head's for a base UAL (a fresh dict)."""
        signed = self.resolve_signed(asset_ual)
        return signed.state.to_assertion() if signed is not None else None


# ---------------------------------------------------------------------------
# Quantum bridge — quantum records as versioned knowledge-graph contributions
# ---------------------------------------------------------------------------

def _default_subject(rec: dict) -> str:
    """A stable, namespaced per-asset key so revisions of the same thing chain together.

    A circuit is versioned by name (``name:<n>``) or, unnamed, by its artifact id
    (``cid:<lcid>``); a result by the circuit it executed; a system by its backend id.
    The ``name:`` / ``cid:`` prefixes keep a circuit *named* like an id from colliding
    with the circuit that *has* that id. Returns ``""`` when nothing stable is available.
    """
    kind = rec.get("kind", "")
    if kind == "quantum-circuit":
        if type(rec.get("name")) is str and rec["name"]:
            return f"name:{rec['name']}"
        return f"cid:{rec['circuit_cid']}" if rec.get("circuit_cid") else ""
    if kind == "quantum-result":
        return f"cid:{rec['circuit_cid']}" if rec.get("circuit_cid") else ""
    if kind == "quantum-system":
        return f"cid:{rec['backend_cid']}" if rec.get("backend_cid") else ""
    return ""


def quantum_contribution(graph: VersionedKnowledgeGraph, record, author_priv: str,
                         timestamp: int, subject: str | None = None
                         ) -> tuple[SignedKnowledgeAssetState, str]:
    """Publish a quantum fabric record as the author's next versioned DKG contribution.

    ``record`` is a ``QuantumCircuitRecord`` / ``QuantumResultRecord`` /
    ``QuantumSystemRecord``; ``author_priv`` signs the state, and its address is the
    asset's author. A record that names a *different* author is refused. The first
    contribution for a subject opens the asset at revision 0; a later one supersedes the
    head. Contributing content identical to the *current head* is idempotent (no new
    revision); returning to earlier content after a change is a new revision.
    Returns the signed state and its version UAL; the state's content is the record's
    own fabric CID, binding the lineage to the fabric record.
    """
    # Lazy import: quantum imports the pouw registry; keep the anchor path light.
    from ..quantum.records import (
        QuantumCircuitRecord, QuantumResultRecord, QuantumSystemRecord,
    )
    if type(record) not in (QuantumCircuitRecord, QuantumResultRecord, QuantumSystemRecord):
        raise TypeError("record must be a quantum circuit, result or system record")
    author = crypto.address(crypto.public_from_private(author_priv))
    rec = record.to_record()
    declared = rec.get("author", "")
    if declared and declared != author:
        raise ValueError("record author does not match the signing key")
    kind = rec["kind"]
    content_cid = record.cid
    subj = subject if subject is not None else _default_subject(rec)
    if not subj:
        subj = f"content:{content_cid}"
    head = graph.head(base_id(kind, subj, author))
    if head is not None and head.state.content_cid == content_cid:
        return head, head.state.version_ual          # nothing new to contribute
    state = (
        genesis(kind, subj, content_cid, author, timestamp)
        if head is None
        else revise(head.state, content_cid, timestamp)
    )
    signed = sign_state(author_priv, state)
    return signed, graph.publish(signed)


# ---------------------------------------------------------------------------
# Checkpoint bridge — the fabric's own state as a versioned Knowledge Asset
# ---------------------------------------------------------------------------

CHECKPOINT_KIND = "fabric-checkpoint"


def checkpoint_contribution(graph: VersionedKnowledgeGraph, checkpoint, notary_priv: str,
                            timestamp: int, subject: str = "fabric"
                            ) -> tuple[SignedKnowledgeAssetState, str]:
    """Publish a fabric checkpoint as the notary's next versioned DKG contribution.

    :class:`~knitweb.anchor.origintrail.OriginTrailAnchorBackend` anchors each root as an
    unrelated, flat asset. Here successive checkpoints of one fabric are revisions of *one*
    asset, so the graph holds the fabric's state history as a single signed lineage:
    revision *N* supersedes *N−1*, and the base UAL always resolves to the latest
    anchored state.

    The state's content is the checkpoint's own CID, which commits its epoch, beat,
    ``state_root`` and node/edge counts. ``subject`` names the fabric being anchored (one
    notary can anchor several). Re-anchoring the checkpoint at the head is idempotent.

    One notary key is expected to anchor from one place at a time. If two callers race
    with the same key, the graph still keeps a single valid chain: one publish wins and
    the other raises ``ValueError`` (it does not silently succeed), so the caller can
    re-read the head and decide.
    """
    from ..fabric.items import FabricCheckpoint   # lazy: keep the anchor path light

    if type(checkpoint) is not FabricCheckpoint:
        raise TypeError("checkpoint must be a FabricCheckpoint")
    author = crypto.address(crypto.public_from_private(notary_priv))
    content_cid = checkpoint.cid
    head = graph.head(base_id(CHECKPOINT_KIND, subject, author))
    if head is not None and head.state.content_cid == content_cid:
        return head, head.state.version_ual
    state = (
        genesis(CHECKPOINT_KIND, subject, content_cid, author, timestamp)
        if head is None
        else revise(head.state, content_cid, timestamp)
    )
    signed = sign_state(notary_priv, state)
    return signed, graph.publish(signed)


def verify_checkpoint_contribution(signed, checkpoint, notary: str | None = None,
                                   subject: str | None = None) -> bool:
    """True iff ``signed`` is an authentic checkpoint state that commits *this* checkpoint.

    The offline check an auditor runs: the state is signed by its own author, is of the
    checkpoint kind, and its content is exactly the CID of ``checkpoint`` — so it cannot
    be re-pointed at a different root, epoch or beat.

    Authentic means "signed by whoever the state names as author", which anyone can be.
    To check that it was anchored by a *particular* notary, pass that notary's address as
    ``notary``; to check which fabric it speaks for, pass ``subject``. Without them the
    caller must compare ``signed.state.author`` / ``.subject`` itself. Never raises.
    """
    from ..fabric.items import FabricCheckpoint

    fresh = _rebuild(signed)
    if fresh is None or type(checkpoint) is not FabricCheckpoint:
        return False
    try:
        st = fresh.state
        if st.kind != CHECKPOINT_KIND or st.content_cid != checkpoint.cid:
            return False
        if notary is not None and (type(notary) is not str or st.author != notary):
            return False
        if subject is not None and (type(subject) is not str or st.subject != subject):
            return False
        return True
    except Exception:
        return False
