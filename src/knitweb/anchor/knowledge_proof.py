"""Light proofs over a versioned Knowledge Asset — one signature, O(log n) hashes.

``knowledge_asset`` signs every revision, so checking that revision *k* belongs to an
asset means fetching and verifying the whole chain: n signatures and n states. That is
right for the author's own store and wrong for everyone else. This module lets the author
sign one **asset head** — the RFC 6962 Merkle root (``fabric.merkle_log``) over the
asset's revisions — after which a third party can check, with that single signature:

* **inclusion** — "this state is revision *k* of that asset" from ~log2(n) hashes;
* **extension** — "the asset at head B is the asset at head A plus more revisions", from
  ~log2(n) hashes and *no states at all*, so a follower can keep only the latest head;
* **equivocation** — two valid heads of one asset at one size with different roots are
  self-contained proof that the author signed two histories (:func:`check_head_conflict`).

A head names ``kind``, ``subject`` and the author's public key, so the asset's ``base``
is *derived* from it (as everywhere in ``knowledge_asset``): a head cannot be signed for
someone else's asset. Leaf *i* is the canonical bytes of revision *i*'s assertion.

Threat model, as in ``knowledge_asset``: untrusted **data**. Verifiers rebuild what they
are given from bare field values and never raise.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..core import canonical, crypto
from ..fabric import merkle_log
from .knowledge_asset import KnowledgeAssetState, base_id, verify_chain

__all__ = [
    "NAMESPACE",
    "SignedAssetHead",
    "sign_head",
    "verify_head",
    "prove_revision",
    "verify_revision",
    "prove_extension",
    "verify_extension",
    "check_head_conflict",
]

# Domain separation: a head signature can never be replayed as a signature over a state,
# a feed head, a Knit, or anything else.
NAMESPACE = "knit-asset-head:v1"
_UINT64 = (1 << 64) - 1


def _leaf(state: KnowledgeAssetState) -> bytes:
    return merkle_log.leaf_hash(canonical.encode(state.to_assertion()))


def _signable(kind: str, subject: str, author_pub: str, size: int, root: str) -> bytes:
    return canonical.encode({"ns": NAMESPACE, "kind": kind, "subject": subject,
                             "author": author_pub, "size": size, "root": root})


@dataclass(frozen=True, slots=True)
class SignedAssetHead:
    """The author's signed commitment to the first ``size`` revisions of one asset."""

    kind: str
    subject: str
    author_pub: str   # compressed secp256k1 public key (hex); the asset's author
    size: int         # number of revisions committed (>= 1)
    root: str         # RFC 6962 Merkle root over those revisions (hex)
    sig: str          # low-s DER signature (hex) over the namespaced head

    @property
    def base(self) -> str:
        """The asset this head speaks for — derived, so it cannot be claimed."""
        return base_id(self.kind, self.subject, crypto.address(self.author_pub))


def _checked(head) -> "SignedAssetHead | None":
    """A fresh, verified copy of ``head`` built from its bare fields, or None."""
    if type(head) is not SignedAssetHead:
        return None
    try:
        kind, subject, pub = head.kind, head.subject, head.author_pub
        size, root, sig = head.size, head.root, head.sig
        if not all(type(v) is str for v in (kind, subject, pub, root, sig)):
            return None
        if type(size) is not int or not 1 <= size <= _UINT64:
            return None
        if len(root) != 64 or root != root.lower() or len(bytes.fromhex(root)) != 32:
            return None
        if not crypto.is_low_s(sig):
            return None
        base_id(kind, subject, crypto.address(pub))      # kind/subject/author well-formed
        if not crypto.verify(pub, _signable(kind, subject, pub, size, root), sig):
            return None
        return SignedAssetHead(kind, subject, pub, size, root, sig)
    except Exception:
        return None


def _log_of(history) -> "tuple[merkle_log.MerkleLog, list] | None":
    """The Merkle log over a *verified* history, plus its states in revision order.

    ``verify_chain`` accepts a chain in any order, and a history read back from a store
    or a peer need not arrive sorted. Leaf *i* must be revision *i* whatever order the
    caller used — otherwise one honest history would yield several roots, and two heads
    over it would look like equivocation. So the log is always built by revision.
    """
    if type(history) not in (list, tuple) or not history:
        return None
    states = list(history)
    if not verify_chain(states):
        return None
    states.sort(key=lambda signed: signed.state.revision)
    if [signed.state.revision for signed in states] != list(range(len(states))):
        return None
    log = merkle_log.MerkleLog()
    for signed in states:
        log.append_leaf_hash(_leaf(signed.state))
    return log, states


def sign_head(author_priv: str, history) -> SignedAssetHead:
    """Sign a head over ``history``: an asset's full, verified chain, in any order."""
    built = _log_of(history)
    if built is None:
        raise ValueError("history is not a verified, non-empty asset chain")
    log, states = built
    st = states[0].state
    pub = crypto.public_from_private(author_priv)
    if crypto.address(pub) != st.author:
        raise ValueError("signing key does not match the asset's author")
    root = log.root().hex()
    sig = crypto.canonical_signature(
        crypto.sign(author_priv, _signable(st.kind, st.subject, pub, log.size, root)))
    return SignedAssetHead(st.kind, st.subject, pub, log.size, root, sig)


def verify_head(head) -> bool:
    """True iff ``head`` is well-formed and signed by the author it names. Never raises."""
    return _checked(head) is not None


def _hex_path(path: list[bytes]) -> list[str]:
    return [p.hex() for p in path]


def _raw_path(path) -> "list[bytes] | None":
    if type(path) not in (list, tuple) or len(path) > 64:
        return None
    out = []
    for p in path:
        if type(p) is not str or len(p) != 64 or p != p.lower():
            return None
        try:
            out.append(bytes.fromhex(p))
        except ValueError:
            return None
    return out


def prove_revision(history, revision: int, size: "int | None" = None) -> list[str]:
    """The audit path showing ``history[revision]`` under the head of the first ``size``."""
    built = _log_of(history)
    if built is None:
        raise ValueError("history is not a verified, non-empty asset chain")
    return _hex_path(built[0].inclusion_proof(revision, size))


def verify_revision(head, state, proof) -> bool:
    """True iff ``state`` is a revision of the asset ``head`` commits to. Never raises.

    Checks the head's signature, that the state belongs to the head's asset (same derived
    base, so same kind, subject and author), and that it sits at leaf ``state.revision``
    of the signed root. The state's own signature is not needed: the head's covers it.
    """
    fresh = _checked(head)
    path = _raw_path(proof)
    if fresh is None or path is None or type(state) is not KnowledgeAssetState:
        return False
    try:
        st = KnowledgeAssetState(
            kind=state.kind, subject=state.subject, author=state.author,
            revision=state.revision, content_cid=state.content_cid,
            previous_assertion=state.previous_assertion, timestamp=state.timestamp)
        # Load-bearing: an author can hand-sign a head for asset Y that carries asset
        # X's root. The Merkle proof would then pass for X's states; only this refuses.
        if st.base != fresh.base:
            return False
        return merkle_log.verify_inclusion(st.revision, fresh.size, _leaf(st), path,
                                           bytes.fromhex(fresh.root))
    except Exception:
        return False


def prove_extension(history, old_size: int, new_size: "int | None" = None) -> list[str]:
    """Proof that the head at ``old_size`` is a prefix of the head at ``new_size``."""
    built = _log_of(history)
    if built is None:
        raise ValueError("history is not a verified, non-empty asset chain")
    if type(old_size) is not int or old_size < 1:
        raise ValueError("old_size must be a positive int")
    return _hex_path(built[0].consistency_proof(old_size, new_size))


def verify_extension(old_head, new_head, proof) -> bool:
    """True iff ``new_head`` is ``old_head``'s asset with only revisions appended.

    Needs no states: two signed heads and ~log2(n) hashes. Never raises.
    """
    a, b = _checked(old_head), _checked(new_head)
    path = _raw_path(proof)
    if a is None or b is None or path is None:
        return False
    # Load-bearing, for the same reason as in verify_revision: roots can be reused
    # across an author's assets, so "same asset" must be checked, not inferred.
    if (a.kind, a.subject, a.author_pub) != (b.kind, b.subject, b.author_pub):
        return False
    return merkle_log.verify_consistency(a.size, b.size, bytes.fromhex(a.root),
                                         bytes.fromhex(b.root), path)


def check_head_conflict(a, b) -> bool:
    """True iff ``(a, b)`` prove the author signed two different histories of one asset:
    two valid heads, same asset, same size, different roots. Never raises."""
    x, y = _checked(a), _checked(b)
    if x is None or y is None:
        return False
    return ((x.kind, x.subject, x.author_pub) == (y.kind, y.subject, y.author_pub)
            and x.size == y.size and x.root != y.root)
