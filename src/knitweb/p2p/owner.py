"""Owner resolution: map a node key to its owner DID through a signed profile and delegation.

Rewards are counted per owner, never per node (``docs/LIGHTNODE.md``). A node names its owner
with two records of the types the browser light node (``web/lightnode.js``) and the Knitweb/bt
peer descriptor use. The delegation format is identical; the profile here carries a secp256k1
node key:

* ``node-delegation``, signed by the **owner**:
  ``{type, ns, owner: did:key, node_id, jobs, not_before, expires, sig}``. A secp256k1 owner
  signs DER over SHA-256 of the canonical bytes without ``sig``, as
  :func:`knitweb.core.crypto.sign` does.
* ``node-profile``, signed by the **node**. Its ``delegation`` field is the CID of that
  delegation record. The node's signature is its consent, so an owner cannot claim another
  owner's node.

Only secp256k1 node keys resolve here, because only they sign attestations in the value path.
Browser nodes (Ed25519 or P-256 keys) stay unresolved. A node without both records has an
unknown owner, and nothing that needs an owner pays out.

**Owner = person** (#411, opt-in). A ``did:key`` costs nothing, so one person can be many
owners. :func:`resolve_person` resolves the same two records plus a co-signed
``personhood-anchor`` (:mod:`knitweb.personhood`) to ``person:<scope_nullifier>``: one owner per
person and scope. The anchor's ``holder_pairwise`` key must be the delegation's owner key, so a
person cannot lend their anchor to another owner, and a person with many nodes is one owner.
A node without an anchor keeps running; in personhood mode its owner stays unknown.
"""

from __future__ import annotations

from collections.abc import Collection

from ..core import canonical, crypto
from ..personhood.anchor import CoSignedAnchor
from ..personhood.records import ANCHOR_KIND, PersonhoodSchemaError, assert_personhood_record_shape
from .wire import attestation_from_record, attestation_to_record

__all__ = [
    "NS",
    "PERSON_PREFIX",
    "did_key",
    "pub_from_did_key",
    "delegation_record",
    "profile_record",
    "resolve_owner",
    "anchor_to_record",
    "anchor_from_record",
    "resolve_person",
]

PERSON_PREFIX = "person:"  # owner ids from resolve_person; never a did:key

NS = "knitweb-lightnode:v1"
_SECP256K1_PUB = b"\xe7\x01"  # multicodec secp256k1-pub, varint-encoded
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def _b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        i = _B58.find(ch)
        if i < 0:
            raise ValueError(f"invalid base58 character {ch!r}")
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def did_key(pub: str) -> str:
    """The ``did:key`` of a compressed secp256k1 public key (``did:key:zQ3s…``)."""
    return "did:key:z" + _b58encode(_SECP256K1_PUB + bytes.fromhex(pub))


def pub_from_did_key(did: str) -> str:
    """The lowercase compressed secp256k1 key hex of a ``did:key``. Raises ``ValueError``."""
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("not a did:key")
    raw = _b58decode(did[len("did:key:z"):])
    if raw[:2] != _SECP256K1_PUB or len(raw) != 35:
        raise ValueError("did:key is not a secp256k1 key")
    return raw[2:].hex()


def _unsigned(record: dict) -> dict:
    return {k: v for k, v in record.items() if k != "sig"}


def _signed(priv: str, body: dict) -> dict:
    return {**body, "sig": crypto.sign(priv, canonical.encode(body))}


def _signed_by(record: dict, pub: str) -> bool:
    return crypto.verify(pub, canonical.encode(_unsigned(record)), record.get("sig"))


def delegation_record(
    owner_priv: str,
    node_pub: str,
    *,
    not_before: int,
    expires: int,
    jobs: tuple[str, ...] = ("verify",),
) -> dict:
    """An owner-signed ``node-delegation`` for the secp256k1 node ``node_pub`` (times in ms)."""
    return _signed(owner_priv, {
        "type": "node-delegation",
        "ns": NS,
        "owner": did_key(crypto.public_from_private(owner_priv)),
        "node_id": did_key(node_pub),
        "jobs": list(jobs),
        "not_before": not_before,
        "expires": expires,
    })


def profile_record(node_priv: str, delegation: dict, *, created_at: int) -> dict:
    """A node-signed ``node-profile`` that names ``delegation`` by CID."""
    pub = crypto.public_from_private(node_priv)
    return _signed(node_priv, {
        "type": "node-profile",
        "ns": NS,
        "version": 1,
        "node_id": did_key(pub),
        "pubkey": {"alg": "secp256k1", "key": pub},
        "delegation": canonical.cid(delegation),
        "status": "active",
        "created_at": created_at,
    })


def resolve_owner(profile: dict, delegation: dict, now_ms: int) -> tuple[str, str] | None:
    """``(node address, owner DID)`` when both records verify at ``now_ms``, else ``None``.

    The profile must be active and signed by its own secp256k1 node key, and must name the
    delegation's CID. The delegation must name the same node, be valid at ``now_ms``
    (``not_before <= now_ms < expires``), and carry a valid secp256k1 owner signature.
    Malformed input returns ``None`` and never raises.
    """
    try:
        if profile.get("type") != "node-profile" or profile.get("ns") != NS:
            return None
        if profile.get("status") != "active":
            return None
        node_pub = pub_from_did_key(profile.get("node_id"))
        if profile.get("pubkey") != {"alg": "secp256k1", "key": node_pub}:
            return None
        if not _signed_by(profile, node_pub):
            return None
        if profile.get("delegation") != canonical.cid(delegation):
            return None
        if delegation.get("type") != "node-delegation" or delegation.get("ns") != NS:
            return None
        if delegation.get("node_id") != profile.get("node_id"):
            return None
        not_before, expires = delegation.get("not_before"), delegation.get("expires")
        for t in (not_before, expires):
            if not isinstance(t, int) or isinstance(t, bool):
                return None
        if not not_before <= now_ms < expires:
            return None
        owner = delegation.get("owner")
        if not _signed_by(delegation, pub_from_did_key(owner)):
            return None
        return crypto.address(node_pub), owner
    except (AttributeError, TypeError, ValueError):
        return None


def anchor_to_record(anchor: CoSignedAnchor) -> dict:
    """The wire map of a co-signed ``personhood-anchor``: the record and both signatures."""
    return {
        "record": anchor.record,
        "verifier_att": attestation_to_record(anchor.verifier_att),
        "holder_att": attestation_to_record(anchor.holder_att),
    }


def anchor_from_record(record) -> CoSignedAnchor | None:
    """Parse :func:`anchor_to_record` output; ``None`` if malformed. Signatures are not checked."""
    try:
        return CoSignedAnchor(
            record=dict(record["record"]),
            verifier_att=attestation_from_record(record["verifier_att"]),
            holder_att=attestation_from_record(record["holder_att"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def resolve_person(
    profile: dict,
    delegation: dict,
    anchor,
    now_ms: int,
    *,
    scope: str,
    verifiers: Collection[str],
) -> tuple[str, str] | None:
    """``(node address, "person:<scope_nullifier>")`` when all records verify, else ``None``.

    On top of :func:`resolve_owner` (profile and delegation), ``anchor`` (a
    :class:`~knitweb.personhood.anchor.CoSignedAnchor` or its :func:`anchor_to_record` map)
    must:

    * carry valid, distinct verifier and holder signatures over the same record;
    * be for ``scope``, the one configured scope of this PLS web. A person has one
      nullifier per scope, so a free scope would give them one owner per scope;
    * be signed by a verifier address in ``verifiers``. An empty collection resolves no one
      (fail-closed), like ``VANK_TRUSTED_AUTHORITIES``;
    * be valid at ``now_ms``: the anchor window is in Unix seconds,
      ``not_before <= now_ms // 1000 < not_after``;
    * name, as ``holder_pairwise``, the address of the delegation's owner key.

    Revocation is not checked here (docs/PLS_ECONOMICS.md, R3). Malformed input returns
    ``None`` and never raises.
    """
    resolved = resolve_owner(profile, delegation, now_ms)
    if resolved is None:
        return None
    if isinstance(anchor, dict):
        anchor = anchor_from_record(anchor)
    if not isinstance(anchor, CoSignedAnchor):
        return None
    try:
        if not verifiers or not isinstance(scope, str) or not scope:
            return None
        if not anchor.verify():
            return None
        rec = anchor.record
        assert_personhood_record_shape(rec, kind=ANCHOR_KIND)  # raises PersonhoodSchemaError
        if rec.get("scope") != scope:
            return None
        if rec.get("verifier") not in verifiers:
            return None
        not_before, not_after = rec.get("not_before"), rec.get("not_after")
        for t in (not_before, not_after):
            if not isinstance(t, int) or isinstance(t, bool):
                return None
        if not not_before <= now_ms // 1000 < not_after:
            return None
        owner_pub = pub_from_did_key(delegation.get("owner"))
        if rec.get("holder_pairwise") != crypto.address(owner_pub):
            return None
        nullifier = rec.get("scope_nullifier")
        if not isinstance(nullifier, str) or not nullifier:
            return None
        return resolved[0], PERSON_PREFIX + nullifier
    except (AttributeError, TypeError, ValueError, PersonhoodSchemaError):
        return None
