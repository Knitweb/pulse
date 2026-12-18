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
"""

from __future__ import annotations

from ..core import canonical, crypto

__all__ = [
    "NS",
    "did_key",
    "pub_from_did_key",
    "delegation_record",
    "profile_record",
    "resolve_owner",
]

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
