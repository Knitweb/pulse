"""Cryptographic primitives for PLS: secp256k1 ECDSA + SHA-256.

PLS keypairs and balance-keeping use Bitcoin-style cryptography — the secp256k1
curve with ECDSA signatures over SHA-256 — implemented on the standard
``cryptography`` library (no native build step required).

Public keys are serialized as 33-byte compressed SEC1 points (hex). Private keys
are 32-byte scalars (hex). Signatures are DER-encoded (hex) and made in low-s form (see
``canonical_signature``; ``verify`` still accepts the high-s twin). A PLS address is a
short, content-addressed fingerprint of the public key (``pls1`` prefix), carrying
a 1-byte *scheme version* so the signature algorithm an address commits to is
explicit and a post-quantum scheme can be added later by soft-fork (see
``docs/CRYPTO_CORPUS_STUDY.md`` §3).
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import re
import threading
from collections import OrderedDict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.exceptions import InvalidSignature

__all__ = [
    "generate_keypair",
    "public_from_private",
    "sign",
    "verify",
    "canonical_signature",
    "signature_identity",
    "is_low_s",
    "is_high_s",
    "verify_ingest",
    "sha256",
    "sha256_hex",
    "merkle_root",
    "address",
    "decode_address",
    "address_scheme",
    "is_valid_address",
    "is_valid_hex",
    "Signer",
    "verify_cache_info",
    "clear_caches",
    "SCHEME_SECP256K1_ECDSA",
    "KNOWN_SCHEMES",
    "ADDRESS_HRP",
]

_CURVE = ec.SECP256K1()

# Order of the secp256k1 group. ``(r, s)`` and ``(r, n - s)`` are both valid signatures of one
# message, so a signature has a second spelling a third party can produce without the key. The
# *low-s* form (``s <= n // 2``) is the one this module signs with and ``canonical_signature``
# returns; ``verify`` accepts both, always: historical verification never changes. Refusing the
# high form is an *ingest* policy that starts at an activation epoch (``verify_ingest``,
# ``knitweb.core.activation``, KIP-0002).
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HALF_ORDER = _ORDER // 2

# ---------------------------------------------------------------------------
# Address scheme registry
# ---------------------------------------------------------------------------
#
# Every PLS address commits to the signature scheme of the key behind it via a
# leading version byte. secp256k1-ECDSA is Shor-breakable once a pubkey is
# revealed, so it is a *deprecation-track* primitive: reserving the byte now lets
# a stateless post-quantum scheme (prefer SPHINCS+ / ML-DSA — never stateful XMSS
# for user keys) occupy a distinct value via soft-fork without re-deriving any
# existing address.

ADDRESS_HRP = "pls1"

SCHEME_SECP256K1_ECDSA = 0   # current/only blessed scheme
# Reserved (not yet blessed): 1 = SPHINCS+ , 2 = ML-DSA , 3 = hybrid co-sign.
KNOWN_SCHEMES = frozenset({SCHEME_SECP256K1_ECDSA})

_FINGERPRINT_LEN = 20            # bytes of double-SHA-256 kept (cf. Bitcoin hash160)
_ADDR_PAYLOAD_LEN = 1 + _FINGERPRINT_LEN  # scheme byte + fingerprint

# One notation per key and signature. Callers key reputation, quarantine and
# caches on the hex *string*, so the verifier only accepts the exact form this
# module emits: a 33-byte compressed point and DER bytes, both as lowercase hex
# with no whitespace. Format check only (no curve check); no hashed bytes change.
_PUBKEY_HEX_RE = re.compile(r"0[23][0-9a-f]{64}")
_SIG_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+")


def _is_canonical_pub_hex(pub_hex: object) -> bool:
    # Exact ``str`` (not a subclass): a subclass can override ``__hash__``/``__eq__`` and so
    # pose as a different key in the caches below while carrying its own key's bytes.
    return type(pub_hex) is str and _PUBKEY_HEX_RE.fullmatch(pub_hex) is not None


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest of ``data`` as a hex string."""
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Compute a SHA-256 Merkle root over ``leaves`` (duplicating the last if odd).

    An empty list hashes to the SHA-256 of the empty string, so the root is
    always well-defined and deterministic.
    """
    if not leaves:
        return sha256(b"")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

# Parsed *public* keys are cached: every attestation, record and feed head of a peer is
# verified against that peer's key, and parsing is square-root work. A public key object is
# immutable and thread-safe, and ``lru_cache`` never stores a failed (raising) parse.
#
# Private keys are deliberately NOT cached globally. Deriving the key object is a secp256k1
# scalar multiplication, more than half the cost of a signature, so an owner that signs
# repeatedly holds a :class:`Signer`: the parsed key then lives exactly as long as the object
# that already holds the key material, and nothing in this module retains a private key.

def _load_private(priv_hex: str) -> ec.EllipticCurvePrivateKey:
    secret = int(priv_hex, 16)
    return ec.derive_private_key(secret, _CURVE)


@functools.lru_cache(maxsize=4096)
def _load_public(pub_hex: str) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, bytes.fromhex(pub_hex))


def _compressed_public_hex(pub: ec.EllipticCurvePublicKey) -> str:
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
    )

    raw = pub.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return raw.hex()


def generate_keypair() -> tuple[str, str]:
    """Generate a new (private_hex, public_hex) secp256k1 keypair.

    The private key is the 32-byte scalar (hex); the public key is the 33-byte
    compressed point (hex).
    """
    priv = ec.generate_private_key(_CURVE)
    priv_int = priv.private_numbers().private_value
    priv_hex = priv_int.to_bytes(32, "big").hex()
    pub_hex = _compressed_public_hex(priv.public_key())
    return priv_hex, pub_hex


def public_from_private(priv_hex: str) -> str:
    """Derive the compressed public-key hex from a private-key hex."""
    return _compressed_public_hex(_load_private(priv_hex).public_key())


# ---------------------------------------------------------------------------
# Signing / verification (sign over the SHA-256 of the message)
# ---------------------------------------------------------------------------

def _low_s_hex(der: bytes) -> str:
    """The low-s spelling, as hex, of a DER signature the library itself produced."""
    r, s = decode_dss_signature(der)
    if s > _HALF_ORDER:
        der = encode_dss_signature(r, _ORDER - s)
    return der.hex()


def canonical_signature(signature_hex: str) -> str:
    """The low-s spelling of a DER signature: ``(r, s)`` and ``(r, n - s)`` give one result.

    ``signature_hex`` must itself be in canonical notation (lowercase hex of minimal DER) with
    ``0 < r, s < n``; anything else raises ``ValueError``. A signature already in low-s form is
    returned unchanged. The result verifies against exactly the keys and messages the input does.
    """
    # Exact ``str``: a subclass can override ``__eq__`` and so make the low-s/high-s comparison
    # in :func:`is_low_s` / :func:`is_high_s` say whatever it likes about its own bytes.
    if type(signature_hex) is not str or _SIG_HEX_RE.fullmatch(signature_hex) is None:
        raise ValueError("signature must be lowercase hex")
    der = bytes.fromhex(signature_hex)
    r, s = decode_dss_signature(der)          # ValueError for anything that is not DER
    if not (0 < r < _ORDER and 0 < s < _ORDER):
        raise ValueError("signature scalars out of range")
    if encode_dss_signature(r, s) != der:
        raise ValueError("signature is not minimal DER")
    return _low_s_hex(der)


def is_low_s(signature_hex: str) -> bool:
    """True iff ``signature_hex`` is a well-formed DER signature already in low-s form."""
    try:
        return canonical_signature(signature_hex) == signature_hex
    except ValueError:
        return False


def is_high_s(signature_hex: str) -> bool:
    """True iff ``signature_hex`` is a well-formed DER signature in the high-s spelling.

    Anything that is not well-formed is *not* high-s: it fails ``verify`` for its own reason.
    """
    try:
        return canonical_signature(signature_hex) != signature_hex
    except ValueError:
        return False


def signature_identity(signature_hex: str) -> str:
    """The identity of a signature for dedup: its low-s spelling, so ``(r, s)`` and ``(r, n - s)``
    are one signature at all times. A string that is not a well-formed signature is its own
    identity (it never verifies, so it cannot be confused with a real one)."""
    try:
        return canonical_signature(signature_hex)
    except ValueError:
        # A ``str`` subclass is reduced to its own text: as a dedup key it must not be able
        # to hash or compare as some other signature.
        if isinstance(signature_hex, str) and type(signature_hex) is not str:
            return str.__str__(signature_hex)
        return signature_hex


def sign(priv_hex: "str | Signer", message: bytes) -> str:
    """Sign ``message`` with ECDSA(secp256k1, SHA-256). Returns DER signature hex, low-s form.

    ``priv_hex`` is the private-key hex, or a :class:`Signer` that already holds the parsed key.
    """
    if isinstance(priv_hex, Signer):
        return priv_hex.sign(message)
    priv = _load_private(priv_hex)
    digest = sha256(message)
    return _low_s_hex(priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))


class Signer:
    """A private key parsed once, for an owner that signs many messages.

    ``sign(priv_hex, m)`` derives the key object on every call. An object that holds the key
    (a feed, a wallet, a witness) creates one ``Signer`` and keeps it as an attribute: the
    parsed key then lives and dies with its owner, and no module-level cache holds key
    material. ``Signer(priv).sign(m)`` returns exactly what ``sign(priv, m)`` returns (ECDSA
    signatures are randomised, so two calls differ, but each verifies); ``public_hex`` is
    ``public_from_private(priv)``.
    """

    def __init__(self, priv_hex: str) -> None:
        self._key = _load_private(priv_hex)
        self.public_hex = _compressed_public_hex(self._key.public_key())

    def sign(self, message: bytes) -> str:
        """Sign ``message`` with ECDSA(secp256k1, SHA-256). Returns DER signature hex, low-s form."""
        digest = sha256(message)
        return _low_s_hex(self._key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))

    def __repr__(self) -> str:
        return f"Signer(public_hex={self.public_hex!r})"


# Verified-signature cache. The same record, attestation or feed head reaches a node several
# times (via other peers, relays and anti-entropy), and a quorum count re-verifies every
# attestation it already holds. ECDSA verification is the dearest step, so a *successful*
# verification is remembered.
#
# The key holds everything the verdict depends on: the public key string, the SHA-256 of the
# message (ECDSA here signs and verifies that digest only) and the signature string. Equal
# keys therefore mean the same verdict, so a hit can never vouch for a different message,
# key or signature: a tampered signature or message is a different key and is verified from
# scratch. Only successes are stored, and only after the full check ran; a failure is never
# cached, so nothing unverified can count as verified. The cache is a bounded LRU: eviction
# only costs a repeat verification.
_VERIFY_CACHE_MAX = 8192
_verified: "OrderedDict[tuple[str, bytes, str], None]" = OrderedDict()
_verified_lock = threading.Lock()
_verify_stats = {"hits": 0, "misses": 0}


def _was_verified(key: tuple[str, bytes, str]) -> bool:
    with _verified_lock:
        if key in _verified:
            _verified.move_to_end(key)
            _verify_stats["hits"] += 1
            return True
        _verify_stats["misses"] += 1
        return False


def _remember_verified(key: tuple[str, bytes, str]) -> None:
    with _verified_lock:
        _verified[key] = None
        _verified.move_to_end(key)
        while len(_verified) > _VERIFY_CACHE_MAX:
            _verified.popitem(last=False)


def verify_cache_info() -> dict[str, int]:
    """Hit and miss counts, current size and bound of the verified-signature cache."""
    with _verified_lock:
        return {**_verify_stats, "size": len(_verified), "maxsize": _VERIFY_CACHE_MAX}


def clear_caches() -> None:
    """Empty the verified-signature and parsed-public-key caches and reset the counters."""
    with _verified_lock:
        _verified.clear()
        _verify_stats.update(hits=0, misses=0)
        _ecdh_stats.update(count=0)
    _load_public.cache_clear()


def verify(pub_hex: str, message: bytes, signature_hex: str) -> bool:
    """Verify a DER signature hex over ``message`` against a public key.

    Only the canonical notation is accepted: ``pub_hex`` must be a lowercase
    33-byte compressed point and ``signature_hex`` lowercase hex. Other spellings
    of the same key or signature (upper case, whitespace, uncompressed) return
    False, so one key has exactly one string identity.

    A signature that verified once is remembered (see the cache above), keyed on the public
    key, the SHA-256 of ``message`` and the signature, so a repeat of the same triple skips
    the ECDSA check; any other triple is checked in full.
    """
    if not _is_canonical_pub_hex(pub_hex):
        return False
    # Exact ``str`` for the same reason: the cache key below must be the signature's own text.
    if type(signature_hex) is not str or _SIG_HEX_RE.fullmatch(signature_hex) is None:
        return False
    digest = sha256(message)
    key = (pub_hex, digest, signature_hex)
    if _was_verified(key):
        return True
    try:
        pub = _load_public(pub_hex)
        pub.verify(
            bytes.fromhex(signature_hex),
            digest,
            ec.ECDSA(Prehashed(hashes.SHA256())),
        )
    except (InvalidSignature, ValueError):
        return False
    _remember_verified(key)
    return True


def verify_ingest(pub_hex: str, message: bytes, signature_hex: str, *, require_low_s: bool) -> bool:
    """The ingest rule for a *new* signature: valid, and low-s when ``require_low_s``.

    ``require_low_s`` is true from the activation epoch of protocol v2 (``knitweb.core.activation``).
    :func:`verify` is not changed and stays the rule for historical material (replay, snapshots,
    finality proofs, stored records). The low-s test runs before the verified-signature cache is
    consulted, so a high-s signature that a historical check cached cannot pass here.
    """
    if require_low_s and is_high_s(signature_hex):
        return False
    return verify(pub_hex, message, signature_hex)


_ecdh_stats = {"count": 0}


def shared_secret(priv_hex: str, pub_hex: str) -> "bytes | None":
    """ECDH on secp256k1: the 32-byte x-coordinate of ``priv · pub``, or None.

    Only the canonical public-key notation is accepted, as in :func:`verify`. Each call
    is one scalar multiplication, counted in :func:`ecdh_info`, so a measurement can add
    it to the ECDSA verifications.
    """
    if not _is_canonical_pub_hex(pub_hex):
        return None
    try:
        shared = _load_private(priv_hex).exchange(ec.ECDH(), _load_public(pub_hex))
    except ValueError:
        return None
    with _verified_lock:
        _ecdh_stats["count"] += 1
    return shared


def ecdh_info() -> dict[str, int]:
    """How many ECDH multiplications :func:`shared_secret` has done."""
    with _verified_lock:
        return dict(_ecdh_stats)


# ---------------------------------------------------------------------------
# Addresses & validation
# ---------------------------------------------------------------------------

def _base32_lower_nopad(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").lower().rstrip("=")


def _base32_decode_nopad(text: str) -> bytes:
    """Inverse of :func:`_base32_lower_nopad`. Raises on bad input."""
    up = text.upper()
    pad = (-len(up)) % 8
    return base64.b32decode(up + ("=" * pad))


def address(pub_hex: str, scheme: int = SCHEME_SECP256K1_ECDSA) -> str:
    """Derive a short, versioned PLS address from a public key.

    address = "pls1" + base32( scheme_byte || sha256(sha256(pubkey))[:20] )

    Double-SHA-256 mirrors Bitcoin's hash160 step without depending on RIPEMD-160
    (which is disabled in some OpenSSL 3 builds). The leading ``scheme`` byte makes
    the signature algorithm explicit so a post-quantum scheme can be added by
    soft-fork. Only schemes in :data:`KNOWN_SCHEMES` may be minted today.

    ``pub_hex`` must be the canonical notation (lowercase, 33-byte compressed);
    anything else raises ValueError, so a key cannot have two addresses.
    """
    if scheme not in KNOWN_SCHEMES:
        raise ValueError(f"unknown address scheme: {scheme}")
    if not 0 <= scheme <= 255:
        raise ValueError("scheme must be a single byte (0..255)")
    if not _is_canonical_pub_hex(pub_hex):
        raise ValueError("public key must be lowercase hex of a 33-byte compressed point")
    pub_bytes = bytes.fromhex(pub_hex)
    fingerprint = sha256(sha256(pub_bytes))[:_FINGERPRINT_LEN]
    payload = bytes([scheme]) + fingerprint
    return ADDRESS_HRP + _base32_lower_nopad(payload)


def decode_address(addr: str) -> tuple[int, bytes]:
    """Decode a PLS address into ``(scheme, fingerprint_bytes)``.

    Raises ValueError if the human-readable prefix is wrong, the base32 body is
    malformed, or the payload is not exactly ``scheme || 20-byte fingerprint``.
    The scheme is returned even when unknown, so callers can reject an
    unrecognised scheme deliberately rather than misread the fingerprint.
    """
    if not isinstance(addr, str) or not addr.startswith(ADDRESS_HRP):
        raise ValueError("address must start with the pls1 prefix")
    body = addr[len(ADDRESS_HRP):]
    if not body:
        raise ValueError("address has no payload")
    try:
        payload = _base32_decode_nopad(body)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"address body is not valid base32: {exc}") from exc
    if len(payload) != _ADDR_PAYLOAD_LEN:
        raise ValueError(
            f"address payload must be {_ADDR_PAYLOAD_LEN} bytes, got {len(payload)}"
        )
    # One spelling per address, as for keys and signatures: lowercase, unpadded, and with the
    # unused trailing bits of the last digit zero. The decoder alone also accepts upper case,
    # explicit padding and other digits for those bits, which are different strings (and
    # different dictionary keys) for the same address.
    if _base32_lower_nopad(payload) != body:
        raise ValueError("address must be lowercase unpadded base32 (canonical spelling)")
    return payload[0], payload[1:]


def address_scheme(addr: str) -> int:
    """Return the scheme version byte of ``addr`` (raises ValueError if malformed)."""
    return decode_address(addr)[0]


def is_valid_address(addr: str) -> bool:
    """True iff ``addr`` is well-formed *and* carries a blessed (known) scheme."""
    try:
        scheme, _ = decode_address(addr)
    except ValueError:
        return False
    return scheme in KNOWN_SCHEMES


def is_valid_hex(value: str, n_bytes: int | None = None) -> bool:
    """True if ``value`` is valid lowercase/uppercase hex (optionally of n_bytes)."""
    try:
        raw = bytes.fromhex(value)
    except (ValueError, TypeError):
        return False
    if n_bytes is not None and len(raw) != n_bytes:
        return False
    return True
