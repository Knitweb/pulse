"""Bootstrap allowance: a capped, authority-signed issuance for a web with zero supply (G9, #410).

PLS comes into existence only as a reward for attested work, and a reward is a fraction of an
escrow. A PLS web with zero supply therefore can never mint, and nobody can post the attester
bond that witnessed issuance needs. This module is the **mechanism** that gets such a web started.
It allocates nothing: it decides who may issue, how much and until when, and the owner of a web
supplies the actual records off-repository (``docs/PLS_ECONOMICS.md``, section 12).

**The record.** An authority signs a ``bootstrap-issuance`` record::

    {kind, authority, to, amount, nonce, network, timestamp}

``authority`` is a ``did:key`` (:func:`parse_authority`), ``to`` a canonical secp256k1 public
key, ``nonce`` counts the authority's records from 0. The signature covers the canonical bytes of
the record (Ed25519, or secp256k1 DER as :func:`knitweb.core.crypto.sign`), and travels in the
usual envelope ``{record, author_pub, sig}``, with ``author_pub`` the authority's ``did:key``.
The record's CID is the issuance id: it is what a witness's ``issuance-credit`` names.

**What a witness checks** (:func:`verify_allowance`, :func:`witness_allowance`):

1. the allowance is open: at least one trusted authority, a cap above zero and a sunset epoch;
   with an empty list, or a cap of 0, nothing can be minted (fail-closed);
2. the record is well formed, for this PLS web, and signed by a key in the trusted list;
3. the last finalised epoch is before the sunset epoch;
4. the authority's nonce is its next one (so every witness applies the cap to the same prefix of
   the authority's records, and no record is credited twice);
5. ``bootstrap_minted + amount`` stays within the cap (``DebitWitness.credit_bootstrap``).

A record that passes is credited in the witness's view on a supply line of its own,
``bootstrap_minted``, and the witness signs an ``issuance-credit``. At a witness quorum the
recipient's wallet credits it (:func:`confirm_allowance`), once per record, like a reward.

**Trust.** The trusted authorities are configuration, not code: ``VANK_TRUSTED_AUTHORITIES``, as
in ``Knitweb/vank`` (``docs/MINT_TRUST.md``), or ``PULSE_ALLOWANCE_AUTHORITIES`` (:func:`
authorities_from_env`). vank accepts Ed25519 ``did:key`` values only; this module also accepts a
secp256k1 ``did:key``. A web that sets no authority, or a cap of 0, has no allowance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..core import canonical, crypto
from ..fabric.attest import Attestation
from ..ledger import blob
from ..ledger.finality import FinalityError, FinalityPolicy, count_issuance_confirmations
from ..ledger.fiber import Fiber
from ..ledger.node import AccountNode
from ..p2p.owner import _b58decode, _b58encode, did_key, pub_from_did_key

__all__ = [
    "BOOTSTRAP_KIND",
    "ENV_AUTHORITIES",
    "ENV_AUTHORITIES_VANK",
    "AllowanceCheck",
    "AllowanceError",
    "VerifiedAllowance",
    "allowance_record",
    "authorities_from_env",
    "authority_did",
    "confirm_allowance",
    "parse_authorities",
    "parse_authority",
    "sign_allowance",
    "signature_valid",
    "verify_allowance",
    "witness_allowance",
]

BOOTSTRAP_KIND = "bootstrap-issuance"
ENV_AUTHORITIES = "PULSE_ALLOWANCE_AUTHORITIES"    # takes precedence when it is set
ENV_AUTHORITIES_VANK = "VANK_TRUSTED_AUTHORITIES"  # the list of Knitweb/vank (docs/MINT_TRUST.md)
NATIVE = "PLS"
_ED25519_PUB = b"\xed\x01"   # multicodec ed25519-pub, varint-encoded
_FIELDS = {"kind", "authority", "to", "amount", "nonce", "network", "timestamp"}


class AllowanceError(ValueError):
    """A bootstrap allowance that a witness must not credit (or a malformed authority entry)."""


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _no_epoch() -> int:
    return 0


# -- the trusted authorities -------------------------------------------------------------------


def parse_authority(did: str) -> tuple[str, bytes]:
    """``(algorithm, public key bytes)`` of a ``did:key``: ``"ed25519"`` (``did:key:z6Mk...``) or
    ``"secp256k1"`` (``did:key:zQ3s...``). Only the canonical spelling is accepted; anything
    else raises ``ValueError``."""
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("not a did:key (expected did:key:z...)")
    try:
        raw = _b58decode(did[len("did:key:z"):])
    except ValueError as exc:
        raise ValueError(str(exc)) from None
    if raw[:2] == _ED25519_PUB and len(raw) == 34:
        key, alg = raw[2:], "ed25519"
        if "did:key:z" + _b58encode(raw) != did:
            raise ValueError("did:key is not in its canonical spelling")
    else:
        try:
            key, alg = bytes.fromhex(pub_from_did_key(did)), "secp256k1"
        except ValueError:
            raise ValueError("unsupported key type: only Ed25519 and secp256k1 did:key "
                             "are supported") from None
        if did_key(key.hex()) != did:
            raise ValueError("did:key is not in its canonical spelling")
    return alg, key


def _mask(entry: str) -> str:
    return f"{entry[:8]}... ({len(entry)} chars)"


def parse_authorities(text: "str | Iterable[str]") -> tuple[str, ...]:
    """The trusted authorities of a comma-separated list (or an iterable of entries).

    As in vank: spaces around an entry and empty entries are ignored, a repeated entry counts
    once, and any other malformed entry is an error (``ValueError``, with the entry masked): it
    is never skipped silently.
    """
    entries = text.split(",") if isinstance(text, str) else list(text)
    out: dict[str, None] = {}
    for index, entry in enumerate(entries, 1):
        entry = entry.strip() if isinstance(entry, str) else entry
        if entry == "":
            continue
        try:
            parse_authority(entry)
        except ValueError as exc:
            shown = _mask(entry) if isinstance(entry, str) else type(entry).__name__
            raise ValueError(f"invalid trusted authority: entry {index} ({shown}): {exc}") from None
        out.setdefault(entry)
    return tuple(out)


def authorities_from_env(environ: Optional[Mapping[str, str]] = None) -> tuple[str, ...]:
    """The configured entries, unparsed: ``PULSE_ALLOWANCE_AUTHORITIES`` when it is set, else
    ``VANK_TRUSTED_AUTHORITIES``. Empty when neither is set (the allowance is then closed)."""
    import os

    environ = os.environ if environ is None else environ
    text = environ.get(ENV_AUTHORITIES, "").strip() or environ.get(ENV_AUTHORITIES_VANK, "")
    return tuple(e.strip() for e in text.split(",") if e.strip())


# -- the record --------------------------------------------------------------------------------


def authority_did(key: "str | Ed25519PrivateKey") -> str:
    """The ``did:key`` of an authority key: an Ed25519 private key, or a secp256k1 private key hex."""
    if isinstance(key, Ed25519PrivateKey):
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return "did:key:z" + _b58encode(_ED25519_PUB + raw)
    return did_key(crypto.public_from_private(key))


def allowance_record(authority: str, to_pub: str, amount: int, nonce: int, network: int,
                     timestamp: int) -> dict:
    """The unsigned ``bootstrap-issuance`` record (sign it with :func:`sign_allowance`)."""
    return {"kind": BOOTSTRAP_KIND, "authority": authority, "to": to_pub, "amount": amount,
            "nonce": nonce, "network": network, "timestamp": timestamp}


def sign_allowance(key: "str | Ed25519PrivateKey", to_pub: str, amount: int, nonce: int,
                   network: int, timestamp: int) -> Attestation:
    """Sign an allowance record with an authority key. The envelope's ``author_pub`` is the
    authority's ``did:key``."""
    did = authority_did(key)
    record = allowance_record(did, to_pub, amount, nonce, network, timestamp)
    message = canonical.encode(record)
    sig = (key.sign(message).hex() if isinstance(key, Ed25519PrivateKey)
           else crypto.sign(key, message))
    return Attestation(record, did, sig)


def signature_valid(att: Attestation) -> bool:
    """True iff ``att`` is a well-formed record signed by the ``did:key`` it names as its
    authority. Says nothing about trust: that is :func:`verify_allowance`."""
    try:
        rec = att.record
        return (isinstance(rec, dict) and rec.get("authority") == att.author_pub
                and _signed_by(att.author_pub, canonical.encode(rec), att.sig))
    except (canonical.CanonicalError, TypeError, ValueError):
        return False


def _signed_by(did: str, message: bytes, sig) -> bool:
    try:
        alg, key = parse_authority(did)
        if not isinstance(sig, str):
            return False
        if alg == "ed25519":
            Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(sig), message)
            return True
        return crypto.verify(key.hex(), message, sig)
    except (InvalidSignature, ValueError):
        return False


# -- the check ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class AllowanceCheck:
    """The rules of one PLS web for its bootstrap allowance, the same at every witness.

    ``authorities`` are the trusted ``did:key`` entries (validated here). ``cap`` is the most
    PLS-wei the web ever issues this way and ``sunset_epoch`` the finalised epoch from which no
    more is accepted; ``epoch()`` gives the last finalised epoch. With no authority, a cap of 0
    or no sunset epoch the allowance is closed.
    """

    network: int
    authorities: tuple[str, ...] = ()
    cap: int = 0
    sunset_epoch: Optional[int] = None
    epoch: Callable[[], int] = field(default=_no_epoch)

    def __post_init__(self) -> None:
        object.__setattr__(self, "authorities", parse_authorities(self.authorities))
        if not _int(self.cap) or self.cap < 0:
            raise ValueError("the allowance cap must be an integer >= 0")
        if self.sunset_epoch is not None and (not _int(self.sunset_epoch) or self.sunset_epoch < 0):
            raise ValueError("the allowance sunset epoch must be an integer >= 0")

    @property
    def closed_reason(self) -> Optional[str]:
        """Why nothing can be minted, or ``None`` when the allowance is open."""
        if not self.authorities:
            return "no trusted authority is configured"
        if self.cap <= 0:
            return "the allowance cap is 0"
        if self.sunset_epoch is None:
            return "no sunset epoch is configured"
        return None


@dataclass(frozen=True)
class VerifiedAllowance:
    """What a witness credits for a record that passed :func:`verify_allowance`."""

    cid: str
    authority: str
    to_pub: str
    amount: int
    nonce: int


def verify_allowance(att: Attestation, check: AllowanceCheck, *,
                     as_witness: bool = True) -> VerifiedAllowance:
    """Check a signed allowance against the web's rules; raise :class:`AllowanceError` if bad.

    A witness (``as_witness``) also checks that the allowance is open, that the amount is within
    the cap and that the sunset epoch has not passed. A recipient only checks the record and its
    signature against the trusted authorities: a quorum of witnesses accepted it in time. Any
    malformed input raises :class:`AllowanceError`, never another error.
    """
    try:
        return _verify(att, check, as_witness)
    except AllowanceError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError, canonical.CanonicalError) as exc:
        raise AllowanceError(f"malformed allowance: {exc}") from None


def _verify(att: Attestation, check: AllowanceCheck, as_witness: bool) -> VerifiedAllowance:
    reason = check.closed_reason if as_witness else (
        None if check.authorities else "no trusted authority is configured")
    if reason is not None:
        raise AllowanceError(f"the bootstrap allowance is closed: {reason}")
    rec = att.record
    if not isinstance(rec, dict) or rec.get("kind") != BOOTSTRAP_KIND or set(rec) != _FIELDS:
        raise AllowanceError("not a bootstrap-issuance record")
    if rec["network"] != check.network:
        raise AllowanceError("the allowance is for another PLS web")
    authority = rec["authority"]
    if authority not in check.authorities or att.author_pub != authority:
        raise AllowanceError("the allowance is not signed by a trusted authority")
    if not _signed_by(authority, canonical.encode(rec), att.sig):
        raise AllowanceError("the allowance signature does not verify")
    amount, nonce, to_pub = rec["amount"], rec["nonce"], rec["to"]
    if not (_int(amount) and amount > 0 and _int(nonce) and nonce >= 0
            and _int(rec["timestamp"]) and _int(rec["network"])):
        raise AllowanceError("amount must be a positive integer and nonce a non-negative one")
    crypto.address(to_pub)   # ValueError unless a canonical public key
    if as_witness and amount > check.cap:
        raise AllowanceError("the allowance is above the cap")
    if as_witness and check.epoch() >= check.sunset_epoch:
        raise AllowanceError(f"the allowance ended at epoch {check.sunset_epoch}")
    return VerifiedAllowance(canonical.cid(rec), authority, to_pub, amount, nonce)


def witness_allowance(witness, att: Attestation, check: AllowanceCheck):
    """Check ``att`` and credit it in ``witness``'s view; return the ``issuance-credit``.

    ``witness`` is a :class:`~knitweb.ledger.finality.DebitWitness`. Raises
    :class:`AllowanceError` for a record that fails :func:`verify_allowance`, and
    :class:`~knitweb.ledger.finality.FinalityError` when the view refuses it (an earlier record of
    the authority is missing, the cap would be passed, or the recipient's key is exposed). Persist
    the view before the returned attestation leaves the witness.
    """
    v = verify_allowance(att, check)
    return witness.credit_bootstrap(v.cid, v.authority, v.nonce, v.to_pub, v.amount, check.cap)


def confirm_allowance(account: AccountNode, att: Attestation, credits: Iterable,
                      check: AllowanceCheck) -> bool:
    """Credit an allowance to ``account``'s braid at a witness quorum; ``False`` if already credited.

    ``credits`` are the witnesses' ``issuance-credit`` attestations, counted against
    ``account.finality``. The record must pay ``account`` and pass :func:`verify_allowance` as a
    recipient. Raises :class:`AllowanceError` for a bad record and
    :class:`~knitweb.ledger.finality.FinalityError` without a quorum.
    """
    v = verify_allowance(att, check, as_witness=False)
    if v.to_pub != account.pub:
        raise AllowanceError("the allowance pays another key")
    policy: Optional[FinalityPolicy] = account.finality
    if policy is None:
        raise FinalityError("no witness set configured: an allowance cannot be confirmed")
    if account.braid.contains_knit(v.cid):
        return False
    confirmed = count_issuance_confirmations(v.cid, v.to_pub, v.amount, account.network,
                                             credits, policy)
    if confirmed < policy.required:
        raise FinalityError(f"{confirmed} of {policy.required} witness credits")
    head = account.braid.head
    account.braid.weave(Fiber(
        owner=account.pub, seq=head.seq + 1,
        balances=blob.credit(head.balances, NATIVE, v.amount),
        nonce=head.nonce, prev=head.cid, knit=v.cid,
    ))
    return True
