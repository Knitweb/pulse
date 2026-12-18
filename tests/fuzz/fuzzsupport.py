"""Properties, strategies and corpus replay shared by the fuzz suite.

Every ``check_*`` function states one property of one target and raises ``AssertionError``
(or lets an undocumented exception escape) when it is broken. The Hypothesis tests drive them
with generated input, ``test_corpus.py`` drives them with the stored regression seeds, and they
take plain ``bytes``/``str`` so a coverage-guided engine could call them as well.

The properties, per target class:

* decoders raise only their documented error type, whatever the input;
* a decoder accepts canonical input only: whatever it accepts re-encodes to the same bytes;
* ``decode(encode(x)) == x`` and the CID of a value is that of its canonical bytes;
* a verifier never says yes to a mutated key, message or signature;
* every call finishes within ``TIME_CAP_S`` on inputs of the bounded size the strategies make.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from hypothesis import strategies as st

from knitweb.core import canonical, crypto
from knitweb.fabric import equivocation
from knitweb.fabric.attest import Attestation, attest, check_record, verify_record
from knitweb.fabric.checkpoint import (
    Checkpoint,
    CheckpointError,
    FinalityGadget,
    sign_vote,
)
from knitweb.ledger import finality
from knitweb.ledger import knit as knit_mod
from knitweb.p2p import inventory, reconcile, wire
from knitweb.quantum import simulator

TIME_CAP_S = float(os.environ.get("KNITWEB_FUZZ_TIME_CAP", "5"))
CORPUS_DIR = Path(__file__).resolve().parent / "corpus"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def time_cap(what: str = "call"):
    """Fail the case when the wrapped call runs longer than ``TIME_CAP_S`` seconds."""
    start = time.perf_counter()
    yield
    elapsed = time.perf_counter() - start
    assert elapsed <= TIME_CAP_S, f"{what} took {elapsed:.2f}s (cap {TIME_CAP_S}s)"


def strict_eq(a: Any, b: Any) -> bool:
    """Deep equality that tells ``True`` from ``1`` (plain ``==`` does not)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_eq(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        ka = sorted((type(k).__name__, k) for k in a)
        kb = sorted((type(k).__name__, k) for k in b)
        return ka == kb and all(strict_eq(a[k], b[k]) for _, k in ka)
    return a == b


def mutate(data: bytes, ops) -> bytes:
    """Apply byte-level edits: bit flip, overwrite, insert, delete, truncate, append, repeat."""
    buf = bytearray(data)
    for kind, pos, val in ops:
        if kind == 0 and buf:
            buf[pos % len(buf)] ^= 1 << (val % 8)
        elif kind == 1 and buf:
            buf[pos % len(buf)] = val
        elif kind == 2:
            buf.insert(pos % (len(buf) + 1), val)
        elif kind == 3 and buf:
            del buf[pos % len(buf)]
        elif kind == 4 and buf:
            del buf[pos % len(buf):]
        elif kind == 5:
            buf.append(val)
        elif kind == 6 and buf:
            i = pos % len(buf)
            buf[i:i] = buf[i:i + 1 + val % 8]
    return bytes(buf)


def frame_of(body: bytes, version: int = 0) -> bytes:
    """A length-prefixed wire frame around ``body`` (a version byte first when ``version``)."""
    body = (bytes([version]) if version else b"") + body
    return len(body).to_bytes(4, "big") + body


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

_BOUNDARY_INTS = [
    0, 1, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63, 2**64 - 1,
    -1, -24, -25, -256, -257, -65536, -65537, -(2**32), -(2**32) - 1, -(2**64),
]
ints = st.one_of(st.integers(-(2**64), 2**64 - 1), st.sampled_from(_BOUNDARY_INTS))
text = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=24)
map_keys = st.one_of(text, ints, st.binary(max_size=12))
_leaf = st.one_of(st.none(), st.booleans(), ints, st.binary(max_size=24), text)
canon_values = st.recursive(
    _leaf,
    lambda inner: st.one_of(
        st.lists(inner, max_size=5), st.dictionaries(map_keys, inner, max_size=5)
    ),
    max_leaves=20,
)
# Anything Python can hold, including what the encoder must refuse (floats, sets, surrogates).
junk_objects = st.recursive(
    st.one_of(
        st.none(), st.booleans(), st.integers(-(2**80), 2**80), st.binary(max_size=8),
        st.text(max_size=8), st.sampled_from(["\ud800", "a\udfffb", "\udc00"]),
        st.floats(), st.complex_numbers(), st.frozensets(st.integers(), max_size=3),
    ),
    lambda inner: st.one_of(
        st.lists(inner, max_size=4),
        st.tuples(inner, inner),
        st.dictionaries(
            st.one_of(st.text(max_size=6), st.integers(), st.binary(max_size=4), st.booleans(),
                      st.none(), st.floats(allow_nan=False), st.tuples(st.integers())),
            inner, max_size=4,
        ),
    ),
    max_leaves=12,
)

_CBOR_INITIAL = [
    0x00, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x20, 0x37, 0x38, 0x3B, 0x40, 0x41, 0x58, 0x5B,
    0x5F, 0x60, 0x61, 0x78, 0x7B, 0x7F, 0x80, 0x81, 0x82, 0x98, 0x9A, 0x9B, 0x9F, 0xA0, 0xA1,
    0xA2, 0xB8, 0xBB, 0xBF, 0xC0, 0xD8, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFF,
]
# Byte strings built from CBOR heads and short payloads, so malformed input still gets deep
# into the decoder instead of failing on the first byte.
cbor_soup = st.lists(
    st.one_of(
        st.sampled_from(_CBOR_INITIAL).map(lambda b: bytes([b])),
        st.binary(max_size=4),
        st.sampled_from([b"a", b"b", b"\xff", b"\xc3\xa9", b"\xed\xa0\x80", b"\xf0\x9f\x9c\x8d"]),
    ),
    max_size=24,
).map(b"".join)

mutations = st.lists(
    st.tuples(st.integers(0, 6), st.integers(0, 2**20), st.integers(0, 255)),
    min_size=1, max_size=4,
)


@st.composite
def mutated(draw, seeds):
    """A byte string from ``seeds`` with a few random edits."""
    return mutate(draw(st.sampled_from(seeds)), draw(mutations))


# ---------------------------------------------------------------------------
# canonical CBOR and CIDs
# ---------------------------------------------------------------------------

def check_cid_shape(cid: str, body: bytes) -> None:
    """A CIDv1 is ``b`` + lowercase base32 of ``01 71 12 20 || sha256(body)``, nothing else."""
    assert re.fullmatch(r"b[a-z2-7]+", cid), cid
    raw = base64.b32decode(cid[1:].upper() + "=" * ((-len(cid[1:])) % 8))
    assert raw == bytes([0x01, 0x71, 0x12, 0x20]) + hashlib.sha256(body).digest()


def check_canonical_value(value) -> None:
    """encode -> decode is the identity, re-encoding is stable, the CID is that of the bytes."""
    with time_cap("canonical.encode/decode"):
        data = canonical.encode(value)
        again = canonical.decode(data)
    assert strict_eq(again, value)
    assert canonical.encode(again) == data
    cid = canonical.cid(value)
    assert cid == canonical.cid_of_encoded(data)
    check_cid_shape(cid, data)


def check_canonical_bytes(data: bytes) -> None:
    """``decode`` raises only ``CanonicalError`` and accepts canonical bytes only."""
    with time_cap("canonical.decode"):
        try:
            value = canonical.decode(data)
        except canonical.CanonicalError:
            return
    again = canonical.encode(value)
    assert again == data, f"decode accepted non-canonical bytes: {data.hex()} -> {again.hex()}"
    assert strict_eq(canonical.decode(again), value)
    assert canonical.cid(value) == canonical.cid_of_encoded(data)


def check_encode_junk(obj) -> None:
    """``encode`` raises only ``CanonicalError``; what it accepts round-trips."""
    with time_cap("canonical.encode"):
        try:
            data = canonical.encode(obj)
        except canonical.CanonicalError:
            return
    assert canonical.encode(canonical.decode(data)) == data


# ---------------------------------------------------------------------------
# crypto: keys, signatures, addresses
# ---------------------------------------------------------------------------

_PRIVS = [f"{k:064x}" for k in (1, 2, 0xC0FFEE, 2**255 + 12345)]


@functools.cache
def keypairs() -> list[tuple[str, str]]:
    return [(priv, crypto.public_from_private(priv)) for priv in _PRIVS]


def _der_int(v: int) -> bytes:
    raw = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def der_signature(r: int, s: int) -> bytes:
    """Well-formed DER for any ``(r, s)``: in range or not, zero or not."""
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


_hexdigits = "0123456789abcdefABCDEF"
pub_texts = st.one_of(
    st.text(max_size=80),
    st.text(alphabet=_hexdigits + " \n\t0x", max_size=140),
    st.from_regex(r"0[23][0-9a-f]{64}", fullmatch=True),
    st.from_regex(r"0[23][0-9A-F]{64}", fullmatch=True),
    st.from_regex(r"04[0-9a-f]{128}", fullmatch=True),
    st.sampled_from([k[1] for k in keypairs()]),
)
sig_texts = st.one_of(
    st.text(max_size=160),
    st.text(alphabet=_hexdigits, max_size=160),
    st.binary(max_size=80).map(bytes.hex),
    st.tuples(st.integers(0, 2**260), st.integers(0, 2**260)).map(lambda rs: der_signature(*rs).hex()),
)


def check_verify_junk(pub: Any, message: bytes, sig: Any) -> None:
    """``verify`` never raises and never accepts a triple nobody signed."""
    with time_cap("crypto.verify"):
        result = crypto.verify(pub, message, sig)
    assert result is False, (pub, message, sig)


def check_verify_mutation(index: int, message: bytes, which: str, ops) -> None:
    """A signed triple verifies; changing the key, message or signature makes it fail."""
    priv, pub = keypairs()[index % len(keypairs())]
    sig = crypto.sign(priv, message)
    assert crypto.verify(pub, message, sig) is True
    assert crypto.is_low_s(sig), "sign produced a high-s signature"
    with time_cap("crypto.verify"):
        if which == "sig":
            other = mutate(bytes.fromhex(sig), ops).hex()
            if other != sig:
                assert crypto.verify(pub, message, other) is False
        elif which == "msg":
            other = mutate(message, ops)
            if other != message:
                assert crypto.verify(pub, other, sig) is False
        else:
            other = mutate(bytes.fromhex(pub), ops).hex()
            if other != pub:
                assert crypto.verify(other, message, sig) is False


def check_notation_variants(index: int, message: bytes) -> None:
    """One key and one signature have exactly one accepted spelling (#384)."""
    priv, pub = keypairs()[index % len(keypairs())]
    sig = crypto.sign(priv, message)
    assert crypto.verify(pub, message, sig) is True
    for pub2 in (pub.upper(), " " + pub, pub + "\n", "0x" + pub, pub[:-1], pub + "00"):
        assert crypto.verify(pub2, message, sig) is False, pub2
    for sig2 in (sig.upper(), " " + sig, sig + " ", "0x" + sig, sig + "00", sig[:-2]):
        if sig2 != sig:
            assert crypto.verify(pub, message, sig2) is False, sig2


def check_canonical_signature(sig: Any) -> None:
    """``canonical_signature`` raises only ``ValueError``; its result is low-s and a fixed point."""
    with time_cap("canonical_signature"):
        try:
            low = crypto.canonical_signature(sig)
        except ValueError:
            assert crypto.is_low_s(sig) is False
            return
    assert crypto.is_low_s(low) and crypto.canonical_signature(low) == low
    assert crypto.is_low_s(sig) is (low == sig)


def check_signature_twin(index: int, message: bytes) -> None:
    """Both spellings of a signature (``s`` and ``n - s``) map to the one low-s form.

    ``verify`` still accepts the high-s twin: refusing it is a protocol decision that has not
    been taken. When it is, this is the property to flip.
    """
    priv, pub = keypairs()[index % len(keypairs())]
    low = crypto.sign(priv, message)
    r, s = decode_dss_signature(bytes.fromhex(low))
    high = encode_dss_signature(r, crypto._ORDER - s).hex()
    assert high != low and not crypto.is_low_s(high)
    assert crypto.canonical_signature(high) == low == crypto.canonical_signature(low)
    assert crypto.verify(pub, message, low) is True
    assert crypto.verify(pub, message, high) is True   # accepted for now


def check_address_text(text_: Any) -> None:
    """``decode_address`` raises only ``ValueError`` and accepts the canonical spelling only."""
    try:
        scheme, fingerprint = crypto.decode_address(text_)
    except ValueError:
        assert crypto.is_valid_address(text_) is False
        return
    spelled = crypto.ADDRESS_HRP + crypto._base32_lower_nopad(bytes([scheme]) + fingerprint)
    assert text_ == spelled, f"decode_address accepted {text_!r}, canonical is {spelled!r}"
    assert crypto.is_valid_address(text_) is (scheme in crypto.KNOWN_SCHEMES)


@functools.cache
def _addresses() -> list[str]:
    return [crypto.address(pub) for _, pub in keypairs()]


_B32 = "abcdefghijklmnopqrstuvwxyz234567"
_b32_noise = _B32 + _B32.upper() + "=018 "
address_texts = st.one_of(
    st.text(max_size=60),
    st.text(alphabet=_b32_noise, max_size=60).map(lambda t: crypto.ADDRESS_HRP + t),
    mutated([a.encode() for a in _addresses()]).map(lambda b: b.decode("utf-8", "replace")),
    # the same payload spelled another way: last digit swapped, upper case, explicit padding
    st.builds(lambda a, ch: a[:-1] + ch, st.sampled_from(_addresses()), st.sampled_from(_B32)),
    st.builds(lambda a: crypto.ADDRESS_HRP + a[4:].upper(), st.sampled_from(_addresses())),
    st.builds(lambda a, n: a + "=" * n, st.sampled_from(_addresses()), st.integers(1, 6)),
)


# ---------------------------------------------------------------------------
# attestations and signed records
# ---------------------------------------------------------------------------

def _attestation(index: int, payload: dict, author_field: str = "author") -> Attestation:
    priv, pub = keypairs()[index % len(keypairs())]
    record = {**payload, author_field: crypto.address(pub)}
    return attest(record, priv, author_field)


def check_verify_record_junk(record: Any, author_pub: Any, sig: Any) -> None:
    """The record verifiers answer ``False`` for anything unsigned and never raise."""
    with time_cap("verify_record"):
        assert verify_record(record, author_pub, sig) is False
        assert not check_record(record, "bnotacid", author_pub, sig)


def check_attestation_bytes(data: bytes, original: Attestation) -> None:
    """Bytes of a wire attestation, edited: parsing is typed, verifying means unchanged."""
    try:
        value = canonical.decode(data)
        got = wire.attestation_from_record(value)
    except (canonical.CanonicalError, wire.WireError):
        return
    with time_cap("Attestation.verify"):
        ok = got.verify()
    if ok:
        assert strict_eq(wire.attestation_to_record(got), wire.attestation_to_record(original))


def check_record_check_surface(index: int, payload: dict, field: str, bad: Any) -> None:
    """``check_record`` explains a rejection and never raises on a tampered record."""
    att = _attestation(index, payload)
    cid = att.cid
    assert check_record(att.record, cid, att.author_pub, att.sig)
    record = dict(att.record)
    record[field] = bad
    result = check_record(record, cid, att.author_pub, att.sig)
    if not strict_eq(record, att.record):
        assert not result, (field, bad)


# ---------------------------------------------------------------------------
# checkpoint votes, vote-slashing and double-debit evidence
# ---------------------------------------------------------------------------

def _CONTRADICTS(job_record: dict, job_digest: str) -> bool:
    return True


@functools.cache
def evidence_fixtures() -> dict[str, equivocation.VoteSlashing]:
    """One verified record of each offence, signed by the first fixed key."""
    priv, pub = keypairs()[0]
    witness = crypto.address(pub)
    g = Checkpoint(0, None, "bstate-genesis")
    c1 = g.child("bstate-1")
    c1b = g.child("bstate-1b")
    c2 = c1.child("bstate-2")
    c3 = c2.child("bstate-3")
    out: dict[str, equivocation.VoteSlashing] = {}
    out["double-vote"] = equivocation.prove_vote_slashing(
        sign_vote(priv, g, c1), sign_vote(priv, g, c1b), "reporter"
    )
    out["surround-vote"] = equivocation.prove_vote_slashing(
        sign_vote(priv, g, c3), sign_vote(priv, c1, c2), "reporter"
    )
    knit_a = knit_mod.build(pub, pub, "PLS", 1, 0, 1)
    knit_b = knit_mod.build(pub, pub, "PLS", 2, 0, 1)
    debits = []
    for knit in (knit_a, knit_b):
        record = finality.debit_record(knit, witness)
        debits.append(Attestation(record, pub, crypto.sign(priv, canonical.encode(record))))
    out["double-debit"] = equivocation.prove_vote_slashing(debits[0], debits[1], "reporter")
    # False work (#412): one signed ``useful`` attestation plus the job it names; re-execution
    # is the caller's ``work_check``, here a stub that always contradicts the digest.
    job = {"kind": "job", "spec": "x", "n": 1}
    work = {"kind": "pls-work-attestation", "verdict": "useful", "job": canonical.cid(job),
            "job_digest": "ab" * 32, "attester": witness}
    out["false-work"] = equivocation.prove_false_work(
        Attestation(work, pub, crypto.sign(priv, canonical.encode(work))), job, "reporter",
        work_check=_CONTRADICTS,
    )
    for name, evidence in out.items():
        assert evidence is not None and equivocation.verify_vote_slashing(
            evidence, work_check=_CONTRADICTS
        ), name
    return out


def evidence_seeds() -> list[bytes]:
    return [canonical.encode(e.to_record()) for e in evidence_fixtures().values()]


def _signed_content(e: equivocation.VoteSlashing) -> tuple:
    """What the evidence's signatures commit to: offence, key and the two signed records."""
    pairs = sorted((canonical.encode(v["record"]), v["sig"]) for v in (e.vote_a, e.vote_b))
    return e.offence, e.author_pub, tuple(pairs)


def check_slashing_bytes(data: bytes) -> None:
    """Edited ``vote-slashing`` bytes: typed parse, and a verdict of True only for the signed
    content of one of the genuine records (the unsigned ``reporter`` and the order may differ)."""
    try:
        value = canonical.decode(data)
        evidence = wire.vote_slashing_from_record(value)
    except (canonical.CanonicalError, wire.WireError):
        return
    with time_cap("verify_vote_slashing"):
        ok = equivocation.verify_vote_slashing(evidence, work_check=_CONTRADICTS)
        # false work never verifies without the caller's re-execution
        if evidence.offence == equivocation.FALSE_WORK:
            assert equivocation.verify_vote_slashing(evidence) is False
    if ok:
        genuine = {_signed_content(e) for e in evidence_fixtures().values()}
        assert _signed_content(evidence) in genuine, "accepted evidence with changed signed content"


_VOTE_FIELDS = ["kind", "network", "source", "target", "witness", "epoch", "cid", "knit", "from",
                "from_nonce", "offence", "author_pub", "vote_a", "vote_b", "reporter", "record", "sig"]
_KINDS = ["checkpoint-vote", "knit-debit", "vote-slashing", "checkpoint", "knit", ""]
_small = st.one_of(st.none(), st.booleans(), st.integers(-3, 2**64 - 1), text, st.binary(max_size=4))
_shallow = st.recursive(
    _small,
    lambda inner: st.one_of(
        st.lists(inner, max_size=3),
        st.dictionaries(st.sampled_from(_VOTE_FIELDS), inner, max_size=6),
    ),
    max_leaves=10,
)
record_shaped = st.one_of(
    _shallow,
    st.fixed_dictionaries(
        {"kind": st.sampled_from(_KINDS)},
        optional={f: _shallow for f in _VOTE_FIELDS if f != "kind"},
    ),
)


def check_record_shapes(a: Any, b: Any) -> None:
    """The vote/debit/checkpoint record readers return None or an error value, never raise."""
    with time_cap("record readers"):
        epochs = equivocation.vote_epochs(a)
        slot = equivocation.debit_slot(a)
        offence = equivocation.slashable_offence(a, b) if isinstance(a, dict) and isinstance(b, dict) else None
    assert epochs is None or (len(epochs) == 2 and all(type(e) is int for e in epochs))
    assert slot is None or len(slot) == 3
    assert offence in (None, *equivocation._OFFENCES)
    try:
        Checkpoint.from_record(a)
    except CheckpointError:
        pass


@functools.cache
def checkpoint_seeds() -> list[bytes]:
    g = Checkpoint(0, None, "bstate-genesis")
    keys = sorted(pub for _, pub in keypairs()[:2])
    chain = [g, g.child("bstate-1"), g.child("bstate-1", keys), g.child("bstate-1").child("bstate-2")]
    return [canonical.encode(c.to_record()) for c in chain]


def check_checkpoint_bytes(data: bytes) -> None:
    """``Checkpoint.from_record`` raises only ``CheckpointError``; what it accepts is stable
    (its own record parses back to the same checkpoint and CID)."""
    try:
        record = canonical.decode(data)
    except canonical.CanonicalError:
        return
    with time_cap("Checkpoint.from_record"):
        try:
            checkpoint = Checkpoint.from_record(record)
        except CheckpointError:
            return
    again = Checkpoint.from_record(checkpoint.to_record())
    assert again == checkpoint and again.cid == checkpoint.cid


def check_slashing_record(value: Any) -> None:
    """Untrusted map -> ``VoteSlashing`` -> verdict: typed errors on the way, a bool at the end."""
    try:
        evidence = wire.vote_slashing_from_record(value)
    except wire.WireError:
        return
    with time_cap("verify_vote_slashing"):
        assert equivocation.verify_vote_slashing(evidence) in (True, False)
        assert equivocation.verify_vote_slashing(evidence, work_check=_CONTRADICTS) in (True, False)


@functools.cache
def _gadget_parts():
    priv, pub = keypairs()[1]
    g = Checkpoint(0, None, "bstate-genesis")
    c1 = g.child("bstate-1")
    return priv, pub, g, c1


def check_gadget_vote(record_fields: dict) -> None:
    """A *signed* but malformed vote from a real witness is refused with ``CheckpointError``."""
    priv, pub, g, c1 = _gadget_parts()
    record = {
        "kind": "checkpoint-vote", "network": knit_mod.MAINNET,
        "source": {"epoch": g.epoch, "cid": g.cid}, "target": {"epoch": c1.epoch, "cid": c1.cid},
        "witness": crypto.address(pub),
    }
    record.update(record_fields)
    try:
        sig = crypto.sign(priv, canonical.encode(record))
    except canonical.CanonicalError:
        return
    gadget = FinalityGadget(g, [pub])
    try:
        status = gadget.add_vote(Attestation(record, pub, sig), [c1])
    except CheckpointError:
        return
    assert status in ("kept", "duplicate", "slashable")


# ---------------------------------------------------------------------------
# p2p wire frames and record parsers
# ---------------------------------------------------------------------------

def check_frame_bytes(frame: bytes, max_version: int) -> None:
    """``read_frame_bytes`` raises only ``WireError``; an accepted frame is the canonical one."""
    with time_cap("read_frame_bytes"):
        try:
            msg = wire.read_frame_bytes(frame, max_version=max_version)
        except wire.WireError:
            return
    body = frame[4:]
    version = body[0] if body and 0 < body[0] <= 127 else 0
    assert wire.write_frame_bytes(msg, version=version) == frame


_STREAM_LOOP = asyncio.new_event_loop()


def check_frame_stream(data: bytes) -> None:
    """The asyncio reader agrees with ``read_frame_bytes`` and raises only ``WireError``."""

    async def go():
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        return await wire.read_frame(reader)

    with time_cap("read_frame"):
        try:
            msg = _STREAM_LOOP.run_until_complete(go())
        except wire.WireError:
            return
    n = int.from_bytes(data[:4], "big")
    assert msg == wire.read_frame_bytes(data[:4 + n])


_PARSERS: dict[str, tuple[Callable, Callable]] = {
    "feed-head": (wire.feed_head_from_record, wire.feed_head_to_record),
    "multiproof": (wire.multiproof_from_record, wire.multiproof_to_record),
    "knit": (wire.knit_from_record, wire.knit_to_record),
    "attestation": (wire.attestation_from_record, wire.attestation_to_record),
    "equivocation": (wire.equivocation_report_from_record, wire.equivocation_report_to_record),
    "vote-slashing": (wire.vote_slashing_from_record, lambda e: e.to_record()),
}


def check_record_parsers(value: Any) -> None:
    """Every wire record parser raises only ``WireError``; what it accepts survives a re-dump."""
    for name, (parse, dump) in _PARSERS.items():
        with time_cap(f"{name} parser"):
            try:
                obj = parse(value)
            except wire.WireError:
                continue
        assert parse(dump(obj)) == obj, name


def check_record_bytes(data: bytes) -> None:
    try:
        value = canonical.decode(data)
    except canonical.CanonicalError:
        return
    check_record_parsers(value)


def check_inventory_frame(frame: bytes) -> None:
    """Inventory announce/getdata/reconcile-envelope frames: only ``WireError``/``InventoryError``."""
    for parse in (inventory.parse_inv_frame, inventory.parse_getdata_frame, inventory.parse_recon_frame):
        with time_cap(parse.__name__):
            try:
                parse(frame)
            except (wire.WireError, inventory.InventoryError):
                pass


# ---------------------------------------------------------------------------
# reconcile messages
# ---------------------------------------------------------------------------

_CIDS = [f"bafyrei{i:04d}" for i in range(0, 60, 3)]
_REPLY_MAX = reconcile.FANOUT


def check_reconcile_frame(frame: bytes) -> None:
    """``Reconciler.on_frame`` raises only ``WireError``/``ReconcileError``; its replies are
    well-formed, few and bounded, whatever the peer sent."""
    recon = reconcile.Reconciler(_CIDS)
    with time_cap("Reconciler.on_frame"):
        try:
            replies = recon.on_frame(frame)
        except (wire.WireError, reconcile.ReconcileError):
            return
    assert len(replies) <= max(_REPLY_MAX, 1)
    for reply in replies:
        assert len(reply) <= wire.MAX_FRAME_BYTES + 4
        msg = wire.read_frame_bytes(reply)
        if msg["kind"] == reconcile.RECONCILE_PROBE:
            reconcile.parse_probe_frame(reply)
        else:
            reconcile.parse_leaf_frame(reply)
    assert not recon.missing & set(_CIDS)   # it only ever learns CIDs it does not hold


def check_reconcile_parsers(frame: bytes) -> None:
    for parse in (reconcile.parse_probe_frame, reconcile.parse_leaf_frame):
        with time_cap(parse.__name__):
            try:
                parse(frame)
            except (wire.WireError, reconcile.ReconcileError):
                pass


def check_reconcile_pair(a: set, b: set) -> None:
    """Two honest peers converge on their exact difference in a bounded number of rounds."""
    with time_cap("reconcile_pair"):
        result = reconcile.reconcile_pair(a, b)
    assert result["a_missing"] == b - a
    assert result["b_missing"] == a - b


def check_split_range(lo: str, hi: str) -> None:
    """The keyspace split yields a few sub-ranges, and every boundary it invents can be written
    to the wire (no lone surrogates). For bounds in the Basic Multilingual Plane, which is what
    ``_KEY_RADIX`` is sized for (CIDs are ASCII), the parts are also ordered and non-empty and
    stay inside ``[lo, hi)``."""
    with time_cap("split_range"):
        parts = reconcile.split_range(lo, hi)
    assert 1 <= len(parts) <= reconcile.FANOUT
    for a, b in parts:
        a.encode("utf-8"), b.encode("utf-8")
    if max(map(ord, lo + hi), default=0) < reconcile._KEY_RADIX:
        previous = lo
        for a, b in parts:
            assert previous <= a < b <= hi, (lo, hi, parts)
            previous = b


@st.composite
def reconcile_messages(draw):
    """A probe or leaf map with plausible keys and hostile values, in a valid frame."""
    odd = st.one_of(
        text, st.sampled_from(["", "\x00", "\U0010ffff", "￿", "bafyrei", "bafyrei0003", "~"]),
        ints, st.none(), st.binary(max_size=8),
    )
    msg = draw(st.fixed_dictionaries(
        {"kind": st.sampled_from([reconcile.RECONCILE_PROBE, reconcile.RECONCILE_LEAF, "x"])},
        optional={
            "lo": odd, "hi": odd, "count": odd, "depth": odd,
            "fp": st.one_of(st.binary(min_size=32, max_size=32), odd),
            "cids": st.one_of(st.lists(odd, max_size=12), odd),
        },
    ))
    return frame_of(canonical.encode(msg))


# ---------------------------------------------------------------------------
# QASM angles and circuits
# ---------------------------------------------------------------------------

_ANGLE_ALPHABET = "0123456789.+-*/() eEpi\t"
angle_texts = st.one_of(
    st.text(alphabet=_ANGLE_ALPHABET, max_size=140),
    st.text(max_size=40),
    st.lists(st.sampled_from(["pi", "1", "2", "0.5", "e3", "e400", "(", ")", "+", "-", "*", "/", " "]),
             max_size=60).map("".join),
)


def check_angle(expr: str) -> None:
    """``_angle`` never raises and always returns a finite float."""
    with time_cap("_angle"):
        value = simulator._angle(expr)
    assert type(value) is float
    assert value == value and abs(value) != float("inf"), f"non-finite angle {value} from {expr!r}"


_GATES = ["h", "x", "y", "z", "s", "t", "sdg", "tdg", "rx", "ry", "rz", "cx", "cz", "cp", "cu1",
          "swap", "ccx", "cswap", "bogus", "u3"]
_ANGLE_ARGS = ["pi/2", "-pi/4", "1e999", "1e308*10", "1e308*10-1e308*10", "0.5", "", "pi*pi", "9"*40]


@st.composite
def qasm_texts(draw):
    n = draw(st.integers(1, 4))
    lines = ["OPENQASM 2.0;", f"qreg q[{n}];"]
    for _ in range(draw(st.integers(0, 6))):
        gate = draw(st.sampled_from(_GATES))
        arg = draw(st.sampled_from(_ANGLE_ARGS)) if gate in ("rx", "ry", "rz", "cp", "cu1") else None
        operands = ",".join(
            f"q[{draw(st.integers(0, n + 3))}]" for _ in range(draw(st.integers(0, 3)))
        )
        lines.append(f"{gate}({arg}) {operands};" if arg is not None else f"{gate} {operands};")
    return "\n".join(lines)


def check_qasm(qasm: str) -> None:
    """``simulate_counts`` raises only ``ValueError``, and a result is a complete histogram."""
    shots = 5
    with time_cap("simulate_counts"):
        try:
            counts = simulator.simulate_counts(qasm, shots, 7)
        except ValueError:
            return
    assert sum(counts.values()) == shots
    assert counts == simulator.simulate_counts(qasm, shots, 7)  # deterministic


shots_values = st.one_of(
    st.integers(-5, 120), st.integers(-(2**70), 2**70), st.floats(), st.none(), st.text(max_size=4),
    st.booleans(), st.binary(max_size=2), st.sampled_from([50, 51, 49, 0, 1, simulator.MAX_SHOTS + 1]),
)


def check_shots(shots: Any) -> None:
    """``shots`` is validated before any sampling: a bad value is a ``ValueError``, above the
    limit too, and a value inside it gives a histogram of exactly that many shots."""
    qasm = "OPENQASM 2.0;\nqreg q[2];\nh q[0];\ncx q[0],q[1];"
    with time_cap("simulate_counts(shots)"):
        try:
            counts = simulator.simulate_counts(qasm, shots, 3, max_shots=50)
        except ValueError:
            assert not (type(shots) is int and 1 <= shots <= 50), shots
            return
    assert type(shots) is int and 1 <= shots <= 50
    assert sum(counts.values()) == shots


def check_sampling_matches_linear_scan(weights: list[float], r: float) -> None:
    """The O(log) lookup picks the index the original linear scan did."""
    total = sum(weights) or 1.0
    cum, running = [], 0.0
    for w in weights:
        running += w / total
        cum.append(running)
    k = 0
    while k < len(cum) - 1 and r > cum[k]:
        k += 1
    assert min(simulator.bisect.bisect_left(cum, r), len(cum) - 1) == k


# ---------------------------------------------------------------------------
# Regression corpus: every seed that ever failed, replayed by test_corpus.py
# ---------------------------------------------------------------------------

def _stream(data: bytes) -> None:
    check_frame_stream(data)


def _surrogate_text(data: bytes) -> str:
    return data.decode("utf-8", "surrogatepass")


CHECKS: dict[str, Callable[[bytes], None]] = {
    "canonical": check_canonical_bytes,
    "encode": lambda b: check_encode_junk({"k": [_surrogate_text(b)]}),
    "verify-record": lambda b: check_verify_record_junk(
        {"author": _surrogate_text(b)}, keypairs()[0][1], "30"
    ),
    "wire-frame": lambda b: check_frame_bytes(b, 2),
    "wire-stream": _stream,
    "wire-record": check_record_bytes,
    "address": lambda b: check_address_text(b.decode("utf-8", "replace")),
    "angle": lambda b: check_angle(b.decode("utf-8", "replace")),
    "qasm": lambda b: check_qasm(b.decode("utf-8", "replace")),
    "reconcile": check_reconcile_frame,
    "vote-slashing": check_slashing_bytes,
    "checkpoint": check_checkpoint_bytes,
}


def load_corpus() -> list[tuple[str, str, bytes]]:
    """``(target, name, bytes)`` for every ``corpus/<target>/*.hex`` seed.

    A seed file is hex (whitespace ignored); lines starting with ``#`` are comments that say
    what the input once broke.
    """
    out = []
    for path in sorted(CORPUS_DIR.glob("*/*.hex")):
        lines = [ln for ln in path.read_text().splitlines() if not ln.lstrip().startswith("#")]
        out.append((path.parent.name, path.stem, bytes.fromhex("".join("".join(lines).split()))))
    return out
