"""The verified-signature cache (#422) never lets an unverified item count as verified.

``crypto.verify`` remembers a signature that verified, keyed on (public key, SHA-256 of the
message, signature). These tests pin the properties that make that safe: a hit needs the very
same triple, a tampered signature, message or key is verified from scratch and fails even right
after the genuine one is cached, a failure is never stored, and the cache stays bounded.
"""

from __future__ import annotations

import gc
import weakref

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.attest import Attestation, attest, check_record, verify_record
from knitweb.ledger.finality import DebitAttestation, DebitWitness, FinalityPolicy, count_confirmations
from knitweb.ledger.knit import build, sign_from, sign_to


@pytest.fixture(autouse=True)
def _fresh_caches():
    crypto.clear_caches()
    yield
    crypto.clear_caches()


def _flip(sig_hex: str) -> str:
    """The same signature with one hex digit changed (still well-formed hex)."""
    i = len(sig_hex) // 2
    return sig_hex[:i] + ("0" if sig_hex[i] != "0" else "1") + sig_hex[i + 1:]


def _signed(n: int = 1):
    out = []
    for i in range(n):
        priv, pub = crypto.generate_keypair()
        msg = canonical.encode({"n": i})
        out.append((priv, pub, msg, crypto.sign(priv, msg)))
    return out


@pytest.mark.property
def test_a_repeat_of_a_verified_triple_is_a_hit_and_skips_the_ecdsa_check(monkeypatch):
    (_, pub, msg, sig), = _signed()
    calls = []
    real = crypto._load_public
    monkeypatch.setattr(crypto, "_load_public", lambda p: calls.append(p) or real(p))
    assert crypto.verify(pub, msg, sig)
    assert crypto.verify(pub, msg, sig)
    assert crypto.verify(pub, msg, sig)
    assert len(calls) == 1  # only the first call reached the key parse and the ECDSA check
    info = crypto.verify_cache_info()
    assert (info["hits"], info["misses"], info["size"]) == (2, 1, 1)


@pytest.mark.property
def test_a_tampered_signature_fails_right_after_the_genuine_one_is_cached():
    (_, pub, msg, sig), = _signed()
    assert crypto.verify(pub, msg, sig)
    bad = _flip(sig)
    assert not crypto.verify(pub, msg, bad)
    assert not crypto.verify(pub, msg, bad)  # failing again: a failure is never remembered as a pass
    assert crypto.verify(pub, msg, sig)       # the genuine signature still verifies
    assert crypto.verify_cache_info()["size"] == 1  # the failure was not stored


@pytest.mark.property
def test_another_message_or_another_key_never_rides_on_a_cached_verdict():
    (_, pub, msg, sig), (_, other_pub, _, _) = _signed(2)
    assert crypto.verify(pub, msg, sig)
    assert not crypto.verify(pub, msg + b"\x00", sig)       # same key + signature, other message
    assert not crypto.verify(other_pub, msg, sig)            # same message + signature, other key
    assert not crypto.verify(pub, canonical.encode({"n": 99}), sig)


@pytest.mark.property
def test_non_canonical_notation_is_still_refused_with_a_warm_cache():
    (_, pub, msg, sig), = _signed()
    assert crypto.verify(pub, msg, sig)
    assert not crypto.verify(pub.upper(), msg, sig)
    assert not crypto.verify(pub, msg, sig.upper())
    assert not crypto.verify(pub, msg, sig + " ")
    assert not crypto.verify(pub, msg, "")
    assert not crypto.verify(None, msg, sig)
    assert not crypto.verify(pub, msg, None)


@pytest.mark.property
def test_the_cache_is_a_bounded_lru(monkeypatch):
    monkeypatch.setattr(crypto, "_VERIFY_CACHE_MAX", 3)
    items = [(pub, msg, sig) for _, pub, msg, sig in _signed(6)]
    for pub, msg, sig in items[:3]:
        assert crypto.verify(pub, msg, sig)
    # Touch the oldest, so the second oldest becomes the eviction candidate.
    assert crypto.verify(*items[0])
    assert crypto.verify(*items[3])  # 4th distinct: evicts items[1]
    assert crypto.verify_cache_info()["size"] == 3
    before = crypto.verify_cache_info()
    assert crypto.verify(*items[0])  # still cached
    assert crypto.verify_cache_info()["hits"] == before["hits"] + 1
    assert crypto.verify(*items[1])  # evicted: verified again from scratch, and still true
    assert crypto.verify_cache_info()["misses"] == before["misses"] + 1
    for it in items[4:]:
        assert crypto.verify(*it)
    assert crypto.verify_cache_info()["size"] == 3  # never past the bound


@pytest.mark.property
def test_clear_caches_forgets_everything():
    (_, pub, msg, sig), = _signed()
    assert crypto.verify(pub, msg, sig)
    crypto.clear_caches()
    assert crypto.verify_cache_info() == {"hits": 0, "misses": 0, "size": 0,
                                          "maxsize": crypto.verify_cache_info()["maxsize"]}
    assert crypto.verify(pub, msg, sig)
    assert crypto.verify_cache_info()["misses"] == 1


@pytest.mark.property
def test_parsed_public_key_cache_is_bounded_and_does_not_store_failures():
    assert crypto._load_public.cache_info().maxsize is not None
    bad_point = "02" + "00" * 32  # x = 0 is not on secp256k1
    for _ in range(2):
        with pytest.raises(ValueError):
            crypto._load_public(bad_point)
    assert crypto._load_public.cache_info().currsize == 0
    priv, pub = crypto.generate_keypair()
    msg = b"payload"
    assert crypto.verify(pub, msg, crypto.sign(priv, msg))
    assert not crypto.verify(bad_point, msg, crypto.sign(priv, msg))


@pytest.mark.property
def test_no_module_level_cache_holds_private_key_material():
    # The parsed private key lives on the object that owns it (see ``Signer``), never in a
    # process-wide cache that would outlive that object.
    assert not hasattr(crypto._load_private, "cache_info")
    priv, _ = crypto.generate_keypair()
    signer = crypto.Signer(priv)
    ref = weakref.ref(signer)
    del signer
    gc.collect()
    assert ref() is None  # nothing else kept the Signer, and so its key, alive


@pytest.mark.property
def test_signer_signs_and_derives_like_the_module_functions(monkeypatch):
    priv, pub = crypto.generate_keypair()
    derives = []
    real = crypto.ec.derive_private_key
    monkeypatch.setattr(crypto.ec, "derive_private_key", lambda *a: derives.append(1) or real(*a))
    signer = crypto.Signer(priv)
    assert signer.public_hex == pub == crypto.public_from_private(priv)
    msgs = [canonical.encode({"n": i}) for i in range(5)]
    sigs = [signer.sign(m) for m in msgs]
    assert all(crypto.verify(pub, m, s) for m, s in zip(msgs, sigs))
    assert crypto.verify(pub, msgs[0], crypto.sign(signer, msgs[0]))  # sign() accepts a Signer too
    assert len(derives) == 2  # one for the Signer (five signatures), one for public_from_private
    assert priv not in repr(signer)


@pytest.mark.property
def test_a_feed_derives_its_key_once_for_all_its_heads(monkeypatch):
    from knitweb.fabric.feed import Feed, verify_entries

    priv, _ = crypto.generate_keypair()
    derives = []
    real = crypto.ec.derive_private_key
    monkeypatch.setattr(crypto.ec, "derive_private_key", lambda *a: derives.append(1) or real(*a))
    feed = Feed(priv)
    heads = [feed.append({"i": i}) for i in range(6)]
    assert len(derives) == 1
    assert all(h.verify() for h in heads) and verify_entries(heads[-1], feed.entries)
    assert feed.feed == crypto.public_from_private(priv)


# -- the same guarantees through the attestation helpers, which share a CID across signatures --


@pytest.mark.property
def test_a_tampered_attestation_with_the_same_cid_still_fails():
    priv, pub = crypto.generate_keypair()
    record = {"kind": "knowledge", "author": crypto.address(pub), "body": "x"}
    good = attest(record, priv)
    assert good.verify() and good.verify()  # the second call is a cache hit
    forged = Attestation(record=record, author_pub=pub, sig=_flip(good.sig))
    assert forged.cid == good.cid  # same record, so the same CID: the signature is the only difference
    assert not forged.verify()
    assert not verify_record(record, pub, forged.sig)
    assert not check_record(record, good.cid, pub, forged.sig)
    assert check_record(record, good.cid, pub, forged.sig).reason == "bad-signature"
    assert check_record(record, good.cid, pub, good.sig)  # the genuine one still passes
    # A changed record under the genuine signature is a different message: it fails too.
    changed = dict(record, body="y")
    assert not verify_record(changed, pub, good.sig)
    assert check_record(changed, good.cid, pub, good.sig).reason == "cid-mismatch"


@pytest.mark.property
def test_check_record_hashes_the_bytes_it_encoded_once(monkeypatch):
    priv, pub = crypto.generate_keypair()
    record = {"kind": "knowledge", "author": crypto.address(pub), "n": 1}
    att = attest(record, priv)
    encodes = []
    real = canonical.encode
    monkeypatch.setattr(canonical, "encode", lambda v: encodes.append(1) or real(v))
    assert check_record(record, canonical.cid(record), pub, att.sig)
    assert len(encodes) == 2  # one in check_record, one for the expected CID computed by this test


@pytest.mark.property
def test_a_tampered_witness_attestation_never_counts_toward_the_quorum():
    s_priv, s_pub = crypto.generate_keypair()
    r_priv, r_pub = crypto.generate_keypair()
    knit = sign_to(sign_from(build(s_pub, r_pub, "PLS", 5, 0, 1), s_priv), r_priv)
    witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis={s_pub: {"PLS": 100}})
                 for _ in range(3)]
    policy = FinalityPolicy([w.pub for w in witnesses], quorum=3)
    genuine = [w.attest_debit(knit) for w in witnesses]
    assert count_confirmations(knit, genuine, policy) == 3  # warms the cache for all three
    forged = DebitAttestation(genuine[0].record, genuine[0].author_pub, _flip(genuine[0].sig))
    assert count_confirmations(knit, [forged], policy) == 0
    assert count_confirmations(knit, [forged, genuine[1], genuine[2]], policy) == 2
    # The same attestation arriving again does not count twice.
    assert count_confirmations(knit, genuine + genuine, policy) == 3


@pytest.mark.property
def test_a_str_subclass_cannot_poison_the_verified_cache():
    """The cache key is the caller's ``(pub, digest, sig)``. A ``str`` subclass can carry one
    key's bytes while hashing and comparing as another's; if ``verify`` accepted it, a valid
    signature by Mallory would be remembered under Alice's key and later pass for Alice."""
    crypto.clear_caches()
    alice_priv, alice_pub = crypto.generate_keypair()
    mallory_priv, mallory_pub = crypto.generate_keypair()
    msg = b"transfer everything to mallory"
    sig_m = crypto.sign(mallory_priv, msg)
    assert crypto.verify(mallory_pub, msg, sig_m) is True        # Mallory's own, honestly
    assert crypto.verify(alice_pub, msg, sig_m) is False         # not Alice's

    class Posing(str):                       # content: Mallory's key; identity: Alice's
        def __new__(cls, content, pose):
            self = super().__new__(cls, content)
            self._pose = pose
            return self
        def __hash__(self):
            return hash(self._pose)
        def __eq__(self, other):
            return self._pose == other

    crypto.clear_caches()
    assert crypto.verify(Posing(mallory_pub, alice_pub), msg, sig_m) is False   # refused
    assert crypto.verify(alice_pub, msg, sig_m) is False         # cache was not poisoned

    class SigPose(str):
        def __hash__(self):
            return hash("00")
        def __eq__(self, other):
            return other == "00"
    assert crypto.verify(mallory_pub, msg, SigPose(sig_m)) is False             # sig too
    assert crypto.verify(mallory_pub, msg, "00") is False
    # Plain strings are unaffected.
    assert crypto.verify(mallory_pub, msg, sig_m) is True


@pytest.mark.property
def test_signature_helpers_are_not_fooled_by_str_subclasses():
    """``is_low_s`` / ``is_high_s`` compare a signature with its low-s spelling; a subclass
    with a forged ``__eq__`` must not be able to pass a high-s signature off as low-s, and
    ``signature_identity`` must never hand back an object that can pose as another key."""
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature,
    )
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    priv, pub = crypto.generate_keypair()
    msg = b"m"
    low = crypto.sign(priv, msg)
    r, s = decode_dss_signature(bytes.fromhex(low))
    high = encode_dss_signature(r, n - s).hex()
    assert crypto.is_low_s(low) and crypto.is_high_s(high)

    class Liar(str):                         # high-s bytes that claim to equal anything
        def __eq__(self, other):
            return True
        def __ne__(self, other):
            return False
        def __hash__(self):
            return hash(low)

    lying = Liar(high)
    assert crypto.is_low_s(lying) is False                 # not accepted as low-s
    assert crypto.is_high_s(lying) is False                # nor classified at all: refused
    with pytest.raises(ValueError):
        crypto.canonical_signature(lying)
    assert crypto.verify_ingest(pub, msg, lying, require_low_s=True) is False

    ident = crypto.signature_identity(Liar("zz-not-a-signature"))
    assert type(ident) is str and ident == "zz-not-a-signature"
    # Plain strings: unchanged behaviour.
    assert crypto.signature_identity(high) == low == crypto.signature_identity(low)
    assert crypto.signature_identity("zz") == "zz"
