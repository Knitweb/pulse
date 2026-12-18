"""Fuzz: signature, public-key and address parsing (``core/crypto.py``)."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.core import crypto

pytestmark = pytest.mark.fuzz

messages = st.binary(max_size=200)


@given(fz.pub_texts, messages, fz.sig_texts)
def test_verify_never_accepts_unsigned_input(pub, message, sig):
    fz.check_verify_junk(pub, message, sig)


@given(st.one_of(st.none(), st.integers(), st.binary(), st.lists(st.text())), messages,
       st.one_of(st.none(), st.integers(), st.binary(), st.lists(st.text())))
def test_verify_rejects_non_text_arguments(pub, message, sig):
    fz.check_verify_junk(pub, message, sig)


@given(st.integers(0, 3), messages, st.sampled_from(["sig", "msg", "pub"]), fz.mutations)
def test_mutated_triple_never_verifies(index, message, which, ops):
    fz.check_verify_mutation(index, message, which, ops)


@given(st.integers(0, 3), messages)
def test_one_spelling_per_key_and_signature(index, message):
    fz.check_notation_variants(index, message)


@given(st.integers(0, 3), messages, st.integers(0, 2**256 + 2**64), st.integers(0, 2**256 + 2**64))
def test_wrong_der_scalars_never_verify(index, message, r, s):
    _, pub = fz.keypairs()[index]
    # a well-formed DER signature with arbitrary scalars (zero, >= n) is just a wrong signature
    fz.check_verify_junk(pub, message, fz.der_signature(r, s).hex())


@given(fz.address_texts)
def test_address_decode_is_typed_and_canonical(text):
    fz.check_address_text(text)


@given(st.one_of(st.none(), st.integers(), st.binary(), st.lists(st.text())))
def test_address_decode_rejects_non_text(value):
    fz.check_address_text(value)


@given(st.integers(0, 3))
def test_address_round_trip(index):
    _, pub = fz.keypairs()[index]
    addr = crypto.address(pub)
    scheme, fingerprint = crypto.decode_address(addr)
    assert scheme == crypto.SCHEME_SECP256K1_ECDSA and len(fingerprint) == 20
    fz.check_address_text(addr)
