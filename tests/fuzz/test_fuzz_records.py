"""Fuzz: attestation, checkpoint-vote and vote-slashing records, and the verifiers over them."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.core import canonical
from knitweb.fabric import equivocation
from knitweb.p2p import wire

pytestmark = pytest.mark.fuzz

_ORIGINAL = fz._attestation(0, {"kind": "note", "text": "hello", "n": 3, "tags": ["a", "b"]})
_ORIGINAL_BYTES = canonical.encode(wire.attestation_to_record(_ORIGINAL))
SLASHING_SEEDS = fz.evidence_seeds()


@given(fz.canon_values, fz.pub_texts, fz.sig_texts)
def test_unsigned_records_never_verify(record, pub, sig):
    fz.check_verify_record_junk(record, pub, sig)


@given(fz.junk_objects, st.one_of(st.none(), st.integers(), st.text()), st.one_of(st.none(), st.text()))
def test_verify_record_never_raises_on_junk(record, pub, sig):
    fz.check_verify_record_junk(record, pub, sig)


@given(fz.mutated([_ORIGINAL_BYTES]))
def test_edited_attestation_bytes(data):
    fz.check_attestation_bytes(data, _ORIGINAL)


@given(st.integers(0, 3), st.dictionaries(st.sampled_from(["a", "n", "kind", "tags"]), fz.canon_values, max_size=4),
       st.sampled_from(["a", "n", "kind", "tags", "author", "extra"]), fz.canon_values)
def test_tampered_record_fails_check_record(index, payload, field, bad):
    fz.check_record_check_surface(index, payload, field, bad)


@given(fz.mutated(SLASHING_SEEDS))
def test_edited_slashing_bytes(data):
    fz.check_slashing_bytes(data)


@given(fz.record_shaped)
def test_slashing_record_shaped_values(value):
    fz.check_slashing_record(value)


@given(fz.record_shaped, fz.record_shaped)
def test_vote_and_debit_readers(a, b):
    fz.check_record_shapes(a, b)


@given(fz.record_shaped)
def test_malformed_signed_votes_are_refused_with_checkpoint_error(fields):
    if isinstance(fields, dict):
        fz.check_gadget_vote(fields)


@given(st.sampled_from(sorted(fz.evidence_fixtures())))
def test_genuine_evidence_verifies_and_round_trips(name):
    evidence = fz.evidence_fixtures()[name]
    data = canonical.encode(evidence.to_record())
    fz.check_slashing_bytes(data)
    assert equivocation.verify_vote_slashing(
        wire.vote_slashing_from_record(canonical.decode(data)), work_check=fz._CONTRADICTS
    )


@given(fz.mutated(fz.checkpoint_seeds()))
def test_edited_checkpoint_bytes(data):
    fz.check_checkpoint_bytes(data)


@given(fz.record_shaped)
def test_checkpoint_record_shaped_values(value):
    fz.check_record_shapes(value, value)
    if isinstance(value, dict):
        fz.check_checkpoint_bytes(fz.canonical.encode(value))
