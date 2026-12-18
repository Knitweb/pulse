"""Fuzz: p2p frame and envelope decode, wire record parsers, inventory and reconcile frames."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.core import canonical
from knitweb.fabric.feed import FeedHead
from knitweb.fabric.feed_multiproof import RangeMultiProof
from knitweb.p2p import inventory, wire

pytestmark = pytest.mark.fuzz

_PUB = fz.keypairs()[0][1]
_MESSAGES = [
    {"kind": "ping", "n": 1},
    wire.attestation_to_record(fz._attestation(0, {"kind": "note", "text": "hello", "n": 3})),
    wire.feed_head_to_record(FeedHead(_PUB, "ab" * 32, 3, 0, "30" + "00" * 70)),
    wire.multiproof_to_record(RangeMultiProof(0, 2, 5, ["ab" * 32, "cd" * 32])),
    inventory.build_inv_frame(["bafyrei1", "bafyrei2"]),
]
FRAMES = [wire.write_frame_bytes(m, version=v) for m in _MESSAGES[:4] for v in (0, 1, 2)]
FRAMES += [wire.write_frame_bytes({"kind": "x", "frames": [FRAMES[0], b"\x00"]})]
BODIES = [f[4:] for f in FRAMES]


@given(st.binary(max_size=512), st.integers(0, 3))
def test_random_frame_bytes(data, max_version):
    fz.check_frame_bytes(data, max_version)


@given(fz.cbor_soup, st.sampled_from([0, 1, 2, 5, 127]), st.integers(0, 3))
def test_framed_cbor_soup(body, version, max_version):
    fz.check_frame_bytes(fz.frame_of(body, version), max_version)


@given(fz.mutated(FRAMES), st.integers(0, 3))
def test_mutated_frames(frame, max_version):
    fz.check_frame_bytes(frame, max_version)


@given(fz.mutated(BODIES), st.sampled_from([0, 1, 2]), st.integers(0, 3))
def test_mutated_bodies_with_correct_length(body, version, max_version):
    fz.check_frame_bytes(fz.frame_of(body, version), max_version)


@given(st.binary(max_size=64), st.integers(0, 2**32 - 1))
def test_length_prefix_lies(payload, claimed):
    fz.check_frame_bytes(claimed.to_bytes(4, "big") + payload, 1)
    fz.check_frame_stream(claimed.to_bytes(4, "big") + payload)


@given(fz.mutated(FRAMES))
def test_stream_reader_agrees_with_byte_reader(data):
    fz.check_frame_stream(data)


@given(fz.canon_values.flatmap(lambda v: st.just(v) if isinstance(v, dict) else st.just({"v": v})),
       st.sampled_from([0, 1, 2, 127]))
def test_frame_round_trip(msg, version):
    frame = wire.write_frame_bytes(msg, version=version)
    assert wire.read_frame_bytes(frame, max_version=max(version, 1)) == msg
    fz.check_frame_bytes(frame, max(version, 1))


@given(fz.record_shaped)
def test_record_parsers_on_shaped_values(value):
    fz.check_record_parsers(value)


@given(fz.canon_values)
def test_record_parsers_on_any_value(value):
    fz.check_record_parsers(value)


@given(fz.mutated([canonical.encode(m) for m in _MESSAGES[1:4]]
                  + fz.evidence_seeds()))
def test_record_parsers_on_mutated_bytes(data):
    fz.check_record_bytes(data)


@given(fz.mutated(FRAMES + [inventory.build_inv_frame(["a", "b"]),
                            inventory.build_getdata_frame(["a"]),
                            inventory.build_recon_frame(inventory.RECON_REQ, [FRAMES[0]])]))
def test_inventory_frames(frame):
    fz.check_inventory_frame(frame)


@given(fz.cbor_soup)
def test_inventory_frames_on_cbor_soup(body):
    fz.check_inventory_frame(fz.frame_of(body))
