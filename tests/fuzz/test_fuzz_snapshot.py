"""Fuzz: the snapshot verifiers (#460) take junk from a peer and fail closed.

A joiner feeds every offer, manifest, chunk and finality link of a peer to these functions before
it trusts a byte of them. Properties: they never raise (only ``Snapshot.from_record`` raises
``SnapshotError``), and a mutated offer or chunk is accepted only when it still says what the
signed original said.
"""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.core import canonical
from knitweb.fabric.finality_proof import verify_link
from knitweb.fabric.state_snapshot import (
    Snapshot,
    SnapshotError,
    check_manifest,
    make_offer,
    sign_snapshot,
    state_items,
    verify_chunk,
    verify_offer,
)
from tests.snapshot_support import NET, WPRIVS, _finalise, _gadget, _Node

pytestmark = pytest.mark.fuzz


def _fixture():
    gadget = _gadget()
    chain = _finalise(gadget, 6)
    node = _Node(WPRIVS[0])
    for op in [("fund", 0, 50), ("debit", 0, 1, 5), ("debit", 0, 2, 7), ("expose", 3)]:
        try:
            node.apply(op)
        except Exception:   # an op the helper refuses leaves a smaller, still valid state
            pass
    snap = Snapshot.build(state_items(node.witness, node.book), network=NET, epoch=4,
                          checkpoint=chain[4].cid, witnesses=sorted(gadget.initial.witnesses),
                          quorum=3, chunk_leaves=2)
    offer = make_offer(gadget, snap, [sign_snapshot(p, snap) for p in WPRIVS]).to_record()
    return gadget.initial.set_id(NET), snap, offer


TRUSTED, SNAP, OFFER = _fixture()
OFFER_BYTES = canonical.encode(OFFER)
CHUNK_BYTES = canonical.encode(SNAP.chunk(0))


def _decoded(data: bytes):
    try:
        return canonical.decode(data)
    except Exception:
        return None


def test_the_fixture_is_valid():
    assert verify_offer(OFFER, trusted_set=TRUSTED, network=NET).ok
    assert verify_chunk(SNAP.manifest, 0, SNAP.chunk(0)) is None


@given(fz.junk_objects)
def test_offers_of_any_shape_fail_closed(value):
    assert not verify_offer(value, trusted_set=TRUSTED, network=NET).ok


@given(fz.junk_objects)
def test_links_of_any_shape_fail_closed(value):
    assert not verify_link(value, trusted_set=TRUSTED, network=NET).ok


@given(fz.junk_objects)
def test_manifests_of_any_shape_are_named_problems(value):
    assert isinstance(check_manifest(value), str)
    with pytest.raises(SnapshotError):
        Snapshot.from_record(value)


@given(fz.junk_objects, fz.junk_objects, fz.junk_objects)
def test_chunks_of_any_shape_are_refused(manifest, index, items):
    assert isinstance(verify_chunk(manifest, index, items), str)


@given(st.integers(-3, 9), fz.junk_objects)
def test_a_real_manifest_refuses_junk_chunks(index, items):
    assert isinstance(verify_chunk(SNAP.manifest, index, items), str)


@given(fz.mutated([OFFER_BYTES]))
def test_an_edited_offer_is_accepted_only_if_it_names_the_same_state(data):
    record = _decoded(data)
    result = verify_offer(record, trusted_set=TRUSTED, network=NET)
    if result.ok:
        assert result.manifest == SNAP.manifest and result.checkpoint.cid == SNAP.checkpoint


@given(fz.mutated([CHUNK_BYTES]))
def test_an_edited_chunk_is_accepted_only_if_it_is_the_original(data):
    items = _decoded(data)
    if verify_chunk(SNAP.manifest, 0, items) is None:
        assert fz.strict_eq(items, SNAP.chunk(0))
