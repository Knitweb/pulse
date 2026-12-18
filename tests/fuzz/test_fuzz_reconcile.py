"""Fuzz: set-reconciliation frames, the responder and the bisection arithmetic."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz
from knitweb.p2p import reconcile

pytestmark = pytest.mark.fuzz

_CIDS = fz._CIDS
_SEEDS = (
    reconcile.Reconciler(_CIDS).open()
    + reconcile.Reconciler(_CIDS[:7]).open()
    + [reconcile.build_leaf_frame(reconcile.FULL_LO, reconcile.FULL_HI, _CIDS[:5]),
       reconcile.build_leaf_frame("bafyrei0003", "bafyrei0030", _CIDS[1:9])]
)


@given(fz.reconcile_messages())
def test_responder_on_hostile_messages(frame):
    fz.check_reconcile_frame(frame)
    fz.check_reconcile_parsers(frame)


@given(fz.mutated(_SEEDS))
def test_responder_on_mutated_frames(frame):
    fz.check_reconcile_frame(frame)
    fz.check_reconcile_parsers(frame)


@given(st.binary(max_size=256))
def test_responder_on_random_bytes(frame):
    fz.check_reconcile_frame(frame)
    fz.check_reconcile_parsers(frame)


@given(fz.cbor_soup)
def test_responder_on_cbor_soup(body):
    fz.check_reconcile_frame(fz.frame_of(body))


_cid = st.text(alphabet="abcdefghijklmnopqrstuvwxyz234567", min_size=1, max_size=6).map("bafyrei".__add__)


@given(st.sets(_cid, max_size=40), st.sets(_cid, max_size=40))
def test_honest_peers_converge_on_the_difference(a, b):
    fz.check_reconcile_pair(a, b)


_bound = st.one_of(st.text(max_size=8), st.sampled_from(["", "\x00", "\U0010ffff", "\uffff", "bafyrei", "~"]))


@given(_bound, _bound)
def test_split_range_stays_encodable(lo, hi):
    if lo < hi:
        fz.check_split_range(lo, hi)
