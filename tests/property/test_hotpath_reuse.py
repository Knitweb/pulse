"""Work that is computed once and reused (#422) gives the same answers as computing it again.

* ``Knit.signing_bytes`` / ``Knit.id`` are cached per instance;
* the reconciler's prefix table summarises a range exactly as hashing it would, and decodes
  each frame once;
* ``check_prefix_conflict`` hashes each leaf once and decides as ``verify_entries`` + a root;
* the benchmark script still runs.
"""

from __future__ import annotations

import importlib.util
import random
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric import feed as feedmod
from knitweb.ledger.knit import build, sign_from, sign_to
from knitweb.p2p import reconcile, wire


def _knit(amount: int = 5, nonce: int = 0):
    s_priv, s_pub = crypto.generate_keypair()
    r_priv, r_pub = crypto.generate_keypair()
    knit = build(s_pub, r_pub, "PLS", amount, nonce, 1)
    return sign_to(sign_from(knit, s_priv), r_priv), s_priv, r_priv


# -- Knit ----------------------------------------------------------------------------------


@pytest.mark.property
def test_knit_signing_bytes_and_id_are_cached_and_equal_the_fresh_value(monkeypatch):
    knit, _, _ = _knit()
    fresh_bytes = canonical.encode(knit.to_record())
    fresh_id = canonical.cid(knit.to_record())
    calls = []
    real = canonical.encode
    monkeypatch.setattr(canonical, "encode", lambda v: calls.append(1) or real(v))
    assert knit.signing_bytes == fresh_bytes == knit.signing_bytes
    assert knit.id == fresh_id == knit.id
    assert len(calls) == 1  # the id hashed the cached bytes


@pytest.mark.property
def test_a_modified_copy_of_a_knit_never_inherits_the_cached_values():
    knit, s_priv, _ = _knit()
    _ = (knit.signing_bytes, knit.id)  # warm the cache
    resigned = replace(knit, from_sig=None)
    assert resigned.id == knit.id  # signatures are not part of the signed record
    bigger = replace(knit, amount=knit.amount + 1)
    assert bigger.id != knit.id and bigger.signing_bytes != knit.signing_bytes
    assert bigger.id == canonical.cid(bigger.to_record())


# -- reconcile -----------------------------------------------------------------------------


def _cids(n: int, rng: random.Random) -> list[str]:
    return [canonical.cid({"n": rng.getrandbits(48)}) for _ in range(n)]


@pytest.mark.property
def test_prefix_table_summary_equals_hashing_the_range():
    rng = random.Random(422)
    cids = _cids(300, rng)
    recon = reconcile.Reconciler(cids)
    bounds = ["", reconcile.FULL_HI, "b", "bq", "bz", "c", cids[0], cids[50], "zzz"] + [
        rng.choice(recon._sorted) for _ in range(40)
    ]
    for lo in bounds:
        for hi in bounds:
            if lo < hi:
                assert recon._summary(lo, hi) == reconcile.range_summary(recon._sorted, lo, hi)
    assert recon._summary("", reconcile.FULL_HI) == (
        len(set(cids)), reconcile.cid_fingerprint(set(cids)))
    assert reconcile.Reconciler([])._summary("", reconcile.FULL_HI) == (0, 0)


@pytest.mark.property
@pytest.mark.parametrize("seed", range(6))
def test_reconcile_pair_still_finds_exactly_the_symmetric_difference(seed):
    rng = random.Random(seed)
    base = _cids(rng.choice([0, 1, 5, 40, 400]), rng)
    only_a, only_b = _cids(rng.choice([0, 1, 7]), rng), _cids(rng.choice([0, 1, 7]), rng)
    out = reconcile.reconcile_pair(base + only_a, base + only_b)
    assert out["a_missing"] == set(only_b)
    assert out["b_missing"] == set(only_a)


@pytest.mark.property
def test_on_frame_decodes_each_frame_once(monkeypatch):
    rng = random.Random(3)
    base = _cids(40, rng)
    a, b = reconcile.Reconciler(base + _cids(3, rng)), reconcile.Reconciler(base + _cids(3, rng))
    decodes = []
    real = wire.read_frame_bytes
    monkeypatch.setattr(wire, "read_frame_bytes", lambda f, **kw: decodes.append(1) or real(f, **kw))
    frames = a.open()
    seen = 0
    while frames:
        seen += len(frames)
        frames = [r for f in frames for r in b.on_frame(f)]
        a, b = b, a
    assert seen > 1 and len(decodes) == seen  # one decode per frame, not two


@pytest.mark.property
def test_parse_helpers_still_take_frames_and_reject_the_wrong_kind():
    probe = reconcile.build_probe_frame("a", "b", 3, 5, 1)
    leaf = reconcile.build_leaf_frame("a", "b", ["x", "y"])
    assert reconcile.parse_probe_frame(probe) == ("a", "b", 3, 5, 1)
    assert reconcile.parse_leaf_frame(leaf) == ("a", "b", ["x", "y"])
    with pytest.raises(reconcile.ReconcileError):
        reconcile.parse_probe_frame(leaf)
    with pytest.raises(reconcile.ReconcileError):
        reconcile.parse_leaf_frame(probe)


# -- feed ----------------------------------------------------------------------------------


def _old_check_prefix_conflict(short, longer, longer_entries):
    """The check as written before the leaves were shared (verify_entries, then the prefix root)."""
    if short.feed != longer.feed or short.fork != longer.fork:
        return False
    if short.length > longer.length:
        return False
    if not (short.verify() and longer.verify()):
        return False
    if not feedmod.verify_entries(longer, longer_entries):
        return False
    return feedmod._root(longer_entries[: short.length]) != short.root


@pytest.mark.property
def test_check_prefix_conflict_decides_as_before():
    rng = random.Random(9)
    priv, _ = crypto.generate_keypair()
    entries = [{"i": i, "v": rng.getrandbits(32)} for i in range(30)]
    feed = feedmod.Feed(priv)
    longer = feed.extend(entries)
    honest = feedmod.Feed(priv)
    honest_head = honest.extend(entries[:12])
    rewritten = feedmod.Feed(priv)
    rewritten_head = rewritten.extend([{"i": 0, "v": -1}] + entries[1:12])  # a different prefix
    tampered = list(entries)
    tampered[20] = {"i": 20, "v": -1}
    cases = [
        (honest_head, longer, entries),        # honest prefix: no conflict
        (rewritten_head, longer, entries),     # rewritten prefix: conflict
        (honest_head, longer, tampered),       # entries do not match the longer head
        (honest_head, longer, entries[:-1]),   # wrong length
        (longer, honest_head, entries),        # short is longer than longer
    ]
    assert [feedmod.check_prefix_conflict(*c) for c in cases] == [False, True, False, False, False]
    assert [feedmod.check_prefix_conflict(*c) for c in cases] == [_old_check_prefix_conflict(*c) for c in cases]


@pytest.mark.property
def test_check_prefix_conflict_hashes_each_entry_once(monkeypatch):
    priv, _ = crypto.generate_keypair()
    entries = [{"i": i} for i in range(20)]
    longer = feedmod.Feed(priv).extend(entries)
    short = feedmod.Feed(priv).extend(entries[:8])
    calls = []
    real = feedmod._leaf
    monkeypatch.setattr(feedmod, "_leaf", lambda e: calls.append(1) or real(e))
    assert feedmod.check_prefix_conflict(short, longer, entries) is False
    assert len(calls) == len(entries)


# -- benchmark script ---------------------------------------------------------------------


@pytest.mark.property
def test_the_benchmark_script_runs_on_a_tiny_workload(capsys):
    path = Path(__file__).resolve().parents[2] / "tools" / "bench_hotpaths.py"
    spec = importlib.util.spec_from_file_location("bench_hotpaths", path)
    bench = importlib.util.module_from_spec(spec)
    sys.modules["bench_hotpaths"] = bench
    spec.loader.exec_module(bench)
    assert bench.main(["--records", "60", "--attestations", "30", "--reps", "1"]) == 0
    out = capsys.readouterr().out
    for name, _factory, _size in bench.PATHS:
        assert name in out
