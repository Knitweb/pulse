"""The commit-reveal beacon of cooperative verification (#431, docs/COOPERATIVE_VERIFICATION.md).

Every committee member commits to its secret for an epoch before the epoch begins and reveals
it ``BEACON_DELAY`` epochs later. The beacon is the hash of all secrets; a record's slot depends
on the beacon of the epoch it arrived in, so its author cannot pick its verifiers.
"""

import hashlib

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric import coop
from knitweb.fabric.attest import Attestation
from knitweb.fabric.coop import (
    BEACON_DELAY, FINAL, RECEIVED, SAMPLED, CoopConfig, CoopError, CoopVerifier,
)

CONFIG = CoopConfig(spot_bps=0)


def _key(i: int) -> str:
    return hashlib.sha256(f"beacon-test|{i}".encode()).hexdigest()


def _nodes(n=6, config=CONFIG):
    privs = [_key(i) for i in range(n)]
    pubs = [crypto.public_from_private(p) for p in privs]
    return [CoopVerifier(p, pubs, config, committee=pubs) for p in privs]


def _envelopes(m=30, tag="r"):
    priv = _key(999)
    pub = crypto.public_from_private(priv)
    out = []
    for i in range(m):
        record = {"kind": "note", "tag": tag, "i": i}
        out.append((pub, record, crypto.sign(priv, coop.RECORD_TAG + canonical.encode(record))))
    return out


def _tick(nodes, t, *, withhold=()):
    """One epoch as the daemon duty runs it: shares, finalise two epochs back, batches."""
    for node in nodes:
        node.epoch = t
    shares = [node.share() for node in nodes if node.pub not in withhold]
    for att in shares:
        for node in nodes:
            node.add_share(att)
    for node in nodes:
        node.finalise(max(0, t - 2))
    batches = [att for node in nodes for att in node.flush()]
    for att in batches:
        for node in nodes:
            node.add_attestation(att)


def test_records_wait_for_the_beacon_then_only_their_verifiers_check():
    nodes = _nodes()
    envs = _envelopes()
    _tick(nodes, 0)
    _tick(nodes, 1)
    for env in envs:
        for node in nodes:
            assert node.receive(*env).state == RECEIVED       # no slot before the beacon
    assert all(node.stats["record_checks"] == 0 for node in nodes)
    _tick(nodes, 2)
    _tick(nodes, 1 + BEACON_DELAY)                             # secrets of epoch 1 revealed
    assert len({node.beacons[1] for node in nodes}) == 1
    _tick(nodes, 4)                                            # one batch round later
    cids = [canonical.cid(env[1]) for env in envs]
    for node in nodes:
        assert all(node.status(cid).state == SAMPLED for cid in cids)
        assert node.stats["record_checks"] < len(envs) * 3 // 4   # r/N = 50 %, not all
    checks = sum(node.stats["record_checks"] for node in nodes)
    assert checks == len(envs) * CONFIG.replication             # exactly the r assigned each
    for t in range(5, 8):
        _tick(nodes, t)
    for node in nodes:
        assert all(node.status(cid).state == FINAL for cid in cids)
    assert sum(node.stats["record_checks"] for node in nodes) == checks   # nobody re-checked


def test_a_withheld_secret_voids_the_beacon_and_nodes_check_themselves():
    nodes = _nodes(4)
    envs = _envelopes(10)
    quiet = nodes[3].pub
    _tick(nodes, 0)
    _tick(nodes, 1)
    for env in envs:
        for node in nodes:
            node.receive(*env)
    for t in range(2, 8):
        _tick(nodes, t, withhold=(quiet,) if t == 1 + BEACON_DELAY else ())
    cids = [canonical.cid(env[1]) for env in envs]
    for node in nodes:
        assert 1 not in node.beacons
        assert all(node.status(cid).state == FINAL for cid in cids)
        assert node.stats["record_checks"] == len(envs)          # safe: as without coop


def test_a_record_arriving_after_its_beacon_is_checked_here():
    nodes = _nodes(4)
    for t in range(0, 4):
        _tick(nodes, t)
    node = nodes[0]
    node.epoch = 1                                             # behind: beacon 1 already known
    assert 1 in node.beacons
    status = node.receive(*_envelopes(1, "late")[0])
    assert status.checked and status.state == SAMPLED


def test_commits_must_precede_their_epoch_and_reveals_must_match():
    a, b, c = _nodes(3)
    a.epoch = 5
    share = a.share()                                          # commits to epoch 6
    b.epoch = 6                                                # epoch 6 began here already
    b.add_share(share)
    assert a.pub not in b._commits.get(6, {})
    c.epoch = 5
    c.add_share(share)
    assert c._commits[6][a.pub] == share.record["commit"]
    forged = dict(share.record, epoch=8, reveal="00" * 32)     # does not match the commit
    att = Attestation(forged, a.pub, crypto.sign(_key(0), canonical.encode(forged)))
    c.add_share(att)
    assert a.pub not in c._reveals.get(6, {})
    assert c.add_share(att) == "duplicate"


def test_bad_shares_are_refused():
    a, b = _nodes(2)
    outsider = _key(77)
    a.epoch = 3
    good = a.share()
    with pytest.raises(CoopError, match="committee"):
        rec = dict(good.record, witness=crypto.address(crypto.public_from_private(outsider)))
        b.add_share(Attestation(rec, crypto.public_from_private(outsider),
                                crypto.sign(outsider, canonical.encode(rec))))
    with pytest.raises(CoopError, match="signature"):
        b.add_share(Attestation(dict(good.record, epoch=4), a.pub, good.sig))
    with pytest.raises(CoopError, match="not a beacon share"):
        b.add_share(Attestation(dict(good.record, reveal="xyz"), a.pub, good.sig))
    plain = CoopVerifier(_key(5), [a.pub])
    with pytest.raises(CoopError, match="no beacon"):
        plain.add_share(good)
    assert plain.share() is None


def test_bench_grinding_with_the_beacon_is_like_random_placement():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "tools" / "coop_bench.py"
    spec = importlib.util.spec_from_file_location("coop_bench", path)
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    row = bench.run(10, 3000, m=300, bad_bps=500, mode="grinding", beacon=True)
    assert row["beacon"] and row["good_final"] == 1.0 and row["detected"] == 1.0
    # Without the beacon the ground records land on byzantine verifiers only (about 30 %
    # caught by own checks at N = 10); with it they land at random.
    assert row["direct"] >= 0.9
