"""RFC 6962 Merkle log: conformance to the published known-answer vectors, then
exhaustive self-consistency, then tamper resistance.

The vectors below are the test data of Google's Certificate Transparency reference
implementation (``cpp/merkletree/merkle_tree_test.cc``: ``kInputs``, ``kSHA256Roots``,
``kSHA256Paths``, ``kSHA256Proofs``; the same leaves and roots appear in
``transparency-dev/merkle`` ``testonly/constants.go``). Both are Apache-2.0; see NOTICE.
They are what makes this an implementation of the standard rather than of our own
reading of it.
"""

from __future__ import annotations

import pytest

from knitweb.fabric.merkle_log import (EMPTY_ROOT, MerkleLog, leaf_hash, node_hash,
                                       verify_consistency, verify_inclusion)

H = bytes.fromhex

LEAVES = [H(x) for x in (
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
)]
ROOTS = [H(x) for x in (                              # ROOTS[n] = root of the first n leaves
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
)]
# (1-based leaf, tree size, audit path) — kSHA256Paths
PATHS = [
    (1, 1, []),
    (1, 8, ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"]),
    (6, 8, ["bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"]),
    (3, 3, ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"]),
    (2, 5, ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"]),
]
# (first size, second size, consistency proof) — kSHA256Proofs
PROOFS = [
    (1, 1, []),
    (1, 8, ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"]),
    (6, 8, ["0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"]),
    (2, 5, ["5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"]),
]


def _log(n: int = 8) -> MerkleLog:
    log = MerkleLog()
    log.extend(LEAVES[:n])
    return log


def _naive_root(leaves: list[bytes]) -> bytes:
    """MTH straight from the text of RFC 6962 §2.1 — an independent oracle."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hash(leaves[0])
    k = 1 << ((n - 1).bit_length() - 1)
    return node_hash(_naive_root(leaves[:k]), _naive_root(leaves[k:]))


def test_roots_match_the_published_vectors():
    log = MerkleLog()
    assert log.root() == EMPTY_ROOT == ROOTS[0]
    for n, data in enumerate(LEAVES, start=1):
        log.append(data)
        assert log.root() == ROOTS[n]
    for n in range(9):                                  # every historic root stays available
        assert log.root(n) == ROOTS[n]


def test_inclusion_proofs_match_the_published_vectors():
    log = _log()
    for leaf, size, path in PATHS:
        want = [H(p) for p in path]
        assert log.inclusion_proof(leaf - 1, size) == want
        assert verify_inclusion(leaf - 1, size, leaf_hash(LEAVES[leaf - 1]), want, ROOTS[size])


def test_consistency_proofs_match_the_published_vectors():
    log = _log()
    for first, second, proof in PROOFS:
        want = [H(p) for p in proof]
        assert log.consistency_proof(first, second) == want
        assert verify_consistency(first, second, ROOTS[first], ROOTS[second], want)


def test_every_proof_of_every_size_verifies_and_matches_the_naive_tree():
    entries = [i.to_bytes(3, "big") * (i % 5 + 1) for i in range(130)]
    log = MerkleLog()
    roots = [log.root()]
    for e in entries:
        log.append(e)
        roots.append(log.root())
    for n in (0, 1, 2, 3, 4, 5, 7, 8, 9, 31, 32, 33, 63, 64, 65, 127, 128, 129, 130):
        assert roots[n] == log.root(n) == _naive_root(entries[:n])
    for n in range(1, 131):
        for i in range(n):
            path = log.inclusion_proof(i, n)
            assert len(path) <= (n - 1).bit_length()
            assert verify_inclusion(i, n, log.leaf(i), path, roots[n])
        for m in range(0, n + 1):
            assert verify_consistency(m, n, roots[m], roots[n], log.consistency_proof(m, n))


def test_a_proof_verifies_for_nothing_but_what_it_proves():
    log = MerkleLog()
    log.extend(bytes([i]) for i in range(21))
    roots = [log.root(n) for n in range(22)]
    other = leaf_hash(b"not in the log")
    for n in (1, 2, 5, 8, 13, 21):
        for i in range(n):
            path = log.inclusion_proof(i, n)
            leaf = log.leaf(i)
            assert not verify_inclusion(i, n, other, path, roots[n])
            assert not verify_inclusion(i, n, leaf, path, other)
            assert not verify_inclusion(i, n, leaf, path + [other], roots[n])
            if path:
                assert not verify_inclusion(i, n, leaf, path[:-1], roots[n])
            for j in range(n):                          # the same proof, claimed for another index
                if j != i:
                    assert not verify_inclusion(j, n, leaf, path, roots[n])
            for k in range(len(path)):                  # any single flipped hash
                bad = list(path)
                bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
                assert not verify_inclusion(i, n, leaf, bad, roots[n])
    for n in range(1, 22):
        for m in range(1, n):
            proof = log.consistency_proof(m, n)
            assert not verify_consistency(m, n, other, roots[n], proof)
            assert not verify_consistency(m, n, roots[m], other, proof)
            assert not verify_consistency(m, n, roots[m], roots[n], proof + [other])
            assert not verify_consistency(m, n, roots[m], roots[n], proof[:-1])
            for k in range(len(proof)):
                bad = list(proof)
                bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
                assert not verify_consistency(m, n, roots[m], roots[n], bad)


def test_the_size_is_bound_by_the_root_not_by_the_inclusion_proof():
    # A property of RFC 6962 itself, pinned so nobody relies on the opposite: under ONE
    # root, a path verifies for every claimed size that gives the path the same shape.
    log = MerkleLog()
    log.extend(bytes([i]) for i in range(8))
    leaf, path, root8 = log.leaf(0), log.inclusion_proof(0, 8), log.root(8)
    accepted = [n for n in range(1, 20) if verify_inclusion(0, n, leaf, path, root8)]
    assert accepted == [5, 6, 7, 8]
    # ...which is why a root is only ever trusted together with its size: against the
    # real root of each claimed size, only the true size verifies.
    assert [n for n in range(1, 9) if verify_inclusion(0, n, leaf, path, log.root(n))] == [8]
    # With a wrong size the index is not bound either, and an inner node passes as a leaf.
    two = MerkleLog()
    two.extend([b"a", b"b"])
    assert verify_inclusion(1, 2, two.leaf(1), two.inclusion_proof(1), two.root())
    assert verify_inclusion(2, 3, two.leaf(1), two.inclusion_proof(1), two.root())
    inner = node_hash(log.leaf(0), log.leaf(1))
    assert verify_inclusion(0, 4, inner, path[1:], root8)
    # At the true size, exhaustively: a proof is good for one leaf at one index only, and
    # no inner node of the tree verifies as a leaf under any suffix of any real path.
    big = _big()
    for n in range(1, 34):
        root = big.root(n)
        hashes = [big.leaf(i) for i in range(n)]
        inner, level = [], hashes
        while len(level) > 1:                           # every complete inner node
            level = [node_hash(level[k], level[k + 1]) for k in range(0, len(level) - 1, 2)]
            inner.extend(level)
        for i in range(n):
            path = big.inclusion_proof(i, n)
            assert [j for j in range(n)
                    if verify_inclusion(j, n, hashes[i], path, root)] == [i]
            for cut in range(1, len(path) + 1):
                for node in inner:
                    assert not any(verify_inclusion(j, n, node, path[cut:], root)
                                   for j in range(n))


def _big() -> MerkleLog:
    log = MerkleLog()
    log.extend(bytes([i, i ^ 0x5A]) for i in range(33))
    return log


def test_the_bounds_checks_in_the_verifier_are_load_bearing():
    leaf, other = leaf_hash(b"x"), leaf_hash(b"y")
    assert verify_inclusion(0, 1, leaf, [], leaf)
    assert not verify_inclusion(1, 1, leaf, [], leaf)                 # index >= size
    assert not verify_inclusion(0, 1, leaf, [other], node_hash(other, leaf))   # path too long
    assert not verify_inclusion(0, True, leaf, [], leaf)              # a bool is not a size
    assert not verify_inclusion(False, 1, leaf, [], leaf)
    assert not verify_consistency(True, 1, leaf, leaf, [])
    assert verify_consistency(0, 0, EMPTY_ROOT, EMPTY_ROOT, [])
    assert not verify_consistency(0, 0, other, other, [])             # the empty tree has one root


def test_extend_appends_everything_or_nothing():
    log = _log(3)
    before = log.root()
    with pytest.raises(TypeError, match="bytes"):
        log.extend([b"d", 5, b"e"])
    assert log.size == 3 and log.root() == before
    assert log.extend(iter([b"d", b"e"])) == 5


def test_a_rewritten_history_has_no_consistency_proof():
    honest, forked = MerkleLog(), MerkleLog()
    honest.extend(bytes([i]) for i in range(9))
    forked.extend(bytes([i]) for i in range(5))
    forked.append(b"rewritten")                         # entry 5 differs
    forked.extend(bytes([i]) for i in range(6, 12))
    old = honest.root()
    for m in range(6, 10):                              # every old head that saw entry 5
        for n in range(m, 13):
            for proof in (forked.consistency_proof(m, n), honest.consistency_proof(m, 9)):
                assert not verify_consistency(m, n, honest.root(m), forked.root(n), proof)
    assert verify_consistency(5, 12, honest.root(5), forked.root(12),
                              forked.consistency_proof(5, 12))   # the shared prefix is fine
    assert old == honest.root(9)


def test_leaves_and_nodes_are_domain_separated():
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    two = MerkleLog()
    two.extend([b"a", b"b"])
    one = MerkleLog()
    one.append(a + b)                                   # an entry shaped like an inner node
    assert two.root() == node_hash(a, b) != one.root()
    three, four = MerkleLog(), MerkleLog()
    three.extend([b"a", b"b", b"c"])
    four.extend([b"a", b"b", b"c", b"c"])               # no duplicate-last ambiguity
    assert three.root() != four.root()


def test_verifiers_never_raise_and_the_log_rejects_bad_arguments():
    log = _log()
    root, leaf, path = log.root(), log.leaf(3), log.inclusion_proof(3)
    junk = [None, True, -1, 1 << 64, 1.5, "00" * 32, b"", b"\x00" * 31, bytearray(32), [], {},
            object()]
    for bad in junk:
        assert verify_inclusion(bad, 8, leaf, path, root) is False
        assert verify_inclusion(3, bad, leaf, path, root) is False
        assert verify_inclusion(3, 8, bad, path, root) is False
        assert verify_inclusion(3, 8, leaf, path, bad) is False
        assert verify_consistency(bad, 8, root, root, []) is False
        assert verify_consistency(3, bad, root, root, []) is False
        assert verify_consistency(3, 8, bad, root, path) is False
        assert verify_consistency(3, 8, root, bad, path) is False
        if bad != []:
            assert verify_inclusion(3, 8, leaf, bad, root) is False
            assert verify_inclusion(3, 8, leaf, [bad], root) is False
            assert verify_consistency(3, 8, log.root(3), root, bad) is False
    assert verify_inclusion(3, 8, leaf, [root] * 65, root) is False
    assert verify_inclusion(8, 8, leaf, path, root) is False
    assert verify_consistency(9, 8, root, root, []) is False
    assert verify_consistency(0, 8, EMPTY_ROOT, root, []) is True
    assert verify_consistency(0, 8, root, root, []) is False
    assert verify_consistency(0, 8, EMPTY_ROOT, root, [root]) is False

    with pytest.raises(TypeError, match="bytes"):
        log.append("text")
    with pytest.raises(ValueError, match="32 bytes"):
        log.append_leaf_hash(b"short")
    for bad in (-1, 9, True, None, "1"):
        if bad is not None:
            with pytest.raises(ValueError, match="size must be"):
                log.root(bad)
        with pytest.raises(IndexError, match="out of range"):
            log.inclusion_proof(bad if bad is not None else 8)
    with pytest.raises(ValueError, match="first must satisfy"):
        log.consistency_proof(9, 8)
    assert log.size == 8 and log.root() == ROOTS[8]     # nothing above changed the log


def _walk_only(first: int, second: int, path: list[bytes]) -> tuple[bytes, bytes, int]:
    """The hash walk of the consistency verifier with none of its bounds checks: the two
    roots it would end on, and what is left of ``sn``. Lets a test build inputs whose
    hashes all line up, so that only a bounds check can refuse them."""
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr, sr, sn


def test_the_bounds_checks_in_the_consistency_verifier_are_load_bearing():
    a, b, c, d = (leaf_hash(x) for x in (b"a", b"b", b"c", b"d"))

    # A path that stops early: every hash matches, but the walk has not reached the root
    # (sn != 0). first=1 is a power of two, so the verifier prepends first_root itself.
    fr, sr, sn = _walk_only(1, 3, [a, b])
    assert fr == a and sn != 0
    assert not verify_consistency(1, 3, a, sr, [b])

    # A path that runs on past the root: the hashes match and sn ends at 0 anyway.
    fr, sr, sn = _walk_only(3, 4, [a, b, c, d])
    assert sn == 0
    assert not verify_consistency(3, 4, fr, sr, [a, b, c, d])

    # Sizes the wrong way round: "the 3-entry tree is a prefix of the 1-entry tree".
    fr, sr, sn = _walk_only(3, 1, [a])
    assert sn == 0 and fr == sr == a
    assert not verify_consistency(3, 1, fr, sr, [a])
