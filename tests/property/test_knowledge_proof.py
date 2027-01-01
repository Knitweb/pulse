"""Light proofs over a versioned Knowledge Asset: one signed head, O(log n) proofs."""

from __future__ import annotations

import dataclasses

import pytest

from knitweb.anchor.knowledge_asset import genesis, revise, sign_state
from knitweb.anchor.knowledge_proof import (SignedAssetHead, check_head_conflict,
                                            prove_extension, prove_revision, sign_head,
                                            verify_extension, verify_head, verify_revision)
from knitweb.anchor import knowledge_proof
from knitweb.core import canonical, crypto


def _key():
    priv, pub = crypto.generate_keypair()
    return priv, crypto.address(pub)


def _chain(priv, author, n, subject="name:bell", tag="c"):
    st = genesis("quantum-circuit", subject, f"{tag}0", author, 100)
    out = [sign_state(priv, st)]
    for i in range(1, n):
        st = revise(st, f"{tag}{i}", 100 + i)
        out.append(sign_state(priv, st))
    return out


def test_one_signed_head_proves_every_revision_with_log_n_hashes():
    priv, author = _key()
    chain = _chain(priv, author, 37)
    head = sign_head(priv, chain)
    assert verify_head(head) and head.size == 37
    assert head.base == chain[0].state.base
    for k, signed in enumerate(chain):
        proof = prove_revision(chain, k)
        assert len(proof) <= 6                              # ceil(log2(37))
        assert verify_revision(head, signed.state, proof)
    # The head signs its size, so a proof cannot be replayed under a different one:
    # changing the size breaks the signature, whatever the path's shape allows.
    for n in range(1, 64):
        if n != head.size:
            assert not verify_revision(dataclasses.replace(head, size=n), chain[0].state,
                                       prove_revision(chain, 0))
    # Proofs against an older head stay valid for the revisions it covered.
    old = sign_head(priv, chain[:20])
    assert verify_revision(old, chain[7].state, prove_revision(chain, 7, 20))
    assert not verify_revision(old, chain[25].state, prove_revision(chain, 25))


def test_the_order_a_history_arrives_in_never_changes_the_head():
    # A history read back from a store or a peer need not be sorted, and verify_chain
    # accepts any order. One honest history must still have exactly one root — otherwise
    # an honest author would sign evidence of their own "equivocation".
    import random
    priv, author = _key()
    chain = _chain(priv, author, 13)
    head = sign_head(priv, chain)
    rng = random.Random(493)
    for _ in range(25):
        shuffled = chain[:]
        rng.shuffle(shuffled)
        again = sign_head(priv, shuffled)
        assert (again.root, again.size) == (head.root, head.size)
        assert not check_head_conflict(head, again)
        assert prove_revision(shuffled, 4) == prove_revision(chain, 4)
        assert prove_extension(shuffled, 5) == prove_extension(chain, 5)
        assert verify_revision(again, chain[4].state, prove_revision(shuffled, 4))
    assert sign_head(priv, tuple(reversed(chain))).root == head.root
    assert verify_extension(sign_head(priv, chain[:5]), sign_head(priv, chain[::-1]),
                            prove_extension(chain[::-1], 5))


def test_a_head_is_namespaced_and_its_root_has_one_spelling():
    priv, author = _key()
    chain = _chain(priv, author, 5)
    head = sign_head(priv, chain)
    pub = head.author_pub

    def signed(message: bytes, **fields) -> SignedAssetHead:
        sig = crypto.canonical_signature(crypto.sign(priv, message))
        return dataclasses.replace(head, sig=sig, **fields)

    body = {"kind": head.kind, "subject": head.subject, "author": pub,
            "size": head.size, "root": head.root}
    # The author's signature over the same fields WITHOUT the namespace is not a head,
    # so nothing else the author signs can be replayed as one.
    assert not verify_head(signed(canonical.encode(body)))
    assert verify_head(signed(canonical.encode({"ns": knowledge_proof.NAMESPACE, **body})))
    # A state's signature is not a head signature, and the reverse.
    assert not verify_head(dataclasses.replace(head, sig=chain[-1].sig))
    # Even a root the author really signed in upper case is refused: one spelling only.
    upper = head.root.upper()
    assert upper != head.root
    msg = canonical.encode({"ns": knowledge_proof.NAMESPACE, **body, "root": upper})
    assert not verify_head(signed(msg, root=upper))


def test_a_proof_is_good_for_exactly_one_state_of_one_asset():
    priv, author = _key()
    chain = _chain(priv, author, 9)
    head = sign_head(priv, chain)
    proof = prove_revision(chain, 4)
    state = chain[4].state

    assert not verify_revision(head, chain[5].state, proof)            # another revision
    forged = dataclasses.replace(state, content_cid="evil")
    assert not verify_revision(head, forged, proof)                    # other content
    assert not verify_revision(head, state, proof[:-1])
    assert not verify_revision(head, state, proof + [proof[0]])
    assert not verify_revision(head, state, [p.upper() for p in proof])

    # Same author, different subject: a different asset, so the head does not cover it.
    other = _chain(priv, author, 9, subject="name:ghz")
    assert not verify_revision(head, other[4].state, prove_revision(other, 4))
    # Another author's look-alike asset with the same subject.
    priv2, author2 = _key()
    theirs = _chain(priv2, author2, 9)
    assert not verify_revision(head, theirs[4].state, prove_revision(theirs, 4))
    assert not verify_revision(sign_head(priv2, theirs), state, proof)


def test_a_head_cannot_be_forged_or_signed_for_someone_elses_asset():
    priv, author = _key()
    priv2, _ = _key()
    chain = _chain(priv, author, 5)
    head = sign_head(priv, chain)

    with pytest.raises(ValueError, match="does not match the asset's author"):
        sign_head(priv2, chain)
    with pytest.raises(ValueError, match="not a verified"):
        sign_head(priv, [])
    with pytest.raises(ValueError, match="not a verified"):
        sign_head(priv, [chain[0], chain[2]])                # a gap is not a chain

    for field, value in (("size", 6), ("root", "00" * 32), ("subject", "name:ghz"),
                         ("kind", "quantum-result"),
                         ("author_pub", crypto.public_from_private(priv2))):
        assert not verify_head(dataclasses.replace(head, **{field: value}))
    # The high-s twin of the signature is a second encoding of the same head: rejected.
    twin = _high_s(head.sig)
    assert not verify_head(dataclasses.replace(head, sig=twin))

    junk = [None, 0, "head", b"", [], {}, chain[0], object()]
    for bad in junk:
        assert verify_head(bad) is False
        assert verify_revision(bad, chain[0].state, []) is False
        assert verify_revision(head, bad, []) is False
        assert verify_extension(bad, head, []) is False
        assert verify_extension(head, bad, []) is False
        assert check_head_conflict(bad, head) is False
        if bad != []:
            assert verify_revision(head, chain[0].state, bad) is False
            assert verify_revision(head, chain[0].state, [bad]) is False
            assert verify_extension(head, head, bad) is False
    for size in (0, -1, True, 1 << 64, "5", 5.0):
        assert verify_head(dataclasses.replace(head, size=size)) is False
    blank = object.__new__(SignedAssetHead)                  # unset slots
    assert verify_head(blank) is False


def _high_s(sig_hex: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                                 encode_dss_signature)
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    r, s = decode_dss_signature(bytes.fromhex(sig_hex))
    return encode_dss_signature(r, n - s).hex()


def test_a_follower_checks_growth_from_two_heads_and_no_states():
    priv, author = _key()
    chain = _chain(priv, author, 50)
    heads = {n: sign_head(priv, chain[:n]) for n in (1, 2, 17, 32, 33, 50)}
    sizes = sorted(heads)
    for i, m in enumerate(sizes):
        for n in sizes[i:]:
            proof = prove_extension(chain, m, n)
            assert len(proof) <= 7
            assert verify_extension(heads[m], heads[n], proof)
            if m != n:
                assert not verify_extension(heads[n], heads[m], proof)     # not backwards
                assert not verify_extension(heads[m], heads[n], proof[:-1])


def test_a_rewritten_history_cannot_be_passed_off_as_growth_and_is_provable():
    priv, author = _key()
    honest = _chain(priv, author, 12)
    # The author rewrites revision 5 onward: same asset, a second history.
    st = honest[4].state
    forked = honest[:5]
    for i in range(5, 14):
        st = revise(st, f"rewritten{i}", 100 + i)
        forked.append(sign_state(priv, st))

    seen = sign_head(priv, honest[:9])               # what a follower holds
    later = sign_head(priv, forked)                  # what the author now serves
    for proof in (prove_extension(forked, 9), prove_extension(honest, 9), []):
        assert not verify_extension(seen, later, proof)
    # A follower at the shared prefix sees nothing wrong — and rightly so.
    assert verify_extension(sign_head(priv, honest[:5]), later, prove_extension(forked, 5))

    # Two heads at the same size with different roots are the evidence itself.
    a, b = sign_head(priv, honest[:9]), sign_head(priv, forked[:9])
    assert check_head_conflict(a, b) and check_head_conflict(b, a)
    assert not check_head_conflict(a, a)
    assert not check_head_conflict(a, sign_head(priv, honest[:10]))       # honest growth
    other = _chain(priv, author, 9, subject="name:ghz")
    assert not check_head_conflict(a, sign_head(priv, other))             # another asset
    priv2, author2 = _key()
    assert not check_head_conflict(a, sign_head(priv2, _chain(priv2, author2, 9)))


def test_a_root_reused_across_an_authors_assets_proves_nothing():
    # A malicious author hand-signs a head for asset Y that carries asset X's root. Every
    # hash in X's proofs then matches — only the explicit same-asset checks refuse.
    priv, author = _key()
    x_chain = _chain(priv, author, 9, subject="name:x")
    x_head = sign_head(priv, x_chain)
    pub = x_head.author_pub

    def y_head_with(root: str, size: int) -> SignedAssetHead:
        msg = canonical.encode({"ns": knowledge_proof.NAMESPACE, "kind": x_head.kind,
                                "subject": "name:y", "author": pub, "size": size,
                                "root": root})
        sig = crypto.canonical_signature(crypto.sign(priv, msg))
        return SignedAssetHead(x_head.kind, "name:y", pub, size, root, sig)

    y_head = y_head_with(x_head.root, 9)
    assert verify_head(y_head) and y_head.base != x_head.base
    proof = prove_revision(x_chain, 4)
    assert verify_revision(x_head, x_chain[4].state, proof)
    assert not verify_revision(y_head, x_chain[4].state, proof)        # X's state is not in Y

    x5 = sign_head(priv, x_chain[:5])
    growth = prove_extension(x_chain, 5)
    assert verify_extension(x5, x_head, growth)
    assert not verify_extension(x5, y_head, growth)                    # Y does not extend X
    assert not verify_extension(y_head_with(x5.root, 5), x_head, growth)
    assert not check_head_conflict(x_head, y_head_with("11" * 32, 9))  # different assets
