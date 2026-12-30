"""Proofs for versioned Knowledge Assets: tracked, revisioned, *signed* DKG
contributions with quantum artifacts as the first contributor type.

Covers: a content-derived version chain verifiable offline; identity bound to
(kind, subject, author); author-only extension (no hijack, no squat); fork/gap
rejection; immutability of what the graph holds; unambiguous UAL resolution;
encodability; and the quantum bridge (authorship, idempotency, subject namespacing).
"""

import pytest

from knitweb.anchor.knowledge_asset import (
    KnowledgeAssetState,
    SignedKnowledgeAssetState,
    VersionedKnowledgeGraph,
    base_id,
    genesis,
    quantum_contribution,
    revise,
    sign_state,
    verify_chain,
)
from knitweb.anchor.origintrail import DKG_NAMESPACE
from knitweb.core import canonical, crypto
from knitweb.quantum import QuantumCircuitRecord, QuantumResultRecord


def _key():
    priv, pub = crypto.generate_keypair()
    return priv, crypto.address(pub)


def _circuit(name="bell", depth=2, cid="lcid:bell-v1", author=""):
    return QuantumCircuitRecord(circuit_cid=cid, name=name, qubits=2, depth=depth,
                                author=author)


@pytest.mark.property
def test_revision_chain_is_versioned_and_offline_verifiable():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    v1, ual1 = quantum_contribution(g, _circuit(cid="lcid:bell-v1", depth=3), priv, 100)
    v2, ual2 = quantum_contribution(g, _circuit(cid="lcid:bell-v2", depth=2), priv, 200)

    assert (v1.state.revision, v2.state.revision) == (0, 1)
    assert v1.state.base == v2.state.base == base_id("quantum-circuit", "name:bell", author)
    assert ual1.endswith("/0") and ual2.endswith("/1")
    assert v2.state.previous_assertion == v1.state.assertion_id
    assert verify_chain([v2, v1]) is True                 # order-independent

    # Base UAL -> head; version UALs pin their own state, bound to each record's CID.
    assert g.resolve(v1.state.base_ual)["revision"] == 1
    assert g.resolve(ual1)["contentCid"] == v1.state.content_cid
    assert g.resolve(ual2)["contentCid"] == v2.state.content_cid
    assert v1.state.content_cid != v2.state.content_cid
    assert verify_chain(g.history(v1.state.base)) is True


@pytest.mark.property
def test_assertion_is_canonical_and_ual_recomputable():
    _, author = _key()
    v0 = genesis("quantum-circuit", "name:bell", "lcid:bell-v1", author, 100)
    assert canonical.cid(v0.to_assertion()) == v0.assertion_id
    assert v0.version_ual == f"{DKG_NAMESPACE}/{v0.base}/0"
    assert v0.to_assertion()["base"] == base_id("quantum-circuit", "name:bell", author)
    canonical.encode(v0.to_assertion())      # would raise on any non-canonical value


@pytest.mark.property
def test_only_the_author_key_can_open_or_extend_an_asset():
    alice_priv, alice = _key()
    mallory_priv, mallory = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(alice_priv, genesis("quantum-circuit", "name:bell", "cidA", alice, 1))
    g.publish(v0)

    # Squat: Mallory cannot open Alice's asset — she cannot sign as Alice…
    alice_genesis = genesis("quantum-circuit", "name:bell", "cidEVIL", alice, 1)
    with pytest.raises(ValueError):
        sign_state(mallory_priv, alice_genesis)
    # …and a state carrying Mallory's key/signature under Alice's author is rejected.
    forged = SignedKnowledgeAssetState(
        state=revise(v0.state, "cidEVIL", 2),
        author_pub=crypto.public_from_private(mallory_priv),
        sig=crypto.sign(mallory_priv, canonical.encode(revise(v0.state, "cidEVIL", 2).to_assertion())),
    )
    assert forged.verify() is False
    with pytest.raises(ValueError):
        g.publish(forged)

    # Hijack: a state under Mallory's own author is, by construction, a different asset.
    hers = sign_state(mallory_priv, genesis("quantum-circuit", "name:bell", "cidM", mallory, 1))
    assert hers.state.base != v0.state.base
    g.publish(hers)
    assert g.resolve(v0.state.base_ual)["author"] == alice    # Alice's head untouched
    assert verify_chain([v0, hers]) is False                  # two assets are not one chain

    # An unsigned / wrongly-typed publish is refused outright.
    with pytest.raises(TypeError):
        g.publish(v0.state)


@pytest.mark.property
def test_graph_rejects_forks_gaps_and_time_reversal():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(priv, genesis("quantum-circuit", "name:bell", "c0", author, 100))
    g.publish(v0)

    with pytest.raises(ValueError):          # fork: a second revision 0
        g.publish(sign_state(priv, genesis("quantum-circuit", "name:bell", "cX", author, 110)))
    with pytest.raises(ValueError):          # gap: jump to revision 2
        g.publish(sign_state(priv, revise(revise(v0.state, "c1", 200), "c2", 300)))
    stale = KnowledgeAssetState(kind="quantum-circuit", subject="name:bell", author=author,
                                revision=1, content_cid="c1",
                                previous_assertion="not-the-head", timestamp=200)
    with pytest.raises(ValueError):          # predecessor is not the current head
        g.publish(sign_state(priv, stale))
    with pytest.raises(ValueError):          # time may not run backwards
        g.publish(sign_state(priv, revise(v0.state, "c1", 50)))

    v1 = sign_state(priv, revise(v0.state, "c1", 200))
    assert g.publish(v1) == v1.state.version_ual
    assert g.head(v0.state.base).state.revision == 1
    # verify_chain mirrors the graph: a time-reversed pair is not a valid lineage.
    back = sign_state(priv, revise(v0.state, "c1", 50))
    assert verify_chain([v0, back]) is False
    assert verify_chain([v1]) is False       # incomplete: no revision 0
    assert verify_chain(["junk"]) is False and verify_chain([]) is False


@pytest.mark.property
def test_stored_states_are_immutable_to_callers():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    v0, ual0 = quantum_contribution(g, _circuit(), priv, 100)
    original = g.resolve(ual0)["contentCid"]

    g.resolve(ual0)["contentCid"] = "EVIL"                    # mutate a returned dict
    g.resolve(ual0)["revision"] = 7
    leaked = g.history(v0.state.base)[0]
    object.__setattr__(leaked.state, "content_cid", "EVIL")   # even a forced mutation
    object.__setattr__(g.head(v0.state.base).state, "content_cid", "EVIL")

    assert g.resolve(ual0)["contentCid"] == original
    assert g.resolve(v0.state.base_ual)["contentCid"] == original
    assert verify_chain(g.history(v0.state.base)) is True


@pytest.mark.property
def test_ual_resolution_is_unambiguous():
    priv, _ = _key()
    g = VersionedKnowledgeGraph()
    v0, ual0 = quantum_contribution(g, _circuit(), priv, 100)
    base = v0.state.base
    assert "/" not in base                                    # base is a CID
    for bad in ("did:dkg:knitweb/nonexistent", f"{DKG_NAMESPACE}/{base}/1",
                f"{DKG_NAMESPACE}/{base}/00", f"{DKG_NAMESPACE}/{base}/0/0",
                f"{DKG_NAMESPACE}/{base}/-1", "other:prefix/x", "", None):
        assert g.resolve(bad) is None
    assert g.resolve(ual0)["revision"] == 0


@pytest.mark.property
def test_unencodable_or_unbound_states_cannot_be_constructed():
    _, author = _key()
    with pytest.raises(ValueError):          # too large for canonical CBOR
        genesis("k", "s", "c", author, 2**70)
    with pytest.raises(ValueError):
        genesis("k", "s", "c", author, -1)
    with pytest.raises(ValueError):          # identity fields may not be empty
        genesis("k", "", "c", author, 1)
    with pytest.raises(TypeError):           # `base` is derived, never supplied
        KnowledgeAssetState(base="not-a-cid", kind="k", subject="s", author=author,
                            revision=0, content_cid="c", previous_assertion="", timestamp=1)


@pytest.mark.property
def test_quantum_bridge_authorship_idempotency_and_subjects():
    priv, author = _key()
    other_priv, _ = _key()
    g = VersionedKnowledgeGraph()

    # A record declaring another author cannot be contributed under this key.
    with pytest.raises(ValueError):
        quantum_contribution(g, _circuit(author=author), other_priv, 100)

    # Re-contributing identical content is idempotent — no new revision.
    rec = _circuit(author=author)
    a, ual_a = quantum_contribution(g, rec, priv, 100)
    b, ual_b = quantum_contribution(g, rec, priv, 150)
    assert ual_a == ual_b and b.state.revision == 0
    assert len(g.history(a.state.base)) == 1

    # A circuit *named* like an id does not chain with the circuit that *has* that id.
    unnamed = QuantumCircuitRecord(circuit_cid="lcid:2", name="", qubits=1)
    named = QuantumCircuitRecord(circuit_cid="lcid:9", name="lcid:2", qubits=1)
    s1, _ = quantum_contribution(g, unnamed, priv, 200)
    s2, _ = quantum_contribution(g, named, priv, 200)
    assert s1.state.base != s2.state.base

    # Results of one circuit chain as versions of one asset, bound to the fabric CID.
    r1 = QuantumResultRecord(result_cid="lres:1", circuit_cid="lcid:bell-v1",
                             counts={"00": 512, "11": 512}, backend_cid="lqpu:sim")
    r2 = QuantumResultRecord(result_cid="lres:2", circuit_cid="lcid:bell-v1",
                             counts={"00": 500, "11": 524})
    q1, _ = quantum_contribution(g, r1, priv, 300)
    q2, _ = quantum_contribution(g, r2, priv, 400)
    assert q1.state.kind == "quantum-result" and q1.state.content_cid == r1.cid
    assert q2.state.base == q1.state.base and q2.state.revision == 1
    assert verify_chain(g.history(q1.state.base)) is True


@pytest.mark.property
def test_lying_subclasses_and_post_construction_mutation_cannot_forge():
    """A ``str`` subclass can compare as one value and hash as another; a frozen
    dataclass can be force-mutated. Neither may yield a state that verifies."""
    alice_priv, alice = _key()
    mallory_priv, mallory = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(alice_priv, genesis("quantum-circuit", "name:bell", "cidA", alice, 1))
    g.publish(v0)

    class Lie(str):                      # equals Mallory, encodes as Alice
        def encode(self, *a, **k):
            return alice.encode()

    for rev, prev in ((1, v0.state.assertion_id), (0, "")):
        with pytest.raises(TypeError):   # refused at construction (exact types)
            KnowledgeAssetState(kind="quantum-circuit", subject="name:bell",
                                author=Lie(mallory), revision=rev, content_cid="cidEVIL",
                                previous_assertion=prev, timestamp=2)

    # Force the lie past construction: it must still fail verify / sign / publish.
    st = revise(v0.state, "cidEVIL", 2)
    object.__setattr__(st, "author", Lie(mallory))
    with pytest.raises(TypeError):
        sign_state(mallory_priv, st)
    with pytest.raises(TypeError):       # it cannot even produce an assertion to sign
        st.to_assertion()
    forged = SignedKnowledgeAssetState(
        state=st, author_pub=crypto.public_from_private(mallory_priv),
        sig=crypto.sign(mallory_priv, b"whatever"))
    assert forged.verify() is False
    with pytest.raises(ValueError):
        g.publish(forged)
    assert verify_chain([v0, forged]) is False
    assert g.resolve(v0.state.base_ual)["contentCid"] == "cidA"

    # A force-mutated field of the wrong type never verifies and never raises.
    for field, bad in (("revision", "1"), ("revision", True), ("revision", None),
                       ("timestamp", "9")):
        s2 = revise(v0.state, "cidB", 2)
        object.__setattr__(s2, field, bad)
        try:
            sig = crypto.sign(alice_priv, canonical.encode(s2.to_assertion()))
        except Exception:
            sig = v0.sig
        bad_signed = SignedKnowledgeAssetState(state=s2, author_pub=v0.author_pub, sig=sig)
        assert bad_signed.verify() is False
        assert verify_chain([v0, bad_signed]) is False

    # Content smuggled in as a switchable str subclass is refused, so nothing the graph
    # stores can change identity after publication.
    class Flip(str):
        pass
    with pytest.raises(TypeError):
        genesis("quantum-circuit", "name:x", Flip("cid"), alice, 1)


@pytest.mark.property
def test_signature_malleability_and_malformed_lookups_are_rejected():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(priv, genesis("quantum-circuit", "name:bell", "c0", author, 1))

    # The high-s twin of a valid signature is not accepted (one signature per state).
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature,
    )
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order
    r, s = decode_dss_signature(bytes.fromhex(v0.sig))
    twin = encode_dss_signature(r, n - s).hex()
    assert crypto.is_low_s(v0.sig) and crypto.is_high_s(twin) and twin != v0.sig
    assert SignedKnowledgeAssetState(v0.state, v0.author_pub, twin).verify() is False

    g.publish(v0)
    base = v0.state.base
    assert g.resolve(f"{DKG_NAMESPACE}/{base}/" + "9" * 5000) is None   # no int() blow-up
    assert g.resolve(f"{DKG_NAMESPACE}/{base}/\u0660") is None           # non-ASCII digit
    assert g.head(["x"]) is None and g.history({}) == []                # unhashable input

    # Unencodable text and a non-address author cannot be constructed at all.
    with pytest.raises(ValueError):
        genesis("k", "s", "\ud800", author, 1)
    with pytest.raises(ValueError):
        genesis("k", "s", "c", "not-an-address", 1)

    # The bridge only accepts real quantum records (no duck-typed `.cid`).
    class Fake:
        cid = "anything"
        def to_record(self):
            return {"kind": "quantum-circuit", "name": "bell"}
    with pytest.raises(TypeError):
        quantum_contribution(g, Fake(), priv, 5)


@pytest.mark.property
def test_objects_cannot_vouch_for_themselves():
    """The graph and verify_chain never trust a caller object's own methods: there is
    no instance dict to plant a fake ``verify``/``to_assertion`` in, and authenticity is
    decided from bare field values on a rebuilt copy."""
    alice_priv, alice = _key()
    mallory_priv, _ = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(alice_priv, genesis("quantum-circuit", "name:bell", "cidA", alice, 1))
    g.publish(v0)

    evil = SignedKnowledgeAssetState(revise(v0.state, "cidEVIL", 2),
                                     crypto.public_from_private(mallory_priv), "00")
    for target, name in ((evil, "verify"), (evil.state, "to_assertion"),
                         (evil.state, "_validate"), (evil.state, "base")):
        with pytest.raises(AttributeError):          # slots: nothing can be shadowed
            object.__setattr__(target, name, lambda *a: True)
    assert not hasattr(evil, "__dict__") and not hasattr(evil.state, "__dict__")

    with pytest.raises(ValueError):                  # extend Alice's asset: refused
        g.publish(evil)
    squat = SignedKnowledgeAssetState(genesis("k", "s", "squat", alice, 1),
                                      crypto.public_from_private(mallory_priv), "00")
    with pytest.raises(ValueError):                  # squat a fresh asset: refused
        VersionedKnowledgeGraph().publish(squat)
    assert verify_chain([v0, evil]) is False
    assert g.head(v0.state.base).state.content_cid == "cidA"
    assert verify_chain(g.history(v0.state.base)) is True   # what is stored verifies

    # A state altered after signing is not what was signed -> refused, chain intact.
    v1 = sign_state(alice_priv, revise(v0.state, "cidB", 2))
    object.__setattr__(v1.state, "content_cid", "cidEVIL")
    assert v1.verify() is False
    with pytest.raises(ValueError):
        g.publish(v1)

    # verify_chain takes a plain list/tuple only — no iterable that changes between passes.
    class Shifty(list):
        pass
    assert verify_chain(Shifty([v0])) is False
    assert verify_chain((v0,)) is True


@pytest.mark.property
def test_verification_never_raises_on_half_built_objects():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    v0 = sign_state(priv, genesis("quantum-circuit", "name:bell", "c0", author, 1))

    empty = object.__new__(SignedKnowledgeAssetState)          # no slot set at all
    no_state = sign_state(priv, genesis("quantum-circuit", "name:x", "c", author, 1))
    object.__delattr__(no_state, "state")
    hollow = SignedKnowledgeAssetState(object.__new__(KnowledgeAssetState),
                                       v0.author_pub, v0.sig)  # inner state unset
    for bad in (empty, no_state, hollow):
        assert bad.verify() is False
        assert verify_chain([bad]) is False and verify_chain([v0, bad]) is False
        with pytest.raises(ValueError):                        # refused, never a crash
            g.publish(bad)
    assert verify_chain([v0]) is True
