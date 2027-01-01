"""Proofs for the fabric-checkpoint bridge, the read-only knowledge lens, and
thread-safe publishing on the versioned Knowledge-Asset graph."""

import sys
import threading

import pytest

from knitweb.anchor.knowledge_asset import (
    CHECKPOINT_KIND,
    VersionedKnowledgeGraph,
    checkpoint_contribution,
    genesis,
    quantum_contribution,
    revise,
    sign_state,
    verify_chain,
    verify_checkpoint_contribution,
)
from knitweb.anchor.knowledge_lens import build_lens, query_graph
from knitweb.core import crypto
from knitweb.core.pulse import Pulse
from knitweb.fabric.items import checkpoint, web_state_root
from knitweb.fabric.web import Web
from knitweb.quantum import QuantumCircuitRecord


def _key():
    priv, pub = crypto.generate_keypair()
    return priv, crypto.address(pub)


def _checkpoint(web, ts):
    beat = Pulse(interval_s=60, genesis_ts=0).beat(timestamp=ts, state_root=web_state_root(web))
    return checkpoint(web, beat)


@pytest.mark.property
def test_checkpoints_of_one_fabric_form_one_versioned_asset():
    priv, notary = _key()
    g = VersionedKnowledgeGraph()
    web = Web()
    web.weave({"x": 1})
    cp1 = _checkpoint(web, 120)
    web.weave({"y": 2})                      # the fabric grows -> a new state root
    cp2 = _checkpoint(web, 180)
    assert cp1.state_root != cp2.state_root

    s1, ual1 = checkpoint_contribution(g, cp1, priv, 200)
    s2, ual2 = checkpoint_contribution(g, cp2, priv, 260)
    assert (s1.state.revision, s2.state.revision) == (0, 1)
    assert s1.state.base == s2.state.base and s1.state.kind == CHECKPOINT_KIND
    assert s1.state.author == notary
    assert g.resolve(s1.state.base_ual)["contentCid"] == cp2.cid      # head = latest state
    assert g.resolve(ual1)["contentCid"] == cp1.cid
    assert verify_chain(g.history(s1.state.base)) is True

    # Re-anchoring the head checkpoint is idempotent.
    again, ual_again = checkpoint_contribution(g, cp2, priv, 300)
    assert ual_again == ual2 and len(g.history(s1.state.base)) == 2

    # An auditor's offline check binds a state to exactly its checkpoint.
    assert verify_checkpoint_contribution(s1, cp1) is True
    assert verify_checkpoint_contribution(s1, cp2) is False          # cannot be re-pointed
    assert verify_checkpoint_contribution(s2, cp2) is True
    assert verify_checkpoint_contribution("junk", cp1) is False
    # "Authentic" means signed by its own author; binding to a notary/fabric is explicit.
    other_priv, other_notary = _key()
    imposter, _ = checkpoint_contribution(VersionedKnowledgeGraph(), cp1, other_priv, 200)
    assert verify_checkpoint_contribution(imposter, cp1) is True
    assert verify_checkpoint_contribution(imposter, cp1, notary=notary) is False
    assert verify_checkpoint_contribution(s1, cp1, notary=notary) is True
    assert verify_checkpoint_contribution(s1, cp1, notary=notary, subject="fabric") is True
    assert verify_checkpoint_contribution(s1, cp1, subject="other-fabric") is False
    assert verify_checkpoint_contribution(s1, cp1, notary=7) is False
    assert verify_checkpoint_contribution(s1, {"not": "a checkpoint"}) is False

    # A second fabric anchored by the same notary is a separate asset.
    other, _ = checkpoint_contribution(g, cp1, priv, 400, subject="other-fabric")
    assert other.state.base != s1.state.base and other.state.revision == 0

    with pytest.raises(TypeError, match="FabricCheckpoint"):
        checkpoint_contribution(g, cp1.to_record(), priv, 500)


@pytest.mark.property
def test_lens_answers_assets_history_and_verify():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    lens = build_lens(g)
    assert lens("assets") == {"assets": [], "count": 0, "total": 0}

    c1 = QuantumCircuitRecord(circuit_cid="lcid:bell-v1", name="bell", qubits=2, depth=3)
    c2 = QuantumCircuitRecord(circuit_cid="lcid:bell-v2", name="bell", qubits=2, depth=2)
    v1, ual1 = quantum_contribution(g, c1, priv, 100)
    v2, ual2 = quantum_contribution(g, c2, priv, 200)
    web = Web()
    web.weave({"x": 1})
    cp, _ = checkpoint_contribution(g, _checkpoint(web, 120), priv, 300)
    base = v1.state.base

    listed = lens("assets")
    assert listed["count"] == 2
    assert {r["kind"] for r in listed["assets"]} == {"quantum-circuit", CHECKPOINT_KIND}
    only = lens("assets kind=quantum-circuit")
    assert only["count"] == 1 and only["assets"][0] == {
        "base": base, "kind": "quantum-circuit", "subject": "name:bell",
        "author": author, "head_revision": 1, "ual": v1.state.base_ual}
    assert lens(f"assets author={author}")["count"] == 2
    assert lens("assets author=pls1nobody")["count"] == 0
    assert lens(f"assets kind={CHECKPOINT_KIND} author={author}")["count"] == 1

    # `asset`: base id and base UAL name the head; a revision suffix pins that state,
    # on a bare base id exactly as on a UAL.
    for ref in (base, v1.state.base_ual):
        got = lens(f"asset {ref}")
        assert got["state"]["revision"] == 1 and got["revisions"] == 2
        assert got["ual"] == ual2 and got["assertion_id"] == v2.state.assertion_id
    assert lens(f"asset {ual1}")["state"]["contentCid"] == v1.state.content_cid
    assert lens(f"asset {base}/0")["ual"] == ual1
    assert lens(f"asset {base}/1")["ual"] == ual2

    hist = lens(f"history {ual2}")           # any UAL of the asset names the asset
    assert hist["count"] == 2 and [s["state"]["revision"] for s in hist["states"]] == [0, 1]
    assert [s["ual"] for s in hist["states"]] == [ual1, ual2]

    assert lens(f"verify {base}") == {"base": base, "verified": True, "revisions": 2}
    assert lens(f"verify {cp.state.base}")["verified"] is True

    # Answers are copies: editing one does not change the next.
    lens(f"asset {base}")["state"]["contentCid"] = "EVIL"
    assert lens(f"asset {base}")["state"]["contentCid"] == v2.state.content_cid


@pytest.mark.property
def test_lens_never_raises_on_bad_queries():
    priv, _ = _key()
    g = VersionedKnowledgeGraph()
    v, ual = quantum_contribution(
        g, QuantumCircuitRecord(circuit_cid="lcid:a", name="a", qubits=1), priv, 1)
    base = v.state.base
    bu = v.state.base_ual
    # A reference never degrades to "the head": a revision the asset lacks, extra path
    # segments and non-canonical revisions are errors for every query head, whether the
    # asset is named by its bare base id or by a UAL.
    strict = [f"{head} {ref}" for head in ("asset", "history", "verify")
              for ref in (f"{base}/7", f"{bu}/7", f"{base}/junk", f"{base}/0/0",
                          f"{bu}/0/zz", f"{bu}/0/zz/1", f"{base}/00", f"{base}/+0",
                          f"{base}/-1", f"{base}/", f"{bu}/", f"/{base}", f"{base}//0",
                          f"{base}/\u0660", f"{base}/{'9' * 30}")]
    bad = strict + ["", "   ", "nonsense", "asset", "asset a b", "history", "verify",
           "asset unknown-base", f"asset {v.state.base_ual}/7", f"asset {ual}/0",
           "assets kind", "assets kind=", "assets colour=red", "assets =x",
           f"history did:dkg:knitweb/{'9' * 5000}", "asset did:dkg:knitweb/"]
    for q in bad:
        out = query_graph(g, q)
        assert set(out) == {"error"} and isinstance(out["error"], str), q
    for q in (None, 7, b"assets", ["assets"]):
        assert "error" in query_graph(g, q)
    assert "error" in query_graph(None, "assets")
    assert "error" in query_graph(object(), f"asset {base}")
    assert query_graph(g, "ASSETS")["count"] == 1          # head word is case-insensitive
    # An existing revision is accepted by every head, on either spelling.
    for ref in (f"{base}/0", f"{bu}/0"):
        assert query_graph(g, f"asset {ref}")["state"]["revision"] == 0
        assert query_graph(g, f"history {ref}")["count"] == 1
        assert query_graph(g, f"verify {ref}")["verified"] is True


@pytest.mark.property
def test_concurrent_publishers_cannot_fork_an_asset():
    priv, author = _key()
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)              # force aggressive thread switching
    try:
        for _ in range(40):
            g = VersionedKnowledgeGraph()
            v0 = sign_state(priv, genesis("quantum-circuit", "name:race", "c0", author, 1))
            g.publish(v0)
            forks = [sign_state(priv, revise(v0.state, f"fork-{i}", 2)) for i in range(8)]
            accepted, start = [], threading.Barrier(len(forks))

            def attempt(f):
                start.wait()
                try:
                    g.publish(f)
                    accepted.append(f.state.content_cid)
                except ValueError:
                    pass

            threads = [threading.Thread(target=attempt, args=(f,)) for f in forks]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            chain = g.history(v0.state.base)
            assert len(accepted) == 1                         # exactly one fork won
            assert [s.state.revision for s in chain] == [0, 1]
            assert chain[1].state.content_cid == accepted[0]
            assert verify_chain(chain) is True
    finally:
        sys.setswitchinterval(old)


@pytest.mark.property
def test_lens_serves_through_the_gateway_interpret_seam():
    """End to end: the lens plugs into ``App.set_lens`` and ``App.interpret`` answers
    knowledge-graph queries without touching the Web."""
    from knitweb.gateway import App

    priv, _ = _key()
    g = VersionedKnowledgeGraph()
    v, _ = quantum_contribution(
        g, QuantumCircuitRecord(circuit_cid="lcid:bell", name="bell", qubits=2), priv, 1)
    app = App()
    before = app.web.size
    app.set_lens(build_lens(g))

    out = app.interpret("assets kind=quantum-circuit")
    assert out["ok"] is True and out["lens"] is True
    assert out["result"]["count"] == 1 and out["result"]["assets"][0]["base"] == v.state.base
    assert app.interpret(f"verify {v.state.base}")["result"]["verified"] is True
    assert "error" in app.interpret("no-such-query")["result"]     # contained, not raised
    assert app.web.size == before                                  # read-only
