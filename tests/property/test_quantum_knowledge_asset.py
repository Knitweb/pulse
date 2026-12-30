"""Proofs for versioned Knowledge Assets: a tracked, revisioned DKG contribution
with quantum artifacts as the first contributor type.

Covers: a content-derived version chain (base + revisions linking predecessors),
offline-verifiable lineage, canonical float-free assertions with recomputable UALs,
fork/gap rejection by the graph, and quantum records entering the chain by their
fabric CID.
"""

import pytest

from knitweb.anchor.knowledge_asset import (
    VersionedKnowledgeGraph,
    base_id,
    genesis,
    quantum_contribution,
    revise,
    verify_chain,
)
from knitweb.anchor.origintrail import DKG_NAMESPACE
from knitweb.core import canonical
from knitweb.quantum import QuantumCircuitRecord, QuantumResultRecord

AUTHOR = "pls1qexampleauthoraddress"


def _circuit(name="bell", qubits=2, depth=2, cid="lcid:bell-v1"):
    return QuantumCircuitRecord(circuit_cid=cid, name=name, qubits=qubits, depth=depth,
                                author=AUTHOR)


@pytest.mark.property
def test_revision_chain_is_versioned_and_offline_verifiable():
    g = VersionedKnowledgeGraph()
    # v1 of a circuit asset, then an optimised v2 (fewer gates -> shallower depth).
    v1, ual1 = quantum_contribution(g, _circuit(cid="lcid:bell-v1", depth=3), AUTHOR, 100)
    v2, ual2 = quantum_contribution(g, _circuit(cid="lcid:bell-v2", depth=2), AUTHOR, 200)

    assert (v1.revision, v2.revision) == (0, 1)
    assert v1.base == v2.base                               # same asset
    assert ual1.endswith("/0") and ual2.endswith("/1")      # version UALs pin revisions
    assert v2.previous_assertion == v1.assertion_id         # v2 supersedes exactly v1
    assert verify_chain([v2, v1]) is True                   # order-independent, valid lineage

    # Base UAL resolves to the head (v2); version UALs pin their own immutable state.
    # Each revision commits the contributing record's own fabric CID, so the two
    # revisions carry distinct content bound to their records.
    assert g.resolve(v1.base_ual)["revision"] == 1
    assert g.resolve(ual1)["contentCid"] == v1.content_cid
    assert g.resolve(ual2)["contentCid"] == v2.content_cid
    assert v1.content_cid != v2.content_cid
    assert [s.revision for s in g.history(v1.base)] == [0, 1]


@pytest.mark.property
def test_assertion_is_canonical_floatfree_and_ual_recomputable():
    v0 = genesis("quantum-circuit", "bell", "lcid:bell-v1", AUTHOR, 100)
    # Canonical CBOR must accept the assertion (it would reject any float) and the
    # assertion id / UAL must be reproducible by a verifier with no graph access.
    assert canonical.cid(v0.to_assertion()) == v0.assertion_id
    assert v0.version_ual == f"{DKG_NAMESPACE}/{v0.base}/0"
    assert v0.base == base_id("quantum-circuit", "bell", AUTHOR)
    canonical.encode(v0.to_assertion())  # raises on a non-canonical value; must not here


@pytest.mark.property
def test_graph_rejects_forks_and_noncontiguous_revisions():
    g = VersionedKnowledgeGraph()
    v0 = genesis("quantum-circuit", "bell", "lcid:bell-v1", AUTHOR, 100)
    g.publish(v0)

    # A second revision-0 for the same asset is a fork -> rejected.
    with pytest.raises(ValueError):
        g.publish(genesis("quantum-circuit", "bell", "lcid:other", AUTHOR, 110))

    # A revision whose predecessor is not the current head -> rejected.
    forged = revise(v0, "lcid:bell-v2", 200)
    object.__setattr__(forged, "previous_assertion", "wrong-assertion-id")
    with pytest.raises(ValueError):
        g.publish(forged)

    # A gap (jumping to revision 2) -> rejected.
    jump = revise(revise(v0, "lcid:bell-v2", 200), "lcid:bell-v3", 300)
    with pytest.raises(ValueError):
        g.publish(jump)

    # The legitimate next revision is accepted and advances the head.
    v1 = revise(v0, "lcid:bell-v2", 200)
    assert g.publish(v1) == v1.version_ual
    assert g.head(v0.base).revision == 1


@pytest.mark.property
def test_quantum_result_contribution_binds_fabric_cid():
    g = VersionedKnowledgeGraph()
    result = QuantumResultRecord(
        result_cid="lres:bell-shots-1",
        circuit_cid="lcid:bell-v1",
        counts={"00": 512, "11": 512},
        backend_cid="lqpu:sim",
        author=AUTHOR,
    )
    state, ual = quantum_contribution(g, result, AUTHOR, 100)
    assert state.kind == "quantum-result"
    assert state.content_cid == result.cid          # lineage bound to the fabric record
    assert g.resolve(ual)["kind"] == "quantum-result"
    # Results of the *same* circuit chain as versions of one asset (subject = circuit_cid).
    result2 = QuantumResultRecord(
        result_cid="lres:bell-shots-2",
        circuit_cid="lcid:bell-v1",
        counts={"00": 500, "11": 524},
        author=AUTHOR,
    )
    state2, _ = quantum_contribution(g, result2, AUTHOR, 200)
    assert state2.base == state.base and state2.revision == 1
    assert verify_chain(g.history(state.base)) is True
