"""Light-client finality proofs (#453, part of #400): export from the gadget, verify without it.

A proof says "this record or feed head is final as of epoch E". The tests check that an honest
proof verifies, that every field the verdict depends on is bound (each tampering has its own
reason code), that freshness is enforced, and that the verifier never raises.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.checkpoint import Checkpoint, CheckpointWitness, FinalityGadget, sign_vote
from knitweb.fabric.feed import Feed
from knitweb.fabric.finality_proof import (
    REASONS,
    ProofError,
    StateTree,
    export_proof,
    head_record,
    proof_size,
    set_id,
    verify_proof,
)
from knitweb.ledger.finality import FinalityPolicy
from knitweb.ledger.knit import MAINNET

GENESIS = Checkpoint(0, None, "state-0")


def _priv(tag: str) -> str:
    return hashlib.sha256(f"finality-proof-test:{tag}".encode()).hexdigest()


class Web:
    """A witness set that finalises one checkpoint per epoch; each state holds records and heads."""

    def __init__(self, n: int = 4, quorum=None, network: int = MAINNET, records: int = 5):
        self.witnesses = [CheckpointWitness(_priv(f"w{i}"), network) for i in range(n)]
        self.gadget = FinalityGadget(GENESIS, [w.pub for w in self.witnesses], quorum,
                                     network=network)
        self.policy = FinalityPolicy(frozenset(w.pub for w in self.witnesses), quorum)
        self.trusted = self.policy.set_id(network)
        self.network = network
        self.records = records
        self.feed = Feed(_priv("feed"))
        self.chain = [GENESIS]
        self.trees: dict[str, StateTree] = {}

    def epoch(self, witnesses=None, voters=None) -> Checkpoint:
        e = self.chain[-1].epoch + 1
        head = self.feed.append({"kind": "reading", "epoch": e})
        tree = StateTree(records=[{"kind": "note", "epoch": e, "i": i} for i in range(self.records)],
                         heads=[head])
        cp = self.chain[-1].child(tree.cid, witnesses)
        self.gadget.add_checkpoint(cp)
        for w in (self.witnesses if voters is None else voters):
            self.gadget.add_vote(w.vote(self.gadget.source_for(cp), cp))
        self.chain.append(cp)
        self.trees[cp.cid] = tree
        return cp

    def run(self, epochs: int) -> "Web":
        for _ in range(epochs):
            self.epoch()
        return self

    def proof(self, cp: Checkpoint, item=None) -> dict:
        tree = self.trees[cp.cid]
        return export_proof(self.gadget, cp, tree, tree.items[0] if item is None else item)

    def verify(self, proof, **kw):
        kw.setdefault("trusted_set", self.trusted)
        kw.setdefault("network", self.network)
        return verify_proof(proof, **kw)


@pytest.fixture(scope="module")
def web() -> Web:
    return Web().run(4)   # epochs 1..3 are finalised, epoch 4 is justified


# -- honest proofs ---------------------------------------------------------------------------


def test_set_id_is_the_witness_set_id_of_the_web(web):
    assert set_id(MAINNET, [w.pub for w in web.witnesses], web.policy.required) == web.trusted


def test_a_record_and_a_feed_head_are_final_as_of_their_epoch(web):
    cp = web.chain[2]
    tree = web.trees[cp.cid]
    head = next(item for item in tree.items if "feed" in item)
    note = next(item for item in tree.items if item.get("kind") == "note")
    for item, kind in ((head, "feed-head"), (note, "record")):
        result = web.verify(web.proof(cp, item))
        assert result.ok and result.reason == "ok"
        assert (result.epoch, result.cid, result.kind) == (2, canonical.cid(item), kind)


def test_the_head_in_a_final_state_is_the_feeds_head_at_that_epoch(web):
    cp = web.chain[3]
    head = next(item for item in web.trees[cp.cid].items if "feed" in item)
    assert head["length"] == 3 and head["feed"] == web.feed.head().feed


def test_a_proof_survives_json_and_carries_exactly_a_quorum_of_votes(web):
    proof = web.proof(web.chain[1])
    assert json.loads(json.dumps(proof)) == proof
    assert len(proof["votes"]) == web.policy.required
    assert web.verify(json.loads(json.dumps(proof))).ok
    assert proof_size(proof) == len(canonical.encode(proof))


def test_every_index_of_every_tree_size_verifies(web):
    for size in range(1, 12):
        w = Web(records=size).run(2)
        cp = w.chain[1]
        for item in w.trees[cp.cid].items:
            assert w.verify(w.proof(cp, item)).ok, (size, item)


# -- freshness -------------------------------------------------------------------------------


def test_a_stale_proof_is_refused_under_a_freshness_requirement(web):
    old = web.proof(web.chain[1])
    new = web.proof(web.chain[3])
    assert web.verify(old, min_epoch=1).ok
    assert web.verify(old, min_epoch=2).reason == "stale"
    assert web.verify(new, min_epoch=3).ok
    assert web.verify(new, min_epoch=4).reason == "stale"


# -- export refuses what it cannot prove -----------------------------------------------------


def test_export_needs_a_finalised_checkpoint_its_state_and_the_item(web):
    with pytest.raises(ProofError):
        web.proof(web.chain[4])                     # justified, not finalised
    with pytest.raises(ProofError):
        export_proof(web.gadget, web.chain[2], web.trees[web.chain[1].cid],
                     web.trees[web.chain[1].cid].items[0])
    with pytest.raises(ProofError):
        web.proof(web.chain[2], {"kind": "note", "epoch": 99})


def test_export_refuses_a_quorum_at_or_below_two_thirds():
    w = Web(n=4, quorum=2).run(3)
    assert w.chain[1].cid in w.gadget.finalised
    with pytest.raises(ProofError, match="2/3"):
        w.proof(w.chain[1])


def test_export_refuses_a_checkpoint_that_changes_the_witness_set():
    w = Web().run(1)
    keys = sorted(x.pub for x in w.witnesses)
    w.epoch(witnesses=keys[:3] + [crypto.public_from_private(_priv("new"))])
    w.run(2)
    assert w.chain[2].cid in w.gadget.finalised
    with pytest.raises(ProofError, match="witness set"):
        w.proof(w.chain[2])
    # After the change the client re-pins: the next proof is under the declared set.
    new = FinalityPolicy(frozenset(w.chain[2].witnesses)).set_id(MAINNET)
    later = w.proof(w.chain[3])
    assert w.verify(later).reason == "untrusted-set"
    assert w.verify(later, trusted_set=new).ok


def test_a_state_holds_one_head_per_feed():
    feed = Feed(_priv("one"))
    first, second = feed.append({"n": 1}), feed.append({"n": 2})
    with pytest.raises(ProofError):
        StateTree(heads=[first, second])
    assert len(StateTree(heads=[second])) == 1


# -- every field is bound --------------------------------------------------------------------


def _resign_child(web: Web, proof: dict, child: Checkpoint) -> dict:
    """Votes for another child, signed by the real witnesses (a proof that is otherwise valid)."""
    cp = Checkpoint.from_record(proof["checkpoint"])
    by_pub = {w.pub: w for w in web.witnesses}
    proof["child"] = child.to_record()
    proof["votes"] = [[pub, sign_vote(by_pub[pub].priv, cp, child, web.network).sig]
                      for pub, _ in proof["votes"]]
    return proof


TAMPER = {
    "malformed": lambda p, w: p.pop("path"),
    "wrong-network": lambda p, w: p.update(network=7),
    "untrusted-set": lambda p, w: p.update(witnesses=p["witnesses"][:3], quorum=3),
    "set-change": lambda p, w: p["child"].update(witnesses=p["witnesses"]),
    "not-a-child": lambda p, w: p["child"].update(epoch=p["child"]["epoch"] + 1),
    "state-mismatch": lambda p, w: p["state"].update(length=p["state"]["length"] + 1),
    "not-a-record": lambda p, w: p.update(item=[p["item"]]),
    "bad-path": lambda p, w: p["path"].__setitem__(0, "00" * 32),
    "bad-feed-head": None,   # below
    "bad-vote": lambda p, w: p["votes"].reverse(),
    "too-few-votes": lambda p, w: p["votes"].pop(),
    "bad-signature": lambda p, w: p["votes"][0].__setitem__(1, p["votes"][1][1]),
}


@pytest.mark.parametrize("reason", sorted(k for k, v in TAMPER.items() if v))
def test_each_tampering_is_refused_with_its_reason(web, reason):
    proof = copy.deepcopy(web.proof(web.chain[2]))
    TAMPER[reason](proof, web)
    assert web.verify(proof).reason == reason


def test_a_forged_feed_head_is_refused_even_with_a_valid_path():
    w = Web(records=2)
    other = Feed(_priv("other"))
    good = other.append({"x": 1})
    forged = dict(head_record(good), root="11" * 32)   # a head the author never signed
    tree = StateTree(records=[forged, {"kind": "note"}])
    cp = w.chain[-1].child(tree.cid)
    w.gadget.add_checkpoint(cp)
    for x in w.witnesses:
        w.gadget.add_vote(x.vote(w.gadget.source_for(cp), cp))
    w.chain.append(cp)
    w.trees[cp.cid] = tree
    w.epoch()
    assert w.verify(w.proof(cp, forged)).reason == "bad-feed-head"
    assert w.verify(w.proof(cp, {"kind": "note"})).ok


def test_the_votes_bind_the_checkpoint_not_one_particular_child(web):
    proof = copy.deepcopy(web.proof(web.chain[2]))
    fork = Checkpoint.from_record(proof["checkpoint"]).child("a-fork")
    assert web.verify(_resign_child(web, proof, fork)).ok   # any direct child finalises it
    proof["checkpoint"]["state"] = "another-state"         # the child names its parent's CID
    assert web.verify(proof).reason == "not-a-child"


def test_a_verifier_refuses_a_quorum_at_or_below_two_thirds(web):
    proof = dict(web.proof(web.chain[2]), quorum=2)
    weak = set_id(MAINNET, proof["witnesses"], 2)
    assert web.verify(proof, trusted_set=weak).reason == "weak-quorum"


def test_the_duplicate_last_leaf_cannot_claim_its_phantom_twin_position():
    w = Web(records=2).run(2)            # 3 leaves: index 2 pairs with itself
    cp = w.chain[1]
    items = w.trees[cp.cid].items
    proof = w.proof(cp, items[2])
    assert proof["index"] == 2 and w.verify(proof).ok
    forged = dict(proof, index=3)
    assert w.verify(forged).reason == "bad-path"
    other = copy.deepcopy(proof)
    other["path"][0] = hashlib.sha256(b"x").hexdigest()
    assert w.verify(other).reason == "bad-path"


def test_reasons_are_listed_in_check_order():
    assert REASONS[0] == "malformed" and REASONS[-1] == "bad-signature"
    assert set(TAMPER) | {"stale", "weak-quorum"} == set(REASONS)


# -- the verifier never raises ---------------------------------------------------------------


def _mutate(rng: random.Random, value):
    choices = [None, True, -1, 0, 2**70, "x", "", [], {}, [1, 2], {"a": 1}, 0.5, b"\x00"]
    if isinstance(value, dict) and value and rng.random() < 0.7:
        key = rng.choice(sorted(value))
        value = dict(value)
        if rng.random() < 0.2:
            del value[key]
        else:
            value[key] = _mutate(rng, value[key])
        return value
    if isinstance(value, list) and value and rng.random() < 0.7:
        value = list(value)
        i = rng.randrange(len(value))
        value[i] = _mutate(rng, value[i])
        return value
    return rng.choice(choices)


@pytest.mark.property
def test_random_mutations_never_raise_and_never_verify(web):
    rng = random.Random(453)
    base = web.proof(web.chain[2])
    for _ in range(1500):
        proof = _mutate(rng, copy.deepcopy(base))
        result = web.verify(proof)
        assert result.reason in REASONS + ("ok",)
        if result.ok:   # only a change the verdict does not depend on can keep it valid
            assert proof == base
