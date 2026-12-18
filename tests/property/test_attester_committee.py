"""Owner = person, and attesters drawn per reward instead of picked by the worker (#411).

``p2p.owner.resolve_person`` resolves a node to ``person:<scope_nullifier>`` through a
co-signed personhood anchor; ``Treasury(committee_size=m)`` counts only the m owners drawn for
each escrowed reward. Same-owner jobs still earn, there is no cap per owner, and payout still
needs attestation by other owners; only who may attest changes.
"""
from __future__ import annotations

import os

import pytest

from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import (
    PERSON_PREFIX,
    anchor_from_record,
    anchor_to_record,
    delegation_record,
    profile_record,
    resolve_owner,
    resolve_person,
)
from knitweb.personhood.anchor import co_sign_anchor
from knitweb.personhood.nullifier import new_holder_secret, scope_nullifier
from knitweb.personhood.pairwise import derive_pairwise_keypair
from knitweb.personhood.records import ISSUER_CLASS_EUDI_PID, build_anchor_record
from knitweb.pouw.job import SynapticCompileJob, execute
from knitweb.token.mint import NATIVE, Treasury, attest_useful_work, committee_seed

SCOPE = "pls:test-web"
FAR = 2**53
NOW_MS = 1_700_000_000_000
VERIFIER_PRIV = crypto.generate_keypair()[0]
VERIFIER = crypto.address(crypto.public_from_private(VERIFIER_PRIV))


def _hex32() -> str:
    return crypto.sha256(os.urandom(32)).hex()


class Person:
    """A holder with a pairwise key for ``scope`` and an anchor co-signed by a verifier."""

    def __init__(self, scope=SCOPE, verifier_priv=VERIFIER_PRIV, not_before=0, not_after=2**40):
        self.secret = new_holder_secret()
        self.priv, self.pub = derive_pairwise_keypair(self.secret, scope)
        record = build_anchor_record(
            verifier=crypto.address(crypto.public_from_private(verifier_priv)),
            holder_pairwise=crypto.address(self.pub),
            issuer_trust_anchor=_hex32(), issuer_class=ISSUER_CLASS_EUDI_PID, scope=scope,
            scope_nullifier=scope_nullifier(self.secret, scope),
            not_before=not_before, not_after=not_after,
            revocation_pointer=_hex32(), proof_digest=_hex32(),
        )
        self.anchor = anchor_to_record(co_sign_anchor(record, verifier_priv, self.priv))
        self.owner = PERSON_PREFIX + record["scope_nullifier"]

    def node(self, account: AccountNode) -> tuple[dict, dict]:
        delegation = delegation_record(self.priv, account.pub, not_before=0, expires=FAR)
        return profile_record(account.priv, delegation, created_at=1), delegation


def _resolve(person: Person, account: AccountNode, anchor=None, **kw):
    kw.setdefault("scope", SCOPE)
    kw.setdefault("verifiers", {VERIFIER})
    profile, delegation = person.node(account)
    return resolve_person(profile, delegation, person.anchor if anchor is None else anchor,
                          kw.pop("now_ms", NOW_MS), **kw)


# -- resolve_person -------------------------------------------------------------------------

@pytest.mark.property
def test_a_person_resolves_to_one_owner_for_all_their_nodes():
    alice = Person()
    a1, a2 = AccountNode(), AccountNode()
    assert _resolve(alice, a1) == (a1.address, alice.owner)
    assert _resolve(alice, a2) == (a2.address, alice.owner)
    # without personhood the two nodes are still one did:key owner, but a second did:key
    # (a sybil owner) costs nothing; under personhood it needs a second anchored person.
    assert resolve_owner(*alice.node(a1), NOW_MS)[1] != alice.owner
    assert Person().owner != alice.owner


@pytest.mark.property
def test_anchor_wire_map_round_trips():
    alice = Person()
    anchor = anchor_from_record(alice.anchor)
    assert anchor is not None and anchor.verify()
    assert anchor_to_record(anchor) == alice.anchor
    assert anchor_from_record({"record": {}}) is None
    assert anchor_from_record("nope") is None


@pytest.mark.property
@pytest.mark.parametrize("case", [
    "other scope", "untrusted verifier", "no trusted verifiers", "not yet valid", "expired",
    "anchor of another key", "tampered record", "malformed anchor", "no anchor",
])
def test_resolve_person_rejects(case):
    alice, acct = Person(), AccountNode()
    kw, anchor = {}, None
    if case == "other scope":
        kw["scope"] = "pls:other-web"
    elif case == "untrusted verifier":
        alice = Person(verifier_priv=crypto.generate_keypair()[0])
    elif case == "no trusted verifiers":
        kw["verifiers"] = set()
    elif case == "not yet valid":
        alice = Person(not_before=NOW_MS // 1000 + 1, not_after=2**40)
    elif case == "expired":
        alice = Person(not_before=0, not_after=NOW_MS // 1000)
    elif case == "anchor of another key":  # Bob lends his anchor to Alice's delegation
        bob = Person()
        anchor = bob.anchor
    elif case == "tampered record":
        anchor = dict(alice.anchor, record=dict(alice.anchor["record"], not_after=2**41))
    elif case == "malformed anchor":
        anchor = {"record": "x"}
    elif case == "no anchor":
        profile, delegation = alice.node(acct)
        assert resolve_person(profile, delegation, None, NOW_MS, scope=SCOPE,
                              verifiers={VERIFIER}) is None
        return
    assert _resolve(alice, acct, anchor, **kw) is None


# -- the committee ---------------------------------------------------------------------------

def _escrow(t: Treasury):
    consumer, worker = AccountNode(genesis_balances={NATIVE: 10**6}), AccountNode()
    priv, pub = crypto.generate_keypair()
    job = SynapticCompileJob(asset={"origintrail_id": 1, "originator": "org-1",
                                    "linked_sources": [{"type": "IFRS_File",
                                                        "url": "https://x.example/1"}]},
                             originator_pub=pub)
    proof = execute(job, priv)
    iss = t.reward_verified_work(consumer, worker, 1_000, job, proof, timestamp=1)
    return consumer, worker, job, proof, iss


def _owners(consumer, worker, attesters: int, *, worker_nodes: int = 0) -> dict[str, str]:
    """owner_of: consumer, worker, ``attesters`` other persons, and more nodes of the worker."""
    owner_of = {consumer.address: Person().owner, worker.address: Person().owner}
    for _ in range(attesters):
        owner_of[AccountNode().address] = Person().owner
    for _ in range(worker_nodes):
        owner_of[AccountNode().address] = owner_of[worker.address]
    return owner_of


@pytest.mark.property
def test_committee_is_a_function_of_seed_and_pool_and_excludes_the_parties():
    t1, t2 = Treasury(committee_size=3), Treasury(committee_size=3)
    consumer, worker, *_, iss = _escrow(t1)
    owner_of = _owners(consumer, worker, 12, worker_nodes=5)
    t2._escrowed[iss.cid] = t1._escrowed[iss.cid]  # same reward in a second treasury
    drawn = t1.draw_committee(iss.cid, owner_of)
    reordered = dict(reversed(list(owner_of.items())))
    assert t2.draw_committee(iss.cid, reordered) == drawn
    assert len(drawn) == 3 == len(set(drawn))
    assert not {owner_of[consumer.address], owner_of[worker.address]} & set(drawn)
    # drawn once: a larger pool later does not change it
    owner_of[AccountNode().address] = Person().owner
    assert t1.draw_committee(iss.cid, owner_of) == drawn == t1.committee(iss.cid)
    # another seed draws from the same pool
    t3 = Treasury(committee_size=3)
    t3._escrowed[iss.cid] = t1._escrowed[iss.cid]
    other = t3.draw_committee(iss.cid, owner_of, seed=committee_seed(iss.cid, "ckpt-cid"))
    assert len(other) == 3


@pytest.mark.property
def test_only_committee_members_release():
    t = Treasury(attestations_required=2, committee_size=3)
    consumer, worker, job, proof, iss = _escrow(t)
    privs = {}
    owner_of = {consumer.address: Person().owner, worker.address: Person().owner}
    for _ in range(10):
        p, acct = Person(), AccountNode()
        owner_of[acct.address] = p.owner
        privs[p.owner] = acct.priv
    att = lambda owner: attest_useful_work(job, proof, iss, privs[owner])  # noqa: E731
    others = sorted(set(privs))
    assert t.release(iss.cid, [att(o) for o in others], owner_of) is None  # nothing drawn
    members = t.draw_committee(iss.cid, owner_of)
    outsiders = [o for o in others if o not in members]
    assert t.release(iss.cid, [att(o) for o in outsiders], owner_of) is None
    assert t.release(iss.cid, [att(members[0])] + [att(o) for o in outsiders], owner_of) is None
    before = worker.balance(NATIVE)
    assert t.release(iss.cid, [att(members[0]), att(members[2])], owner_of) is not None
    assert worker.balance(NATIVE) == before + iss.amount and t.committee(iss.cid) is None


@pytest.mark.property
def test_the_worker_person_never_sits_on_its_own_committee():
    t = Treasury(committee_size=4)
    consumer, worker, job, proof, iss = _escrow(t)
    owner_of = _owners(consumer, worker, 3, worker_nodes=6)
    drawn = t.draw_committee(iss.cid, owner_of)
    assert owner_of[worker.address] not in drawn and len(drawn) == 3  # pool smaller than m


@pytest.mark.property
def test_committee_needs_both_parties_owners_and_survives_a_restart():
    t = Treasury(committee_size=2)
    consumer, worker, *_, iss = _escrow(t)
    owner_of = _owners(consumer, worker, 5)
    assert t.draw_committee(iss.cid, {k: v for k, v in owner_of.items()
                                      if k != consumer.address}) is None
    drawn = t.draw_committee(iss.cid, owner_of)
    restored = Treasury(committee_size=2)
    restored.restore_escrow(t.escrow_record(), worker)
    assert restored.committee(iss.cid) == drawn
    assert Treasury().escrow_record()["escrow"] == []
    t.expire_pending(now=10**9, max_age=1)
    assert t.committee(iss.cid) is None


@pytest.mark.property
def test_committee_settings_are_validated():
    with pytest.raises(ValueError):
        Treasury(attestations_required=3, committee_size=2)
    with pytest.raises(TypeError):
        Treasury(committee_size=True)
    assert Treasury().draw_committee("x", {}) is None  # off by default
    with pytest.raises(ValueError):
        committee_seed("")


@pytest.mark.property
def test_node_config_committee_and_personhood():
    env = {"PULSE_ATTESTER_COMMITTEE": "5", "PULSE_ATTESTATIONS_REQUIRED": "3",
           "PULSE_PERSONHOOD_SCOPE": SCOPE, "PULSE_PERSONHOOD_VERIFIERS": f"{VERIFIER}, x",
           "PULSE_DELEGATION": "d.json", "PULSE_ANCHOR": "a.json"}
    cfg = NodeConfig.from_env(env)
    assert (cfg.attester_committee, cfg.personhood_scope, cfg.personhood_verifiers,
            cfg.anchor) == (5, SCOPE, (VERIFIER, "x"), "a.json")
    assert NodeConfig().attester_committee is None and NodeConfig().personhood_scope is None
    for bad in (dict(attester_committee=0), dict(attestations_required=2, attester_committee=1),
                dict(personhood_scope=SCOPE), dict(personhood_verifiers=(VERIFIER,)),
                dict(personhood_scope=SCOPE, personhood_verifiers=(VERIFIER,), anchor="a.json"),
                dict(personhood_scope="", personhood_verifiers=(VERIFIER,))):
        with pytest.raises(ValueError):
            NodeConfig(**bad)
