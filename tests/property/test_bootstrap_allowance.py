"""The bootstrap allowance: a capped, authority-signed issuance for a web with zero supply (G9).

Only synthetic keys are used. Nothing here allocates anything: every amount, cap and epoch is a
test value. The properties:

* the allowance is closed unless a trusted authority, a cap above zero and a sunset epoch are
  configured, and only a trusted authority's signature mints;
* the cap, the sunset epoch and the authority's nonce are enforced in the witness view, also
  across a restart and across a state snapshot;
* the supply line ``bootstrap_minted`` is its own, and ``genesis + minted + bootstrap_minted +
  funded == circulating + locked + burned`` holds after every step of random runs.
"""

from __future__ import annotations

import random
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.fabric.attest import Attestation
from knitweb.ledger.braid import BraidError
from knitweb.ledger.finality import DebitWitness, FinalityError, FinalityPolicy
from knitweb.ledger.lock import ATTESTER_BOND, LockBook, exposure_record, lock_funds
from knitweb.ledger.node import AccountNode
from knitweb.token.bootstrap import (
    AllowanceCheck,
    AllowanceError,
    authorities_from_env,
    authority_did,
    confirm_allowance,
    parse_authorities,
    parse_authority,
    sign_allowance,
    signature_valid,
    verify_allowance,
    witness_allowance,
)
from knitweb.token.mint import NATIVE

TS = 1_700_000_000
KEY_KINDS = ["ed25519", "secp256k1"]


def _key(kind: str):
    return Ed25519PrivateKey.generate() if kind == "ed25519" else crypto.generate_keypair()[0]


class Web:
    """n witnesses with lock books, one trusted authority, a cap and a sunset epoch."""

    def __init__(self, n=4, cap=1_000, sunset=10, kind="ed25519", authorities=None):
        self.key = _key(kind)
        self.did = authority_did(self.key)
        self.witnesses = [DebitWitness(crypto.generate_keypair()[0]) for _ in range(n)]
        self.books = [LockBook(w) for w in self.witnesses]
        self.policy = FinalityPolicy(frozenset(w.pub for w in self.witnesses))
        self.epoch = 0
        self.cap, self.sunset = cap, sunset
        self.authorities = (self.did,) if authorities is None else authorities
        self.checks = [self.check() for _ in self.witnesses]
        self.rcpt = AccountNode()
        self.rcpt.finality = self.policy
        self.nonce = 0

    def check(self):
        return AllowanceCheck(network=1, authorities=self.authorities, cap=self.cap,
                              sunset_epoch=self.sunset, epoch=lambda: self.epoch)

    def sign(self, amount, *, to=None, nonce=None, key=None, network=1):
        nonce = self.nonce if nonce is None else nonce
        return sign_allowance(key or self.key, to or self.rcpt.pub, amount, nonce, network, TS)

    def credit(self, att, witnesses=None):
        return [witness_allowance(w, att, c) for w, c in zip(self.witnesses, self.checks)
                if witnesses is None or w in witnesses]

    def issue(self, amount, **kw):
        att = self.sign(amount, **kw)
        credits = self.credit(att)
        self.nonce += 1
        return att, credits

    def supplies(self):
        return {b.supply() for b in self.books}


# -- the authorities and the record ------------------------------------------------------------


@pytest.mark.property
@pytest.mark.parametrize("kind", KEY_KINDS)
def test_an_authority_is_a_did_key_and_signs_its_record(kind):
    key = _key(kind)
    did = authority_did(key)
    assert parse_authority(did)[0] == kind
    att = sign_allowance(key, crypto.generate_keypair()[1], 5, 0, 1, TS)
    assert att.author_pub == did and att.record["authority"] == did and signature_valid(att)
    assert not signature_valid(Attestation({**att.record, "amount": 6}, att.author_pub, att.sig))
    assert not signature_valid(Attestation(att.record, att.author_pub, "00" * 64))


@pytest.mark.property
def test_the_trusted_list_is_parsed_as_vank_parses_it():
    a, b = authority_did(_key("ed25519")), authority_did(_key("secp256k1"))
    assert parse_authorities(f" {a} , ,{b},{a}") == (a, b)        # spaces, empties, repeats
    assert parse_authorities("") == () and parse_authorities("  , ") == ()
    for bad in ("did:web:example.org", "z6Mk", a[:-1], a + "1", a.replace("did:key:z", "did:key:y"),
                "0" + a[1:], "did:key:z" + "1" * 10):
        with pytest.raises(ValueError):
            parse_authorities(f"{a},{bad}")
    with pytest.raises(ValueError) as exc:
        parse_authorities(f"{a},did:web:example.org-with-a-long-name")
    assert "entry 2" in str(exc.value) and "long-name" not in str(exc.value)   # masked


@pytest.mark.property
def test_the_environment_lists_are_read_with_the_pulse_list_first():
    a, b = authority_did(_key("ed25519")), authority_did(_key("ed25519"))
    assert authorities_from_env({}) == ()
    assert authorities_from_env({"VANK_TRUSTED_AUTHORITIES": f"{a}, {b}"}) == (a, b)
    both = {"VANK_TRUSTED_AUTHORITIES": a, "PULSE_ALLOWANCE_AUTHORITIES": b}
    assert authorities_from_env(both) == (b,)


# -- closed unless configured, and only a trusted authority mints ------------------------------


@pytest.mark.property
@pytest.mark.parametrize("kw", [
    {"authorities": ()},       # an empty list: closed
    {"cap": 0},                # a cap of 0: nothing can be minted
    {"sunset": None},          # no sunset epoch
])
def test_the_allowance_is_closed_without_an_authority_a_cap_or_a_sunset(kw):
    web = Web(**kw)
    att = web.sign(10)
    assert web.checks[0].closed_reason is not None
    with pytest.raises(AllowanceError, match="closed"):
        witness_allowance(web.witnesses[0], att, web.checks[0])
    assert web.witnesses[0].bootstrap_minted == 0 and web.witnesses[0].balance(web.rcpt.pub) == 0


@pytest.mark.property
@pytest.mark.parametrize("kind", KEY_KINDS)
def test_only_a_trusted_authority_mints(kind):
    web = Web(kind=kind)
    stranger = _key(kind)
    for att in (web.sign(10, key=stranger),                         # not in the list
                # the trusted name with another key's signature
                Attestation(web.sign(10).record, web.did, web.sign(10, key=stranger).sig),
                # a stranger's record that claims the trusted authority
                Attestation(sign_allowance(stranger, web.rcpt.pub, 10, 0, 1, TS).record,
                            web.did, web.sign(10).sig)):
        with pytest.raises(AllowanceError):
            witness_allowance(web.witnesses[0], att, web.checks[0])
    assert web.witnesses[0].bootstrap_minted == 0
    att, credits = web.issue(10)                                     # the real one works
    assert [c.record["amount"] for c in credits] == [10] * 4
    assert web.witnesses[0].balance(web.rcpt.pub) == 10


@pytest.mark.property
def test_a_tampered_or_foreign_record_is_refused():
    web = Web()
    att = web.sign(10)
    bad = [
        Attestation({**att.record, "amount": 11}, att.author_pub, att.sig),     # altered
        Attestation({**att.record, "to": crypto.generate_keypair()[1]}, att.author_pub, att.sig),
        Attestation({k: v for k, v in att.record.items() if k != "nonce"}, att.author_pub, att.sig),
        Attestation({**att.record, "extra": 1}, att.author_pub, att.sig),
        Attestation({**att.record, "kind": "other"}, att.author_pub, att.sig),
        web.sign(10, network=2),                                                # another PLS web
        web.sign(0), web.sign(-5),                                              # not positive
        Attestation(att.record, att.author_pub, "zz"),
    ]
    for item in bad:
        with pytest.raises(AllowanceError):
            witness_allowance(web.witnesses[0], item, web.checks[0])
    for hostile in (Attestation(None, "x", "y"), Attestation({}, None, None),
                    Attestation({**att.record, "to": "not a key"}, att.author_pub, att.sig)):
        with pytest.raises(AllowanceError):
            verify_allowance(hostile, web.checks[0])
    assert all(w.bootstrap_minted == 0 for w in web.witnesses)


# -- cap, sunset, nonce -----------------------------------------------------------------------


@pytest.mark.property
def test_the_cap_holds_in_total_and_a_refusal_changes_nothing():
    web = Web(cap=100)
    web.issue(60)
    before = [w.to_record() for w in web.witnesses]
    with pytest.raises(FinalityError, match="cap"):
        witness_allowance(web.witnesses[0], web.sign(41), web.checks[0])
    with pytest.raises(AllowanceError, match="cap"):
        witness_allowance(web.witnesses[0], web.sign(101), web.checks[0])
    assert [w.to_record() for w in web.witnesses] == before        # nothing moved
    web.issue(40)                                                    # exactly the cap
    assert {w.bootstrap_minted for w in web.witnesses} == {100}
    with pytest.raises(FinalityError, match="cap"):
        witness_allowance(web.witnesses[0], web.sign(1), web.checks[0])


@pytest.mark.property
def test_the_sunset_epoch_ends_the_allowance():
    web = Web(sunset=3)
    web.epoch = 2
    web.issue(10)
    web.epoch = 3
    with pytest.raises(AllowanceError, match="ended at epoch 3"):
        witness_allowance(web.witnesses[0], web.sign(10), web.checks[0])
    assert {w.bootstrap_minted for w in web.witnesses} == {10}


@pytest.mark.property
def test_a_nonce_counts_once_and_in_order():
    web = Web()
    att, credits = web.issue(10)
    again = witness_allowance(web.witnesses[0], att, web.checks[0])    # the same record: idempotent
    assert again == credits[0] and web.witnesses[0].bootstrap_minted == 10
    with pytest.raises(FinalityError, match="already used"):           # another record, same nonce
        witness_allowance(web.witnesses[0], web.sign(10, nonce=0, to=crypto.generate_keypair()[1]),
                          web.checks[0])
    with pytest.raises(FinalityError, match="already used"):
        witness_allowance(web.witnesses[0], web.sign(7, nonce=0), web.checks[0])
    with pytest.raises(FinalityError, match="missing"):                # a gap
        witness_allowance(web.witnesses[0], web.sign(10, nonce=2), web.checks[0])
    assert web.witnesses[0].bootstrap_minted == 10
    web.issue(5, nonce=1)                                              # the next one: accepted
    assert web.witnesses[0].bootstrap_next(web.did) == 2


@pytest.mark.property
def test_each_authority_has_its_own_nonces_and_all_share_the_cap():
    key2 = _key("secp256k1")
    web = Web(cap=100)
    web.authorities = (web.did, authority_did(key2))
    web.checks = [web.check() for _ in web.witnesses]
    web.issue(60)
    for w, c in zip(web.witnesses, web.checks):
        witness_allowance(w, web.sign(30, key=key2, nonce=0), c)       # nonce 0 of the second one
    with pytest.raises(FinalityError, match="cap"):
        witness_allowance(web.witnesses[0], web.sign(11, key=key2, nonce=1), web.checks[0])


@pytest.mark.property
def test_an_exposed_recipient_is_not_credited():
    web = Web()
    for b in web.books:
        b.expose(exposure_record(web.rcpt.priv))
    with pytest.raises(FinalityError, match="exposed"):
        witness_allowance(web.witnesses[0], web.sign(10), web.checks[0])
    assert web.witnesses[0].bootstrap_minted == 0


# -- the recipient ----------------------------------------------------------------------------


@pytest.mark.property
def test_the_recipient_is_credited_at_a_witness_quorum_once_and_can_spend_it():
    web = Web()
    att = web.sign(250)
    credits = web.credit(att)
    chk = AllowanceCheck(network=1, authorities=web.authorities)    # a recipient needs no cap
    with pytest.raises(FinalityError):                               # below the quorum
        confirm_allowance(web.rcpt, att, credits[:2], chk)
    assert web.rcpt.balance(NATIVE) == 0
    assert confirm_allowance(web.rcpt, att, credits, chk) is True
    assert web.rcpt.balance(NATIVE) == 250
    assert confirm_allowance(web.rcpt, att, credits, chk) is False   # once per record
    assert web.rcpt.balance(NATIVE) == 250 and web.rcpt.braid.validate()
    # spendable: the witnesses' views hold it, so they attest a transfer of it
    friend = AccountNode()
    knit = friend.accept(web.rcpt.propose(friend.pub, NATIVE, 100, TS))
    atts = [w.attest_debit(knit) for w in web.witnesses]
    web.rcpt.apply_sent(knit)
    friend.apply_received(knit)
    friend.finality = web.policy
    friend.confirm_received(knit.id, atts)
    assert friend.balance(NATIVE) == 100 and web.rcpt.balance(NATIVE) == 150


@pytest.mark.property
def test_the_recipient_refuses_a_record_for_another_key_or_another_authority():
    web = Web()
    att = web.sign(10, to=crypto.generate_keypair()[1])
    credits = web.credit(att)
    chk = AllowanceCheck(network=1, authorities=web.authorities)
    with pytest.raises(AllowanceError, match="another key"):
        confirm_allowance(web.rcpt, att, credits, chk)
    att2 = web.sign(10, nonce=1)
    with pytest.raises(AllowanceError):
        confirm_allowance(web.rcpt, att2, web.credit(att2),
                          AllowanceCheck(network=1, authorities=(authority_did(_key("ed25519")),)))
    with pytest.raises(AllowanceError):
        confirm_allowance(web.rcpt, att2, [], AllowanceCheck(network=1))   # no authority: closed
    web.rcpt.finality = None
    with pytest.raises(FinalityError):
        confirm_allowance(web.rcpt, att2, [], chk)


@pytest.mark.property
def test_credits_for_another_record_or_amount_do_not_count():
    web = Web()
    att, other = web.sign(10), web.sign(11, nonce=1)
    web.credit(att)
    credits_other = web.credit(other)
    chk = AllowanceCheck(network=1, authorities=web.authorities)
    with pytest.raises(FinalityError):
        confirm_allowance(web.rcpt, att, credits_other, chk)
    assert web.rcpt.balance(NATIVE) == 0


# -- persistence and snapshots ----------------------------------------------------------------


@pytest.mark.property
def test_the_cap_and_the_nonce_survive_a_restart():
    web = Web(cap=100)
    web.issue(70)
    w, book = web.witnesses[0], web.books[0]
    w2 = DebitWitness.from_record(w.priv, w.to_record())
    book2 = LockBook.from_record(w2, book.to_record())
    assert w2.bootstrap_minted == 70 and w2.bootstrap_next(web.did) == 1
    assert book2.supply() == book.supply() and book2.supply().conserved
    assert book2.supply().bootstrap_minted == 70
    c = web.checks[0]
    with pytest.raises(FinalityError, match="cap"):                 # the cap holds after a restart
        witness_allowance(w2, web.sign(31), c)
    with pytest.raises(FinalityError, match="already used"):        # and so does the nonce
        witness_allowance(w2, web.sign(1, nonce=0), c)
    again = witness_allowance(w2, web.sign(70, nonce=0), c)         # the same record: idempotent
    assert again.record["amount"] == 70 and w2.bootstrap_minted == 70
    web.issue(30)
    witness_allowance(w2, web.sign(30, nonce=1), c)
    assert w2.bootstrap_minted == 100
    # a saved view that shows less funded than it minted is refused
    rec = w.to_record()
    with pytest.raises(ValueError):
        DebitWitness.from_record(w.priv, {**rec, "funded": 10})
    with pytest.raises(ValueError):
        DebitWitness.from_record(w.priv, {**rec, "bootstrap": {**rec["bootstrap"], "minted": -1}})
    forged = [[cid, {**r, "amount": 999}, sig] for cid, r, sig in rec["bootstrap"]["credits"]]
    with pytest.raises(ValueError):
        DebitWitness.from_record(w.priv, {**rec, "bootstrap": {**rec["bootstrap"],
                                                               "credits": forged}})


@pytest.mark.property
def test_a_view_without_an_allowance_keeps_its_bytes():
    w = DebitWitness(crypto.generate_keypair()[0])
    assert "bootstrap" not in w.to_record()
    items = w.state_items()
    assert {"kind": "snap-supply", "minted": 0, "funded": 0} in items
    assert not any(i["kind"] == "snap-bootstrap" for i in items)
    assert w.adopt_items(items) is True and w.bootstrap_minted == 0
    # an old-format snapshot (no bootstrap keys) is still adopted by a view with an allowance
    web = Web()
    web.issue(10)
    old = [i for i in w.state_items()]
    assert web.witnesses[0].adopt_items(old) is False                # it is ahead of the snapshot


@pytest.mark.property
def test_a_snapshot_carries_the_supply_line_and_the_nonce():
    web = Web(cap=100)
    web.issue(70)
    donor = web.witnesses[0]
    items = donor.state_items()
    assert {"kind": "snap-supply", "minted": 0, "funded": 70, "bootstrap_minted": 70} in items
    assert {"kind": "snap-bootstrap", "authority": web.did, "next": 1} in items
    joiner = DebitWitness(crypto.generate_keypair()[0])
    assert joiner.adopt_items(items, check_only=True) and joiner.bootstrap_minted == 0
    assert joiner.adopt_items(items) is True
    assert joiner.bootstrap_minted == 70 and joiner.bootstrap_next(web.did) == 1
    assert LockBook(joiner).supply().conserved
    c = web.checks[0]
    with pytest.raises(FinalityError, match="cap"):
        witness_allowance(joiner, web.sign(31), c)
    with pytest.raises(FinalityError, match="already used"):
        witness_allowance(joiner, web.sign(5, nonce=0), c)
    witness_allowance(joiner, web.sign(30, nonce=1), c)
    # a view that is ahead of a snapshot keeps its own state
    assert donor.adopt_items(DebitWitness(crypto.generate_keypair()[0]).state_items()) is False
    # malformed bootstrap parts are refused
    for bad in ([i for i in items if i["kind"] != "snap-supply"],
                [replace_item(i, bootstrap_minted=-1) for i in items],
                [replace_item(i, bootstrap_minted=500) for i in items],
                items + [{"kind": "snap-bootstrap", "authority": web.did, "next": 1}],
                [replace_item(i, next=0) for i in items]):
        with pytest.raises(ValueError):
            DebitWitness(crypto.generate_keypair()[0]).adopt_items(bad)


def replace_item(item, **kw):
    if item["kind"] == "snap-supply" and "bootstrap_minted" in kw:
        return {**item, **kw}
    if item["kind"] == "snap-bootstrap" and "next" in kw:
        return {**item, **kw}
    return item


# -- supply -----------------------------------------------------------------------------------


@pytest.mark.property
def test_the_allowance_is_its_own_supply_line_and_the_invariant_holds():
    web = Web()
    assert web.supplies() == {next(iter(web.supplies()))}
    web.issue(40)
    s = web.books[0].supply()
    assert (s.minted, s.bootstrap_minted, s.funded) == (0, 40, 0)
    assert s.circulating == 40 and s.conserved
    assert {b.supply() for b in web.books} == {s}


@pytest.mark.property
@pytest.mark.parametrize("seed", range(8))
def test_genesis_plus_minted_plus_bootstrap_is_circulating_plus_locked_plus_burned(seed):
    """Random runs across bootstrap allowances, transfers, locks, releases, slashes and exposures.

    The views start from a random development genesis and are otherwise funded only by the
    allowance, so at every witness and after every step
    ``genesis + minted + bootstrap_minted == circulating + locked + burned``.
    """
    rng = random.Random(seed)
    web = Web(cap=rng.randint(50, 500), sunset=rng.randint(3, 8), kind=rng.choice(KEY_KINDS))
    g = rng.randint(0, 40)
    accounts = [AccountNode(genesis_balances={NATIVE: g} if g else None), AccountNode(),
                AccountNode()]
    for a in accounts:
        a.finality = web.policy
    for i, w in enumerate(web.witnesses):
        web.witnesses[i] = DebitWitness(w.priv, genesis={accounts[0].pub: {NATIVE: g}} if g else None)
        web.books[i] = LockBook(web.witnesses[i])
    locks, nonce = [], 0
    for _ in range(90):
        op = rng.randrange(6)
        try:
            if op in (0, 1):                                   # a bootstrap allowance
                to = rng.choice(accounts)
                att = sign_allowance(web.key, to.pub, rng.randint(1, 80), nonce, 1, TS)
                credits = [witness_allowance(w, att, c) for w, c in zip(web.witnesses, web.checks)]
                nonce += 1
                confirm_allowance(to, att, credits,
                                  AllowanceCheck(network=1, authorities=web.authorities))
            elif op == 2:                                      # a transfer between accounts
                a = rng.choice(accounts)
                b = rng.choice([x for x in accounts if x is not a])
                knit = b.accept(a.propose(b.pub, NATIVE, rng.randint(1, max(1, a.balance())), TS))
                atts = [w.attest_debit(knit) for w in web.witnesses]
                a.apply_sent(knit)
                b.apply_received(knit)
                b.confirm_received(knit.id, atts)
            elif op == 3:                                      # a lock
                a = rng.choice(accounts)
                lock = lock_funds(a, rng.randint(1, max(1, a.balance())),
                                  purpose=ATTESTER_BOND, until=web.epoch + rng.randint(1, 4),
                                  timestamp=TS)
                locks.append(lock)
                for b in web.books:
                    b.lock(lock)
            elif op == 4 and locks:                            # release by rule, or a slash
                lock = rng.choice(locks)
                for b in web.books:
                    try:
                        if rng.random() < 0.7:
                            b.release(lock.cid, finalised_epoch=web.epoch)
                        else:
                            b.burn_key(lock.owner)
                    except FinalityError:
                        pass
            elif op == 5 and rng.random() < 0.3:               # an exposed key
                record = exposure_record(rng.choice(accounts).priv)
                for b in web.books:
                    b.expose(record)
        except (FinalityError, AllowanceError, ValueError, BraidError):
            pass
        web.epoch += rng.random() < 0.2
        for b in web.books:
            s = b.supply()
            assert s.conserved, s
            assert s.genesis + s.minted + s.bootstrap_minted + s.funded == \
                s.circulating + s.locked + s.burned
            assert s.minted == 0 and s.funded == 0 and s.bootstrap_minted <= web.cap
        # the same records reached every witness, so every view has the same line
        assert len({b.supply().bootstrap_minted for b in web.books}) == 1


# -- configuration ----------------------------------------------------------------------------


def _config(**kw):
    key = crypto.generate_keypair()[1]
    base = dict(witnesses=(key,), checkpoints=True, checkpoint_genesis_ms=0)
    return NodeConfig(**{**base, **kw})


@pytest.mark.property
def test_the_default_configuration_has_no_allowance_and_reads_no_authority_list():
    assert NodeConfig().allowance_cap == 0 and NodeConfig().allowance_authorities == ()
    assert NodeConfig.from_env({}) == NodeConfig()
    # a malformed list in the shared variable does not stop a daemon that has no allowance
    assert NodeConfig.from_env({"VANK_TRUSTED_AUTHORITIES": "not a did"}) == NodeConfig()
    with pytest.raises(ValueError, match="need an allowance cap"):
        NodeConfig(allowance_sunset_epoch=5)
    with pytest.raises(ValueError, match="need an allowance cap"):
        NodeConfig(allowance_authorities=(authority_did(_key("ed25519")),))


@pytest.mark.property
def test_the_configuration_of_an_allowance_is_checked():
    did = authority_did(_key("ed25519"))
    cfg = _config(allowance_cap=100, allowance_sunset_epoch=50, allowance_authorities=(did,))
    assert (cfg.allowance_cap, cfg.allowance_sunset_epoch, cfg.allowance_authorities) \
        == (100, 50, (did,))
    for kw in ({"allowance_cap": -1}, {"allowance_cap": True}, {"allowance_cap": "5"},
               {"allowance_cap": 5},                                   # no sunset epoch
               {"allowance_cap": 5, "allowance_sunset_epoch": -1},
               {"allowance_cap": 5, "allowance_sunset_epoch": 9,
                "allowance_authorities": ("did:web:x",)}):
        with pytest.raises(ValueError):
            _config(**kw)
    with pytest.raises(ValueError, match="needs --witness and --checkpoints"):
        NodeConfig(allowance_cap=5, allowance_sunset_epoch=9)
    with pytest.raises(ValueError, match="needs --witness and --checkpoints"):
        NodeConfig(witnesses=(crypto.generate_keypair()[1],), allowance_cap=5,
                   allowance_sunset_epoch=9)
    # an empty list is allowed: the allowance is then closed
    assert _config(allowance_cap=5, allowance_sunset_epoch=9).allowance_authorities == ()


@pytest.mark.property
def test_the_environment_feeds_the_configuration_of_a_web_with_an_allowance():
    a, b = authority_did(_key("ed25519")), authority_did(_key("secp256k1"))
    key = crypto.generate_keypair()[1]
    env = {"PULSE_WITNESSES": key, "PULSE_CHECKPOINTS": "1", "PULSE_CHECKPOINT_GENESIS_MS": "0",
           "PULSE_ALLOWANCE_CAP": "250", "PULSE_ALLOWANCE_SUNSET_EPOCH": "60",
           "VANK_TRUSTED_AUTHORITIES": f"{a}"}
    cfg = NodeConfig.from_env(env)
    assert (cfg.allowance_cap, cfg.allowance_sunset_epoch, cfg.allowance_authorities) \
        == (250, 60, (a,))
    assert NodeConfig.from_env({**env, "PULSE_ALLOWANCE_AUTHORITIES": b}).allowance_authorities \
        == (b,)
    assert NodeConfig.from_env(env, allowance_authorities=(b,)).allowance_authorities == (b,)
    closed = NodeConfig.from_env({k: v for k, v in env.items() if k != "VANK_TRUSTED_AUTHORITIES"})
    assert closed.allowance_authorities == ()     # no list: closed, but the daemon starts
    assert AllowanceCheck(network=1, authorities=closed.allowance_authorities,
                          cap=closed.allowance_cap,
                          sunset_epoch=closed.allowance_sunset_epoch).closed_reason is not None
    with pytest.raises(ValueError, match="invalid trusted authority"):
        NodeConfig.from_env({**env, "VANK_TRUSTED_AUTHORITIES": "did:web:example.org"})
