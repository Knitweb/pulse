"""Query fees (#453): cumulative signed receipts, sampled on arrival, settled once per checkpoint.

The hard rule: a query fee is a transfer from the requester's escrow and never mints PLS. Serving
queries is not R1 metered work. Self-generated query volume, where one owner is both client and
server, moves PLS between that owner's wallets and creates none.
"""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

from knitweb.core import crypto
from knitweb.fabric.attest import Attestation
from knitweb.ledger.node import AccountNode
from knitweb.token import query_fees as qf
from knitweb.token.mint import NATIVE, Treasury, counted_attestations
from knitweb.token.query_fees import (
    CACHED,
    FINAL,
    OLDER,
    PROVISIONAL,
    FeeSplit,
    QueryClient,
    QueryMeter,
    QueryPricing,
    ReceiptBook,
    ReceiptError,
    distribute_local,
    settle_local,
)

SEED = b"s" * 32


def _priv(tag: str) -> str:
    return hashlib.sha256(f"query-fees-test:{tag}".encode()).hexdigest()


def _account(tag: str, balance: int = 0) -> AccountNode:
    priv = _priv(tag)
    return AccountNode(priv, crypto.public_from_private(priv),
                       genesis_balances={NATIVE: balance} if balance else None)


def _meter(i: int, tier: str = FINAL, size: int = 4_000, records: int = 0) -> QueryMeter:
    return QueryMeter(f"query-{i}", tier, size, records)


def _pair(balance: int = 10**9, **book):
    client, server = _account("client", balance), _account("server")
    book.setdefault("seed", SEED)
    return client, server, QueryClient(client.priv, server.pub), ReceiptBook(server.pub, **book)


# -- pricing: the owner decision of 2026-12-18 -----------------------------------------------


def test_default_pricing_charges_final_answers_only():
    p = QueryPricing()
    assert p.fee(_meter(0, FINAL)) == qf.DEFAULT_FINAL_FEE
    for tier in (PROVISIONAL, CACHED, OLDER):
        assert p.fee(_meter(0, tier)) == 0


def test_bytes_only_cap_the_fee_and_records_are_not_charged():
    p = QueryPricing()
    assert p.fee(_meter(0, FINAL, size=10**9)) == qf.DEFAULT_FINAL_FEE   # bytes never raise it
    assert p.fee(_meter(0, FINAL, size=300)) == 300                      # a small answer costs less
    assert p.fee(_meter(0, FINAL, records=10**6)) == qf.DEFAULT_FINAL_FEE
    uncapped = QueryPricing(byte_cap=None)
    assert uncapped.fee(_meter(0, FINAL, size=1)) == qf.DEFAULT_FINAL_FEE


def test_pricing_stays_configurable():
    p = QueryPricing(tier_fee={FINAL: 50, PROVISIONAL: 2, CACHED: 1, OLDER: 0}, record_fee=1)
    assert p.fee(_meter(0, PROVISIONAL, records=3)) == 5
    with pytest.raises(ValueError):
        QueryPricing(tier_fee={FINAL: 1})
    with pytest.raises(ValueError):
        QueryPricing(byte_cap=-1)


def test_split_reuses_r4a_and_the_burn_share_defaults_to_zero():
    assert FeeSplit().burn_bps == 0
    shares = FeeSplit(origin_bps=2_000, attester_bps=1_000).split(10_001, attesters=3)
    assert shares.per_attester == 10_001 * 1_000 // 10_000 // 3
    assert shares.server + shares.origin + 3 * shares.per_attester + shares.burn == 10_001
    with pytest.raises(ValueError):
        FeeSplit(origin_bps=9_000, attester_bps=2_000)


# -- receipts: received, sampled, refused ----------------------------------------------------


def test_cumulative_receipts_are_received_and_sampled():
    _, _, client, book = _pair(sample_bps=5_000)
    states = [book.receive(client.pay([_meter(i)], epoch=1), [_meter(i)]) for i in range(200)]
    assert set(states) == {"received", "sampled"}
    ch = book.channels[client.pub]
    assert ch.last["units"] == 200 and ch.last["amount"] == 200 * qf.DEFAULT_FINAL_FEE
    assert 60 < ch.sampled < 140


def test_a_batch_receipt_covers_several_answers():
    _, _, client, book = _pair()
    batch = [_meter(i, tier) for i, tier in enumerate((FINAL, CACHED, FINAL, OLDER))]
    book.receive(client.pay(batch, epoch=1), batch)
    assert book.due(client.pub) == 2 * qf.DEFAULT_FINAL_FEE
    assert book.channels[client.pub].last["units"] == 4


@pytest.mark.parametrize("change", [
    "skip-nonce", "amount-low", "units-low", "other-query", "epoch-back", "other-server",
    "other-network", "extra-field"])
def test_a_receipt_that_does_not_continue_the_last_is_refused(change):
    client_acc, server, client, book = _pair()
    book.receive(client.pay([_meter(0)], epoch=2), [_meter(0)])
    record = dict(qf._advance(client.last, [_meter(1)], client.pricing, 2))
    served = [_meter(1)]
    if change == "skip-nonce":
        record["nonce"] += 1
    elif change == "amount-low":
        record["amount"] -= 1
    elif change == "units-low":
        record["units"] -= 1
    elif change == "other-query":
        served = [_meter(99)]
    elif change == "epoch-back":
        record["epoch"] = 1
    elif change == "other-server":
        record["server"] = crypto.address(crypto.public_from_private(_priv("other")))
    elif change == "other-network":
        record["network"] = 7
    else:
        record["note"] = "x"
    env = qf.attest(record, client_acc.priv, author_field="client")
    with pytest.raises(ReceiptError):
        book.receive(env, served)


def test_a_bad_signature_is_caught_by_the_sample_and_refuses_the_client():
    _, _, client, book = _pair(sample_bps=10_000)
    env = client.pay([_meter(0)], epoch=1)
    forged = Attestation(env.record, env.author_pub, client.pay([_meter(1)], epoch=1).sig)
    with pytest.raises(ReceiptError, match="bad-signature"):
        book.receive(forged, [_meter(0)])
    with pytest.raises(ReceiptError, match="refused"):
        book.receive(env, [_meter(0)])


def test_the_credit_limit_forces_a_check_whatever_the_sample():
    _, _, client, book = _pair(sample_bps=0, credit=3 * qf.DEFAULT_FINAL_FEE)
    states = [book.receive(client.pay([_meter(i)], epoch=1), [_meter(i)]) for i in range(8)]
    assert states == ["received"] * 3 + ["sampled"] + ["received"] * 3 + ["sampled"]


# -- settlement: one Knit per checkpoint -----------------------------------------------------


def test_settle_once_per_checkpoint_as_one_knit():
    client_acc, server, client, book = _pair()
    for i in range(10):
        book.receive(client.pay([_meter(i)], epoch=5), [_meter(i)])
    s = settle_local(book, client_acc, server, epoch=5, timestamp=1)
    assert s.amount == 10 * qf.DEFAULT_FINAL_FEE and s.knit.amount == s.amount
    assert server.balance(NATIVE) == s.amount
    assert settle_local(book, client_acc, server, epoch=5, timestamp=2) is None   # same checkpoint
    for i in range(10, 13):
        book.receive(client.pay([_meter(i)], epoch=6), [_meter(i)])
    s2 = settle_local(book, client_acc, server, epoch=6, timestamp=3)
    assert s2.amount == 3 * qf.DEFAULT_FINAL_FEE
    assert server.balance(NATIVE) == 13 * qf.DEFAULT_FINAL_FEE


def test_free_answers_settle_nothing():
    client_acc, server, client, book = _pair()
    for i in range(5):
        book.receive(client.pay([_meter(i, CACHED)], epoch=1), [_meter(i, CACHED)])
    assert settle_local(book, client_acc, server, epoch=1, timestamp=1) is None
    assert server.balance(NATIVE) == 0


def test_an_unchecked_forged_latest_receipt_falls_back_to_the_last_checked_one():
    client_acc, server, client, book = _pair(sample_bps=0, credit=10**12)
    good = client.pay([_meter(0)], epoch=1)
    book.receive(good, [_meter(0)])
    book.channels[client.pub].checked = good
    nxt = client.pay([_meter(1)], epoch=1)
    forged = Attestation(nxt.record, nxt.author_pub, good.sig)
    assert book.receive(forged, [_meter(1)]) == "received"
    s = settle_local(book, client_acc, server, epoch=1, timestamp=1)
    assert s.amount == qf.DEFAULT_FINAL_FEE and book.channels[client.pub].refused


def test_an_unfunded_escrow_settles_nothing():
    client_acc, server, client, book = _pair(balance=500)
    book.receive(client.pay([_meter(0)], epoch=1), [_meter(0)])
    with pytest.raises(ValueError):
        settle_local(book, client_acc, server, epoch=1, timestamp=1)
    assert book.channels[client.pub].settled_amount == 0 and server.balance(NATIVE) == 0


def test_distribution_pays_origin_and_attesters_and_refuses_a_burn():
    client_acc, server, client, _ = _pair()
    book = ReceiptBook(server.pub, seed=SEED, split=FeeSplit(origin_bps=2_000, attester_bps=1_000))
    for i in range(10):
        book.receive(client.pay([_meter(i)], epoch=1), [_meter(i)])
    origin, atts = _account("origin"), [_account(f"att{i}") for i in range(2)]
    s = settle_local(book, client_acc, server, epoch=1, timestamp=1, attesters=2)
    distribute_local(s, server, origin=origin, attesters=atts, timestamp=2)
    assert origin.balance(NATIVE) == 2_000 and [a.balance(NATIVE) for a in atts] == [500, 500]
    assert server.balance(NATIVE) == 10_000 - 3_000
    burning = qf.Settlement(s.client_pub, 2, s.receipt, 100, s.knit, FeeSplit(burn_bps=100).split(100))
    with pytest.raises(ValueError, match="owner decision"):
        distribute_local(burning, server, timestamp=3)


# -- the hard rule: query fees never mint ----------------------------------------------------


def test_self_generated_query_volume_creates_no_supply():
    """One owner is client, server, origin and attester. Every checkpoint it pays itself."""
    client_acc, server, client, book = _pair(balance=10**8)
    origin, atts = _account("own-origin"), [_account(f"own-att{i}") for i in range(3)]
    book.split = FeeSplit(origin_bps=1_000, attester_bps=1_000)
    wallets = [client_acc, server, origin, *atts]
    supply = sum(w.balance(NATIVE) for w in wallets)
    treasury = Treasury()
    knits, n = set(), 0
    for epoch in range(1, 21):
        for _ in range(50):
            batch = [_meter(n)]
            book.receive(client.pay(batch, epoch=epoch), batch)
            n += 1
        s = settle_local(book, client_acc, server, epoch=epoch, timestamp=epoch, attesters=3)
        knits.add(s.knit.id)
        knits.update(k.id for k in distribute_local(s, server, origin=origin, attesters=atts,
                                                    timestamp=epoch))
        assert sum(w.balance(NATIVE) for w in wallets) == supply   # every step a transfer
    assert server.balance(NATIVE) > 0 and treasury.total_minted == 0
    assert len(knits) == 20 * 5   # one settlement Knit per checkpoint, plus the four shares
    for w in wallets:   # no coinbase: every fiber after genesis is one of those Knits
        assert {f.knit for f in w.braid.fibers[1:]} <= knits


def test_a_receipt_never_counts_as_metered_work():
    _, _, client, _ = _pair()
    env = client.pay([_meter(0)], epoch=1)
    counted = counted_attestations([env], issuance_cid="x", job_cid="y", job_digest="z",
                                   owner_of={env.record["client"]: "owner"}, excluded=set())
    assert counted == {}


def test_the_query_fee_module_never_reaches_the_mint():
    tree = ast.parse(Path(qf.__file__).read_text())
    names = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
             for alias in node.names}
    assert names & {"Treasury", "EmissionPolicy", "Issuance", "metered_units",
                    "attest_useful_work"} == set()
    called = {node.func.attr for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
    assert called & {"reward_verified_work", "release", "_coinbase", "credit_issuance"} == set()
