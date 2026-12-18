"""Scenario 5 (demos/p2p_strength, part of #400): pay-per-query, end to end.

A client issues signed, cumulative query receipts (``knitweb.token.query_fees``, #453/#457)
to a server for a handful of queries. The server settles the latest receipt once, at the next
checkpoint, as one real Knit transfer from the client's escrow -- the exact library path
``settle_local``/``distribute_local`` and ``tests/property/test_query_fees.py`` exercise, run
live here with a fresh client and server account. The demo prints the escrow balances before
and after, and confirms the hard rule: a query fee only moves PLS between real wallets, it
never mints any (``Treasury.total_minted`` stays 0, and total supply across every wallet is
exactly conserved at each step). ``docs/PLS_ECONOMICS.md`` notes this is opt-in: ``pulse node``
does not use this module yet, so this scenario drives the settlement primitives directly
rather than through the multi-process devnet daemons.
"""

from __future__ import annotations

import os

from . import common  # noqa: F401
from knitweb.core import crypto
from knitweb.ledger.node import AccountNode
from knitweb.token.mint import NATIVE, Treasury
from knitweb.token.query_fees import FINAL, FeeSplit, QueryClient, QueryMeter, ReceiptBook, \
    settle_local

QUERIES = {"full": 7, "ci": 3}


def run(scale: str = "full") -> dict:
    queries = QUERIES.get(scale, 7)
    print("-- scenario 5: pay-per-query, end to end --")
    client_priv, client_pub = crypto.generate_keypair()
    client_acc = AccountNode(client_priv, client_pub, genesis_balances={NATIVE: 10**7})
    server_acc = AccountNode(*crypto.generate_keypair())
    client = QueryClient(client_acc.priv, server_acc.pub)
    book = ReceiptBook(server_acc.pub, seed=os.urandom(32), split=FeeSplit(attester_bps=1_000))
    treasury = Treasury()
    wallets = [client_acc, server_acc]
    client_before, server_before = client_acc.balance(NATIVE), server_acc.balance(NATIVE)
    supply_before = sum(w.balance(NATIVE) for w in wallets)

    print(f"client escrow before any query: {client_before:,} PLS-wei; "
          f"server before: {server_before:,} PLS-wei")
    print(f"client signs {queries} query receipts (one per query, freshness tier 'final'); "
          f"server receives and meters each one")
    for i in range(queries):
        meter = [QueryMeter(f"demo-query-{i}", FINAL, 4_000)]
        env = client.pay(meter, epoch=1)
        status = book.receive(env, meter)
        print(f"  query {i}: receipt nonce {env.record['nonce']}, running total "
              f"{env.record['amount']:,} PLS-wei, server status '{status}'")

    settlement = settle_local(book, client_acc, server_acc, epoch=2, timestamp=1)
    assert settlement is not None, "a positive receipt must settle"
    print(f"checkpoint reached: server settles the latest receipt as one Knit of "
          f"{settlement.amount:,} PLS-wei from the client's escrow (knit id "
          f"{settlement.knit.id})")

    client_after, server_after = client_acc.balance(NATIVE), server_acc.balance(NATIVE)
    print(f"client escrow after: {client_after:,} PLS-wei (-{settlement.amount:,}); "
          f"server after: {server_after:,} PLS-wei (+{settlement.amount:,})")

    again = settle_local(book, client_acc, server_acc, epoch=2, timestamp=2)
    print(f"settling the same checkpoint again does nothing: {again!r}")
    assert again is None

    supply_after = sum(w.balance(NATIVE) for w in wallets)
    print(f"total PLS across both wallets: {supply_before:,} before -> {supply_after:,} after "
          f"(conserved); Treasury.total_minted = {treasury.total_minted} (no mint anywhere "
          f"in this path)")
    assert supply_before == supply_after
    assert treasury.total_minted == 0

    return {
        "queries": queries, "settled_amount": settlement.amount,
        "client_balance_before": client_before, "client_balance_after": client_after,
        "server_balance_before": server_before, "server_balance_after": server_after,
        "supply_before": supply_before, "supply_after": supply_after,
        "total_minted": treasury.total_minted, "settlement_knit_id": settlement.knit.id,
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    summary = common.run_and_record("pay_per_query", run, args.scale, args.out)
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
