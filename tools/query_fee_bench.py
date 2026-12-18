#!/usr/bin/env python3
"""CPU cost of metering a query with signed receipts, against the query itself (#453).

    python tools/query_fee_bench.py            # the table in docs/PLS_ECONOMICS.md, "Query fees"

A cheap query is a lookup of the latest head of a feed plus the canonical bytes of the answer
and the query's CID. Metering adds three costs:

* the client signs one cumulative receipt per batch of answers;
* the server checks its continuity, and verifies its signature on a sample (5%) or when the
  unchecked credit runs out;
* once per checkpoint, the server fully verifies the latest receipt and settles one Knit.

Signature checks are cold: the caches of ``core.crypto`` are emptied first. Times are medians.
"""

from __future__ import annotations

import argparse
import hashlib
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from knitweb.core import canonical, crypto  # noqa: E402
from knitweb.fabric.feed import Feed  # noqa: E402
from knitweb.ledger.node import AccountNode  # noqa: E402
from knitweb.p2p.wire import feed_head_to_record  # noqa: E402
from knitweb.token.mint import NATIVE  # noqa: E402
from knitweb.token.query_fees import (  # noqa: E402
    DEFAULT_SAMPLE_BPS,
    FINAL,
    QueryClient,
    QueryMeter,
    ReceiptBook,
    settle_local,
)

BATCHES = (1, 10, 100)


def _priv(tag: str) -> str:
    return hashlib.sha256(f"query-fee-bench:{tag}".encode()).hexdigest()


def median_us(fn, repeat: int, *, cold: bool = False) -> float:
    times = []
    for _ in range(repeat):
        if cold:
            crypto.clear_caches()
        start = time.perf_counter()
        fn()
        times.append(time.perf_counter() - start)
    return statistics.median(times) * 1e6


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeat", type=int, default=300)
    args = ap.parse_args(argv)

    feeds = {}
    for i in range(1_000):
        feed = Feed(_priv(f"feed{i}"))
        feeds[feed.head().feed] = feed_head_to_record(feed.append({"kind": "reading", "i": i}))
    keys = sorted(feeds)
    counter = iter(range(10**9))

    def cheap_query():
        query = {"kind": "latest-head", "feed": keys[next(counter) % len(keys)]}
        canonical.cid(query)
        return canonical.encode(feeds[query["feed"]])

    query_us = median_us(cheap_query, args.repeat * 10)
    answer_bytes = len(cheap_query())

    client_acc = AccountNode(_priv("client"), crypto.public_from_private(_priv("client")),
                             genesis_balances={NATIVE: 10**15})
    server_acc = AccountNode(_priv("server"), crypto.public_from_private(_priv("server")))

    print(f"cheap query (latest head of one of {len(keys):,} feeds, {answer_bytes} B answer): "
          f"{query_us:.1f} us")
    print()
    share = DEFAULT_SAMPLE_BPS / 10_000
    print("| answers per receipt | client: sign a receipt | server: continuity check of a receipt "
          "| server: signature check (cold) | server per answer, "
          f"{DEFAULT_SAMPLE_BPS / 100:.0f}% sampled | client per answer "
          "| server per answer vs. the cheap query |")
    print("|---|---|---|---|---|---|---|")
    for batch in BATCHES:
        client = QueryClient(client_acc.priv, server_acc.pub)
        book = ReceiptBook(server_acc.pub, seed=b"\x01" * 32, sample_bps=0, credit=10**18)
        n = iter(range(10**9))

        def meters():
            return [QueryMeter(f"q{next(n)}", FINAL, answer_bytes) for _ in range(batch)]

        pending = []

        def sign():
            m = meters()
            pending.append((client.pay(m, epoch=1), m))

        sign_us = median_us(sign, args.repeat)
        envs = iter(pending)
        check_us = median_us(lambda: book.receive(*next(envs)), len(pending))
        env = pending[-1][0]
        verify_us = median_us(lambda: env.verify(author_field="client"), args.repeat, cold=True)
        server = (check_us + verify_us * share) / batch
        print(f"| {batch} | {sign_us:.0f} us | {check_us:.0f} us | {verify_us:.0f} us "
              f"| {server:.1f} us | {sign_us / batch:.1f} us | {server / query_us:.2f}x |")

    client = QueryClient(client_acc.priv, server_acc.pub)
    book = ReceiptBook(server_acc.pub, seed=b"\x01" * 32, sample_bps=0, credit=10**18)
    epochs = iter(range(1, 10**9))

    def settle():
        epoch = next(epochs)
        m = [QueryMeter(f"s{epoch}", FINAL, answer_bytes)]
        book.receive(client.pay(m, epoch=epoch), m)
        crypto.clear_caches()
        start = time.perf_counter()
        settle_local(book, client_acc, server_acc, epoch=epoch, timestamp=epoch)
        return time.perf_counter() - start

    settle_us = statistics.median(settle() for _ in range(max(20, args.repeat // 10))) * 1e6
    print()
    print(f"settlement, once per checkpoint per client: full receipt check plus one Knit "
          f"(both signatures, both braids): {settle_us:.0f} us")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
