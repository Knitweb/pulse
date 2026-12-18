#!/usr/bin/env python3
"""Profile the node's hot paths: wall time and call counts on fixed synthetic workloads.

Run it before and after a change to see what a change cost or saved::

    PYTHONPATH=src python3 tools/bench_hotpaths.py                  # table
    PYTHONPATH=src python3 tools/bench_hotpaths.py --json before.json
    PYTHONPATH=src python3 tools/bench_hotpaths.py --compare before.json

Every workload is built from one seeded ``random.Random`` and deterministic keys, so two
runs measure the same bytes. (ECDSA signatures are randomised by OpenSSL; that moves no
timing.) Per hot path it reports

* the best and the median wall time of ``--reps`` runs. Each run starts from fresh node
  state and empty verification caches, so a repeated run never rides on the last one;
* the call counts of one ``cProfile`` run (stdlib): top-level ``canonical`` encode, decode
  and cid calls, ``crypto.verify``, and the native ECDSA verify, public-key parse, private-key
  derivation and SHA-256 calls underneath. Call counts, unlike wall time, do not depend on the
  machine, so they are the figure to compare between machines.

Hot paths: canonical encode / decode / CID, signature verify (one arrival and the same
signatures arriving three times), attestation ingest and ``knit-finalize`` over the node's
wire handlers (#389), Erlay reconcile (#399), feed validation, Knit validation, applying
received Knits, and signing: a feed head, the two signatures of a Knit (``AccountNode``),
a witness debit attestation (``DebitWitness``) and a fabric record message (``FabricNode``).

Stdlib only, apart from the package itself. Timings never gate CI; a smoke test only checks
that the script still runs on tiny workloads.
"""

from __future__ import annotations

import argparse
import cProfile
import hashlib
import json
import pstats
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from knitweb.core import canonical, crypto  # noqa: E402
from knitweb.fabric import feed as feedmod  # noqa: E402
from knitweb.ledger import knitweb as kw  # noqa: E402
from knitweb.ledger.finality import DebitWitness, FinalityPolicy  # noqa: E402
from knitweb.ledger.knit import build as build_knit, sign_from, sign_to  # noqa: E402
from knitweb.ledger.node import AccountNode  # noqa: E402
from knitweb.fabric.node import FabricNode  # noqa: E402
from knitweb.p2p import AsyncioP2PNode  # noqa: E402
from knitweb.p2p import reconcile  # noqa: E402
from knitweb.p2p.wire import attestation_to_record, knit_to_record  # noqa: E402

SEED = 20261218
FORMULAS = ["C6H12O6", "C8H10N4O2", "H2O", "C2H6O", "C9H8O4", "NaCl"]
TAGS = ["mass", "formula", "adduct", "ms2", "nmr", "source", "curated", "draft"]

# What a call-count column counts: (label, predicate on the cProfile function name).
COUNTERS = [
    ("encode", lambda f, n: n == "encode" and f.endswith("core/canonical.py")),
    ("decode", lambda f, n: n == "decode" and f.endswith("core/canonical.py")),
    ("cid", lambda f, n: n == "cid" and f.endswith("core/canonical.py")),
    ("verify", lambda f, n: n == "verify" and f.endswith("core/crypto.py")),
    ("ec_verify", lambda f, n: "'verify' of" in n and "ECPublicKey" in n),
    ("key_parse", lambda f, n: "ec.from_public_bytes" in n),
    ("key_derive", lambda f, n: "ec.derive_private_key" in n),
    ("sha256", lambda f, n: "openssl_sha256" in n or "'sha256'" in n),
]


def _clear_caches() -> None:
    """Empty the verification caches when the package has them (older checkouts do not)."""
    getattr(crypto, "clear_caches", lambda: None)()


# ---------------------------------------------------------------------------
# Workloads
# ---------------------------------------------------------------------------

def _keypair(i: int) -> tuple[str, str]:
    priv = hashlib.sha256(f"bench:key:{i}".encode()).hexdigest()
    return priv, crypto.public_from_private(priv)


def make_records(n: int, rng: random.Random) -> list[dict]:
    """``n`` records shaped like a fabric knowledge item (~230 canonical bytes each)."""
    authors = [crypto.address(_keypair(i)[1]) for i in range(8)]
    return [
        {
            "kind": "knowledge",
            "author": authors[i % len(authors)],
            "subject": f"molecule:{rng.getrandbits(64):016x}",
            "claims": [
                {"p": "mass", "v": rng.randrange(10**6), "u": "mDa"},
                {"p": "formula", "v": rng.choice(FORMULAS)},
            ],
            "ts": 1_700_000_000 + i,
            "tags": [rng.choice(TAGS) for _ in range(3)],
            "meta": {"src": "bench", "rev": rng.randrange(8), "ok": True, "parent": None},
            "blob": rng.randbytes(32),
        }
        for i in range(n)
    ]


def make_signed(n: int, n_keys: int, rng: random.Random) -> list[tuple[str, bytes, str]]:
    """``n`` distinct valid ``(pub, message, signature)`` triples from ``n_keys`` keys."""
    keys = [_keypair(1000 + i) for i in range(n_keys)]
    out = []
    for i in range(n):
        priv, pub = keys[i % n_keys]
        msg = canonical.encode({"n": i, "salt": rng.getrandbits(64)})
        out.append((pub, msg, crypto.sign(priv, msg)))
    return out


def make_signed_knits(n: int) -> tuple[list, AccountNode, str]:
    """``n`` fully signed Knits from one sender to one receiver; the receiver's account."""
    s_priv, s_pub = _keypair(2000)
    r_priv, r_pub = _keypair(2001)
    knits = []
    for i in range(n):
        k = build_knit(s_pub, r_pub, "PLS", 1 + i % 7, i, 1_700_000_000 + i)
        knits.append(sign_to(sign_from(k, s_priv), r_priv))
    return knits, r_priv, r_pub


# ---------------------------------------------------------------------------
# Hot paths. Each returns (setup, run): ``setup()`` builds fresh state outside the timed
# region, ``run(state)`` is the timed region.
# ---------------------------------------------------------------------------

def path_encode(args, rng):
    records = make_records(args.records, rng)
    return (lambda: records), lambda recs: [canonical.encode(r) for r in recs]


def path_decode(args, rng):
    blobs = [canonical.encode(r) for r in make_records(args.records, rng)]
    return (lambda: blobs), lambda bs: [canonical.decode(b) for b in bs]


def path_cid(args, rng):
    records = make_records(args.records, rng)
    return (lambda: records), lambda recs: [canonical.cid(r) for r in recs]


def path_verify_cold(args, rng):
    items = make_signed(args.attestations, 50, rng)

    def run(items):
        ok = sum(1 for pub, msg, sig in items if crypto.verify(pub, msg, sig))
        assert ok == len(items)

    return (lambda: items), run


def path_verify_redelivered(args, rng):
    items = make_signed(args.attestations, 50, rng)

    def run(items):
        ok = 0
        for _ in range(3):  # the same signatures arrive via three peers or relays
            ok += sum(1 for pub, msg, sig in items if crypto.verify(pub, msg, sig))
        assert ok == 3 * len(items)

    return (lambda: items), run


def path_attestation_ingest(args, rng):
    """Debit attestations delivered to a node through its wire handler (#389).

    ``attestations`` attestations: ``attestations // 10`` pending Knits, each attested by 10
    witnesses, the quorum being all 10. Nine of the ten arrive twice (a second peer or relay
    forwards them); the tenth completes the quorum and confirms the credit.
    """
    n_witnesses = 10
    n_knits = max(1, args.attestations // n_witnesses)
    knits, r_priv, r_pub = make_signed_knits(n_knits)
    s_pub = knits[0].from_pub
    witness_privs = [_keypair(3000 + i)[0] for i in range(n_witnesses)]
    witnesses = [
        DebitWitness(p, genesis={s_pub: {"PLS": 10**9}}) for p in witness_privs
    ]
    policy = FinalityPolicy([w.pub for w in witnesses], quorum=n_witnesses)
    # Attest in nonce order (a witness refuses a gap), then lay the deliveries out per Knit.
    per_knit = [[w.attest_debit(k) for w in witnesses] for k in knits]
    deliveries = []
    for atts in per_knit:
        for j, att in enumerate(atts):
            msg = {"kind": "attestation", "attestation": attestation_to_record(att)}
            deliveries.append(msg)
            if j < n_witnesses - 1:
                deliveries.append(msg)  # forwarded by a second peer
    n_attestations = n_knits * n_witnesses

    def setup():
        acct = AccountNode(priv=r_priv, pub=r_pub, finality=policy)
        for k in knits:
            acct.apply_received(k)
        return AsyncioP2PNode(account=acct), acct

    def run(state):
        node, acct = state
        statuses = [node._handle_attestation(m)["status"] for m in deliveries]
        assert not acct.pending, "every Knit should have been confirmed"
        assert statuses.count("confirmed") == n_knits
        assert statuses.count("duplicate") == n_knits * (n_witnesses - 1)
        assert len(deliveries) >= n_attestations

    return setup, run


def path_reconcile(args, rng):
    n, diff = args.records, max(1, args.records // 100)
    cids = [canonical.cid(r) for r in make_records(n + diff, rng)]
    a = cids[:n]
    b = cids[diff:n] + cids[n:]  # each side holds `diff` CIDs the other lacks

    def run(_):
        out = reconcile.reconcile_pair(a, b)
        assert len(out["a_missing"]) == diff and len(out["b_missing"]) == diff

    return (lambda: None), run


def path_feed_validate(args, rng):
    entries = make_records(args.records, rng)
    priv, _ = _keypair(4000)
    f = feedmod.Feed(priv)
    longer = f.extend(entries)
    short = feedmod.Feed(priv)
    short_head = short.extend(entries[: args.records // 2])

    def run(_):
        assert feedmod.verify_entries(longer, entries)
        assert not feedmod.check_prefix_conflict(short_head, longer, entries)

    return (lambda: None), run


def path_knit_validate(args, rng):
    knits, _, _ = make_signed_knits(args.attestations)

    def run(ks):
        assert all(kw.validate_knit(k)[0] for k in ks)

    return (lambda: knits), run


def path_knit_apply(args, rng):
    knits, r_priv, r_pub = make_signed_knits(args.attestations)

    def setup():
        return AccountNode(priv=r_priv, pub=r_pub), [
            # a wire-parsed Knit is a fresh object on every arrival
            type(k)(**{f: getattr(k, f) for f in k.__dataclass_fields__}) for k in knits
        ]

    def run(state):
        acct, ks = state
        for k in ks:
            acct.apply_received(k)
        assert len(acct.pending) == len(ks)

    return setup, run


def path_knit_finalize(args, rng):
    """Fully signed Knits arriving at a node as ``knit-finalize`` messages: the handler
    validates the Knit, then the account validates it again while applying it."""
    knits, r_priv, r_pub = make_signed_knits(args.attestations)
    msgs = [{"kind": "knit-finalize", "knit": knit_to_record(k)} for k in knits]

    def setup():
        return AsyncioP2PNode(account=AccountNode(priv=r_priv, pub=r_pub))

    def run(node):
        statuses = [node._handle_knit_finalize(m)["kind"] for m in msgs]
        assert statuses.count("knit-finalized") == len(msgs)

    return setup, run


def path_feed_append(args, rng):
    entries = make_records(200, rng)
    priv, _ = _keypair(4001)

    def setup():
        return feedmod.Feed(priv)

    def run(f):
        for e in entries:  # a head is minted (signed) per append
            f.append(e)

    return setup, run


def path_account_sign(args, rng):
    """The sender and receiver signature of a Knit, through ``AccountNode.propose`` / ``accept``."""
    s_priv, s_pub = _keypair(2000)
    r_priv, r_pub = _keypair(2001)

    def setup():
        return AccountNode(priv=s_priv, pub=s_pub), AccountNode(priv=r_priv, pub=r_pub)

    def run(state):
        sender, receiver = state
        for i in range(args.attestations):  # two signatures per Knit
            receiver.accept(sender.propose(r_pub, "PLS", 1 + i % 7, 1_700_000_000 + i))

    return setup, run


def path_witness_sign(args, rng):
    """One debit attestation per sender nonce, signed by a ``DebitWitness`` (no Knit checks)."""
    _, s_pub = _keypair(2000)
    _, r_pub = _keypair(2001)
    w_priv, _ = _keypair(3000)

    def setup():
        return DebitWitness(w_priv, genesis={s_pub: {"PLS": 10**9}})

    def run(w):
        for i in range(args.attestations):
            w.debit(s_pub, w.network, i, f"bench:subject:{i}", "PLS", 1, to_pub=r_pub)

    return setup, run


def path_fabric_sign(args, rng):
    """The signed ``fabric-record`` message a ``FabricNode`` builds for each record it weaves."""
    records = make_records(args.attestations, rng)
    priv, _ = _keypair(4002)

    def setup():
        return FabricNode(priv=priv)

    def run(node):
        for r in records:
            node._signed_record_msg(r)

    return setup, run


PATHS = [
    ("canonical.encode", path_encode, "records"),
    ("canonical.decode", path_decode, "records"),
    ("canonical.cid", path_cid, "records"),
    ("verify, 1 arrival each", path_verify_cold, "attestations"),
    ("verify, 3 arrivals each", path_verify_redelivered, "attestations"),
    ("attestation ingest (wire handler)", path_attestation_ingest, "attestations"),
    ("reconcile_pair", path_reconcile, "records"),
    ("feed verify_entries + prefix check", path_feed_validate, "records"),
    ("validate_knit", path_knit_validate, "attestations"),
    ("AccountNode.apply_received", path_knit_apply, "attestations"),
    ("knit-finalize ingest (wire handler)", path_knit_finalize, "attestations"),
    ("Feed.append (sign head each)", path_feed_append, None),
    ("AccountNode.propose + accept (2 signatures)", path_account_sign, "attestations"),
    ("DebitWitness.debit (sign each)", path_witness_sign, "attestations"),
    ("FabricNode signed record message", path_fabric_sign, "attestations"),
]


# ---------------------------------------------------------------------------
# Measurement
# ---------------------------------------------------------------------------

def measure(setup, run, reps: int) -> dict:
    times = []
    for _ in range(reps):
        _clear_caches()
        state = setup()
        t0 = time.perf_counter()
        run(state)
        times.append(time.perf_counter() - t0)
    _clear_caches()
    state = setup()
    prof = cProfile.Profile()
    prof.enable()
    run(state)
    prof.disable()
    counts = dict.fromkeys((label for label, _ in COUNTERS), 0)
    for (filename, _line, name), stat in pstats.Stats(prof).stats.items():
        for label, match in COUNTERS:
            if match(filename.replace("\\", "/"), name):
                counts[label] += stat[1]  # total calls, recursion included
    return {
        "best_ms": round(min(times) * 1000, 2),
        "median_ms": round(statistics.median(times) * 1000, 2),
        "calls": counts,
    }


def run_all(args) -> dict:
    results = {}
    for name, factory, _size in PATHS:
        if args.only and args.only not in name:
            continue
        rng = random.Random(SEED)
        setup, run = factory(args, rng)
        results[name] = measure(setup, run, args.reps)
        print(f"  measured {name}", file=sys.stderr)
    return results


def _fmt_calls(calls: dict) -> str:
    return ", ".join(f"{k} {v}" for k, v in calls.items() if v) or "-"


def print_table(results: dict, args) -> None:
    print(f"records={args.records} attestations={args.attestations} reps={args.reps} "
          f"seed={SEED} python={sys.version.split()[0]}\n")
    print("| hot path | best ms | median ms | calls (one profiled run) |")
    print("|---|---:|---:|---|")
    for name, r in results.items():
        print(f"| {name} | {r['best_ms']:.1f} | {r['median_ms']:.1f} | {_fmt_calls(r['calls'])} |")


def print_compare(before: dict, after: dict) -> None:
    print("| hot path | before ms | after ms | speedup | calls before | calls after |")
    print("|---|---:|---:|---:|---|---|")
    for name, a in after.items():
        b = before.get(name)
        if b is None:
            continue
        speedup = b["best_ms"] / a["best_ms"] if a["best_ms"] else float("inf")
        print(f"| {name} | {b['best_ms']:.1f} | {a['best_ms']:.1f} | {speedup:.2f}x | "
              f"{_fmt_calls(b['calls'])} | {_fmt_calls(a['calls'])} |")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--records", type=int, default=10_000, help="records / CIDs per workload")
    ap.add_argument("--attestations", type=int, default=1_000,
                    help="attestations and Knits per workload")
    ap.add_argument("--reps", type=int, default=5, help="timed repetitions per hot path")
    ap.add_argument("--only", metavar="TEXT", help="run only the hot paths whose name contains TEXT")
    ap.add_argument("--json", metavar="FILE", help="also write the raw results to FILE")
    ap.add_argument("--compare", metavar="FILE",
                    help="print a before/after table against results saved with --json")
    args = ap.parse_args(argv)
    results = run_all(args)
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n")
    if args.compare:
        print_compare(json.loads(Path(args.compare).read_text()), results)
    else:
        print_table(results, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
