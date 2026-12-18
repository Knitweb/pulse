# p2p strength demos

Five scripted, reproducible scenarios that run the project's real, already-merged code paths
on the local multi-node devnet harness (`tools/devnet`), part of the protocol-maturity epic
(#400). Each one starts several real `pulse node` daemons (or, for scenario 5, two real wallet
accounts) as local processes or asyncio tasks, drives them exactly as the project's own devnet
tests do, and prints the real numbers it measured as it goes -- not claims, not mocked data,
not numbers pasted from an earlier run.

**This is a local demo harness, not a public testnet.** Everything runs on `127.0.0.1`. There
is no network exposure, no deployment, and nothing here is public beyond this repository.

## Running it

```
python -m demos.p2p_strength.run_all                  # all five, full scale (a few minutes)
python -m demos.p2p_strength.run_all --scale ci       # small N, few epochs (CI-sized, ~1 minute)
python -m demos.p2p_strength.run_all --only pay_per_query,light_client_proof
python -m demos.p2p_strength.scenario_finality_partition   # one scenario on its own
```

Scenario 4 also needs a `node` binary on `PATH` (it runs `web/lightnode.js` under Node.js
directly, as a separate process). Install the package first: `pip install -e ".[dev,test]"`.

Every run writes a plain-text transcript and a small `summary.json` to `transcripts/`. The
ones in this repository are committed so the headline numbers below can be read without
running anything; pass `--out DIR` to write elsewhere instead of overwriting them. A re-run
gives different exact numbers (this is live timing and live process measurement), but the
same shape and the same conclusions.

## The five scenarios

**1. Finality under partition and recovery** (`scenario_finality_partition.py`). A 7-node
devnet runs the real finality gadget (`docs/FINALITY.md`) with checkpoints every 400&nbsp;ms.
The chaos proxy splits the network 5 (meets the quorum of 5) against 2; the majority keeps
finalising checkpoints while the minority stalls flat, with no quorum of its own. Healing the
partition lets the minority catch up on the checkpoints it missed (the catch-up path of #450)
and vote again, with the majority's checkpoints recognising its votes and no node ever holding
slashing evidence. Committed transcript: the majority finalised 2 more epochs while partitioned
(epoch 2 &rarr; 4), the minority stayed flat at epoch 2, and once healed every one of the 7
nodes converges on the same finalised epoch (6) with 0 pieces of evidence anywhere.

**2. Cooperative verification savings, live** (`scenario_coop_verification.py`). The same
workload -- 10 nodes each weaving 50 records into the fabric, 500 records total -- runs twice
on a fresh devnet: cooperative verification (`docs/COOPERATIVE_VERIFICATION.md`, #430/#435/
#446) off, then on. With coop on, each node checks only its assigned share of author
signatures (replication `r`, a quorum `k` and a small spot check) and weaves the rest once the
assigned verifiers' batches arrive; a forged record is injected in both runs and never held by
either. The real ECDSA/ECDH counts of every node process are printed live. Committed
transcript: per node, mean record-path signature checks fell from 451.5 to 221.5 (49% of the
off case), and all public-key operations of the process from 480.9 to 251.2 (52%); every one
of the 500 records ended up on every node in both runs, and the forged record ended up on
none. (At a much smaller N the per-record share plus spot check leaves little room to save on
checks; the committed transcript and `--scale full` use N=10 so the saving is real and visible.
The reduced-scale CI run checks only correctness: every record everywhere, no forged record
held, no parked records -- not the ratio.)

**3. A node dies and comes back via snapshot, not replay**
(`scenario_fast_sync_rejoin.py`). One of 4 real devnet daemons is killed with `SIGKILL` (no
clean shutdown, no final save) after real payer transfers have been witnessed and many
checkpoint epochs finalised without it. A late joiner then reaches the exact same witness view
two ways, both over the real wire protocol against the live daemons: a full replay of the
finalised checkpoint chain plus every record behind it, and a fast sync (`#460`/`#467`)
anchored at a finalised state snapshot with a short catch-up above it -- the same paths
`tools/snapshot_bench.py` and `tests/devnet/test_devnet_fast_sync.py` already exercise, run
live here. Committed transcript: after 30 finalised epochs and 80 witnessed transfers, replay
took 95,031 bytes and 112&nbsp;ms; fast sync took 15,302 bytes (16% of that) and 7&nbsp;ms (6%
of that), ending with an identical witness view either way.

**4. A light client verifies a claim it never synced** (`scenario_light_client_proof.py`,
`light_client_verify.mjs`). A real devnet node's checkpoints commit to a real `StateTree`
(`knitweb.fabric.finality_proof`, #453/#455) holding one demo record, instead of the bare
marker `pulse node` uses by default (`docs/LIGHT_CLIENT.md` notes the daemon does not wire
this up on its own yet, so this is opt-in on the devnet config, off by default). A separate
Node.js process, using the project's own `web/lightnode.js` browser code and not the Python
implementation, asks that node's control port directly for a finality proof of the record and
verifies the whole thing itself: the quorum link, the witness-set id it is pinned to out of
band, and the Merkle path, over real secp256k1 signatures from the devnet's own witness keys.
It also asks for the same proof over a tampered item and shows `web/lightnode.js` refuse it.
Committed transcript: a 1,649-byte proof verified in 10.1&nbsp;ms with 3 of 4 witness
signatures checked, concluding "this record is final as of epoch 2"; the tampered item was
refused with reason `bad-path`.

**5. Pay-per-query, end to end** (`scenario_pay_per_query.py`). A client signs cumulative
query receipts (`knitweb.token.query_fees`, #453/#457) for a handful of queries; the server
settles the latest receipt once, at the next checkpoint, as one real Knit transfer from the
client's escrow -- the exact `settle_local`/`distribute_local` path the library's own tests
exercise, run live here with two fresh accounts. `docs/PLS_ECONOMICS.md` notes this module is
opt-in and that `pulse node` does not use it yet, so this scenario drives the settlement
primitives directly rather than through the multi-process devnet daemons used by the other
four. Committed transcript: 7 queries settle as one 7,000 PLS-wei Knit, client escrow
10,000,000 &rarr; 9,993,000, server 0 &rarr; 7,000, total supply across both wallets unchanged
at 10,000,000, and `Treasury.total_minted == 0` -- a query fee moves PLS, it never mints it.

## What's new versus the existing devnet tests

Scenarios 1, 2 and 3 run existing, already-merged devnet code paths exactly as
`tests/devnet/test_devnet_catch_up.py`, `tests/devnet/test_devnet_coop.py` and
`tests/devnet/test_devnet_fast_sync.py`/`tools/snapshot_bench.py` already do; this suite only
adds the narration, transcripts and a single entry point. Scenario 5 is the library path
`tests/property/test_query_fees.py` exercises, narrated the same way.

Scenario 4 needed one small, additive, opt-in piece that did not exist yet: a way to ask a
*running* devnet node for a finality proof at all (`docs/LIGHT_CLIENT.md`, "Limits", notes
there is no wire message for this yet). `tools/devnet/config.py` gained one optional field,
`proof_items` (default `None`, no behaviour change unless a demo sets it); when set,
`tools/devnet/harness.py` writes it into each node's spec, and `tools/devnet/node.py` builds a
real `StateTree` from it for each epoch's checkpoint state (instead of the default bare
marker) and answers a new `proof` control op with a real `export_proof(...)`. None of this
touches `cli.py`, `p2p/node.py` or `checkpoint_duty.py`; it is confined to the devnet harness
itself and is off unless a caller opts in.

## CI

`.github/workflows/demo-p2p-strength.yml` runs `python -m demos.p2p_strength.run_all --scale
ci` on pull requests that touch `demos/p2p_strength/**` or `tools/devnet/**`, and nightly,
following the same non-required pattern as `devnet-chaos.yml`. It keeps the suite correct as
the underlying protocol code evolves; it does not regenerate or overwrite the committed
transcripts above.
