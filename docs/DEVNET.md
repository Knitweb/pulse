# Devnet and chaos harness

`tools/devnet/` starts a small Knitweb web of real `pulse node` processes on one machine. It injects faults between them and checks invariants after every scenario. Large public p2p projects test their clients the same way, on local devnets with fault injection.

Part of the protocol maturity epic (#400), issue #402.

## Quick start

From the repository root, with the package installed (`pip install -e ".[dev]"`):

```bash
python -m tools.devnet up        # 5 daemons, a chaos proxy, 1 relay; prints the data dir
python -m tools.devnet status    # pid, ports, fabric CIDs, balances, escrow, proxy rules
python -m tools.devnet down      # SIGTERM, then SIGKILL; the data dir is kept for inspection
```

`up` takes `--config FILE` (default `tools/devnet/devnet.toml`), `--nodes N` and `--dir DIR`. `status` and `down` act on the last devnet started with `up`, or on `--dir DIR`. `status --json` prints the full view. Each process writes its log next to its data: `<dir>/n1.log`, `<dir>/proxy.log`, `<dir>/relay1.log`.

## What runs

| Process | Module | Role |
|---|---|---|
| `n1` … `nN` | `tools.devnet.node` | The `pulse node` daemon (`cli.run_node`, the same `NodeConfig`, wallet and `<wallet>.escrow` files), plus its fabric and a control port |
| `proxy` | `tools.devnet.proxy` | One TCP listener per directed node pair and service (`account`, `fabric`). Every node dials its peers through it |
| `relay1`, `relay2` | `tools.devnet.relay` | Local mailbox relays with the `api/relay/send|fetch` contract of 5mart.ml. Every daemon also listens on them (`--relay`) |

Everything binds to 127.0.0.1 on ports the OS hands out. Each node gets its own temporary data dir with its wallet, its owner delegation and its spec.

**The fabric of a node.** The daemon does not gossip fabric records yet. So each devnet node also runs a `FabricNode` under its wallet key. Every other node is a peer through the proxy, and the Erlay reconcile loop (#399) is on. The full-sync anti-entropy backstop is off by default (`anti_entropy = false`), so convergence has to come from reconcile. The fabric is in memory: a restarted node re-learns it from its peers.

**The harness plays the clients.** It runs:
- payer wallets;
- the witness set: one key per node, given to every daemon with `--witness`. The daemon does not attest debits itself yet;
- work attesters: each node's wallet key and owner delegation;
- an adversary that pushes forged records.

It reaches nodes on their direct ports, never through the proxy, so a fault never hides what it observes. The control port (JSON lines: `status`, `weave`, `pay`, `job`, `skew`) is a devnet tool, not part of the node API.

## Configuration

One TOML file; every key is optional:

```toml
nodes = 5                  # daemons n1..nN
relays = 1                 # local relays (0..2)
genesis = 1000             # dev-only PLS of each harness payer wallet
witness_quorum = 0         # 0: floor(2n/3)+1 of the n witnesses
attestations_required = 1  # independent owners that release an escrowed reward
autosave_s = 2.0           # daemon autosave poll (the pulse node default)
reconcile_s = 1            # reconcile cadence, seconds
anti_entropy = false       # full-sync backstop
coop = false               # cooperative verification in each fabric
coop_epoch_s = 5           # its epoch (wall clock): shares and batches go out once per epoch
coop_committee = 4         # nodes whose secrets make the beacon (#440; all if fewer); 0: none
dial_timeout_s = 2         # connect and reply deadline of each fabric dial (#405)
checkpoints = false        # finality gadget; the node wallet keys are the witness set (#447)
epoch_ms = 1000            # checkpoint epoch length
snapshot_every = 0         # cut a state snapshot every N epochs (needs checkpoints; 0: off, #460)
plugins = []               # modules each node imports first (see "Adding a check")
```

With `checkpoints = true` each node runs the finality gadget and votes with its peers through
the chaos proxy. The node wallet keys are then the witness set, so the harness-held witness keys,
`pay` and `attest` do not apply. Each node's `status` carries a `checkpoints` section: the last
finalised and justified epochs, per witness key the highest epoch a link with its vote justified
(`voted`), and the keys with evidence. With `snapshot_every = N` the daemons also cut and serve state
snapshots (`docs/FAST_SYNC.md`): their witness views start from the payers' genesis, so the nodes can
attest the same debits, and the status has a `snapshots` section (epochs held and offered).

## Chaos controls

All controls are in user space; nothing touches OS firewall rules.

| Control | Python (`Devnet`) | How |
|---|---|---|
| Partition | `partition(["n1", "n2"], mode="refuse")`, `heal()` | Nodes in different groups cannot reach each other. Unlisted nodes form one more group. `refuse` closes a dial at once; `blackhole` holds it silently until `heal()`, like a link that stops answering. A new partition cuts connections already in flight |
| Latency, loss | `degrade(latency_ms, jitter_ms, drop, drop_reply, seed)` | A stream proxy has no packets: a "drop" is a lost protocol message. `drop` loses the request; `drop_reply` delivers it and loses the reply. Each wire request is one connection, so either one is exactly one message |
| Crash, restart | `crash("n3")`, `restart("n3")` | SIGKILL: no final save. The restart reuses the ports and the data dir. Relays crash and restart the same way (`crash("relay1")`) |
| Clock skew | `skew("n2", 3600)` | Shifts `BaseNode._id_proof_now`, the clock of piggybacked identity proofs, on the daemon and the fabric. It is kept across a restart |

**About the clock seam.** It is the only one on this path. The freshness window it is compared against (`_id_proof_window_s`) is left as it is. Choosing that window is the owner's decision, so the skew scenario asserts safety only, never a window. `learn_owner` and the delegation checks still read the wall clock directly. They have no seam yet.

## Invariants

`tools/devnet/invariants.py` keeps a registry of checks. `assert_invariants(devnet)` waits for the fabrics to converge and then runs all of them on one snapshot of every live node.

| Invariant | Checks |
|---|---|
| `fabric-converged` | Every live node holds one identical CID set, and it contains every record woven in the scenario |
| `credit-needs-quorum` | A received credit is applied (spendable) only after at least the witness quorum attested its debit; no unknown credit appears; two knits for one sender nonce never both become spendable |
| `credits-durable` | A credit the payee acknowledged (`knit-finalized`) is still held, pending or applied, after any crash |
| `escrow-conserved` | Per node, `total_minted` = escrowed + paid out; every reward the harness saw minted is escrowed or paid exactly once, with its amount; `total_minted` never falls |
| `forgeries-rejected` | No node holds a forged record or knit, and every stored record sits under its own CID |

**Adding a check.** The finality gadget, or anything else, plugs in without changing these files, in two parts:

1. A plugin module that every node process imports at start, listed under `plugins` in the config. It adds a section to each node's `status`:

   ```python
   # e.g. tools/devnet/finality_plugin.py, with plugins = ["tools.devnet.finality_plugin"]
   from tools.devnet.providers import STATUS_PROVIDERS

   STATUS_PROVIDERS["finality"] = lambda node: {...}  # e.g. node.p2p's finalized checkpoints
   ```

2. An invariant in the test process that reads that section:

   ```python
   from tools.devnet.invariants import invariant

   @invariant("finality-safety")
   def finality_safety(devnet, snapshot):
       return [...]  # violations, e.g. two conflicting checkpoints finalized
   ```

The smoke test does exactly this with `tests/devnet/status_plugin.py`.

## Scenarios

Every scenario is a pytest test marked `devnet` in `tests/devnet/`.

| Test | Runs in | Faults |
|---|---|---|
| `test_devnet_smoke` | every CI run (about 5 s locally) | Weave on every node; a quorum−1 credit that cannot be spent, then quorum; a node-to-node payment through the proxy; a relayed payment; escrow release by another owner; forged records; one partition and heal; one crash and restart |
| `test_partitions_heal_to_one_cid_set` | nightly | Random two-way splits with writes on both sides; a node payment across the split fails and one inside a side arrives; a double spend of one nonce across the split |
| `test_latency_and_message_loss` | nightly | Latency, jitter, request and reply loss on every link, plus forgeries |
| `test_rolling_crash_and_restart` | nightly | Every node is killed and restarted in turn while the others weave and get paid; escrow persisted across the restarts is then released |
| `test_clock_skew` | nightly | ±1 h skew on two nodes, forgeries, a restart with the skew kept |
| `test_relay_failover` | nightly | Each of two relays is killed in turn; relayed payments still arrive |
| `test_acknowledged_state_survives_a_crash` | nightly (#404, fixed) | A crash right after `knit-finalized` and after an escrowed job, inside the autosave window; then a second knit for the same sender nonce |
| `test_a_silent_peer_does_not_stall_the_reachable_side` | nightly (#405, fixed) | A blackhole partition of one node while another restarts and a third weaves; then the heal |
| `test_coop_cuts_ecdsa_checks_per_node` | nightly (#430) | No fault. The same workload (10 nodes, 500 records, one forged) runs with `coop` off and on. It reports the ECDSA verifications and ECDH multiplications per node (status fields `ecdsa` and `ecdh`) and asserts that every record is everywhere and the forged one nowhere (`docs/COOPERATIVE_VERIFICATION.md`) |
| `test_a_late_node_fast_syncs_to_the_same_view_with_fewer_bytes` | nightly (#460) | No fault. Transfers every daemon attests, a snapshot of a finalised checkpoint, then a fresh node joins by replay and by fast sync: the same view, fewer bytes. `python -m tools.snapshot_bench` prints the timing table |

The chaos tests are skipped unless `PULSE_DEVNET_CHAOS=1`. The `devnet-chaos` workflow sets it. It runs nightly, by hand (`workflow_dispatch`), and on pull requests that change the devnet itself. `PULSE_DEVNET_SEED` fixes the fault schedule and `PULSE_DEVNET_ROUNDS` scales the partition and loss rounds.

```bash
PULSE_DEVNET_CHAOS=1 python -m pytest -m devnet tests/devnet -v
```

An `xfail(strict=True)` test pins a real bug found by these runs. Once the bug is fixed the test passes, the strict marker turns that into a failure, and the marker must be removed.

## What the chaos runs found

- **#404, fixed.** `pulse node` used to acknowledge a received knit (`knit-finalized`) and a finished job's escrow before it persisted them. A crash inside the autosave window lost the credit, while the payer had already applied its debit; the escrowed reward was lost the same way. The duplicate-nonce guard was memory-only, so after a restart a second knit for a finalized sender nonce was accepted as pending. Now the daemon saves its wallet and escrow before every acknowledgement (`knit-finalized`, `confirmed`, `released`, `complete_job`), and the received sender nonces are part of the wallet.
- **#405, fixed.** `TcpTransport.dial` had no deadline. One silent peer stalled a fabric's sequential reconcile loop and every `weave`, and a node restarted during a blackhole partition stayed empty until the partition healed. Now `dial` has a connect and a reply deadline (`connect_timeout_s`, `request_timeout_s`; the devnet sets both with `dial_timeout_s`). A `FabricNode` backs off from a peer that timed out, and reconciles its peers concurrently.

## Limits

- One machine and loopback only. Latency and loss are emulated per message, not per packet, and there is no bandwidth model.
- The fabric next to the daemon is a devnet stand-in until the daemon gossips fabric records itself.
- The witnesses and work attesters are harness keys. Witness attestations go to the payee directly, so a proxy fault does not delay them. Work attestations travel the attester's proxied link.
