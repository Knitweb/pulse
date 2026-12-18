# Cooperative verification: work sharing and confidence states

Code: `src/knitweb/fabric/coop.py` (verifier), `src/knitweb/fabric/equivocation.py` (evidence),
`src/knitweb/p2p/node.py` (wire), `src/knitweb/p2p/checkpoint_duty.py` (epoch step),
`src/knitweb/fabric/node.py` (fabric ingest), `tools/coop_bench.py` (benchmark). Tests:
`tests/property/test_coop_verification.py`, `tests/property/test_fabric_coop_ingest.py`,
`tests/property/test_coop_beacon.py`, `tests/interop/test_p2p_coop.py`,
`tests/interop/test_fabric_coop.py`, `tests/devnet/test_devnet_coop.py`. Issues #423, #430 and
#431, part of #400.

Today every node fully checks every record: `FabricNode._ingest_signed` verifies one ECDSA
signature per record, about 0.2 ms. With cooperative verification each node checks only its
share and relies on the attestations of the other nodes for the rest. For a while a record is
right with a known probability. Once the fraud window closes, the record is final.

It is opt-in. A node without a `CoopVerifier` (`AsyncioP2PNode(coop=None)`, the default)
behaves exactly as before, and the spend rules of #386 do not change.

## Who checks what

- **Assignment.** A record's CID falls into one of 4096 slots (one SHA-256).
  - Rendezvous hashing of slot × node key over the keys of the known live nodes picks `r`
    verifiers per slot (default 3).
  - Every node with the same live set computes the same verifiers, so anyone can check that an
    attester was assigned.
  - The ranking is cached per slot, so a record costs one hash, not one hash per node.
  - When a key leaves the live set, only the slots it held move.
- **Spot checks.** A node also fully checks a sample of `s` of the other records (default 5 %).
  - The draw is `HMAC(seed, envelope id)` with a secret 32-byte seed per node, so no one can
    predict which node checks which record.
  - Never derive the seed from public data.
- **Full check.** The same check as fabric ingest: the author's signature over the record's
  fabric bytes (`envelope_ok`).
- **Batch attestation.** Each node signs one `records-verified` batch for the assigned records it
  checked: `{kind, network, witness, batch}`.
  - `batch` holds up to 256 envelope ids, sorted.
  - Spot checks are not published: nobody counts them, so they would only add batch signatures
    for every node to check.
  - It goes out once per epoch, from `CheckpointDuty`, or whenever `flush()` is called.
  - One signature covers the whole batch, so relying on others costs about one signature check
    per verifier per epoch, not one per record.
- **Envelope id.** The id is `SHA-256(cid | author | sig)`, not the bare record CID. It binds the
  exact signature, so a broken copy of a valid record cannot be used to frame the honest verifier
  that attested it.
- **Lazy checks.** A node checks a batch signature only when it needs that batch:
  - to count an assigned verifier for a record it has not checked and that is not sampled yet;
  - or to build evidence.

  It stops counting once `k` assigned verifiers are in.

## States

| State | Meaning |
|---|---|
| `received` | Integrity only: the CID was recomputed from the record bytes. |
| `sampled` | `k` assigned verifiers attested it (default 2 of 3), or this node's own check passed. |
| `final` | Sampled, and it arrived in an epoch below the latest finalised checkpoint. |
| `rejected` | A full check failed, or verified fraud evidence names it. Rejection wins over every other state. |

- `CoopVerifier.status(cid)` returns `RecordStatus(state, risk_ppm, attesters, checked)`.
- Over the wire, `record-state` returns the same fields (`AsyncioP2PNode.query_record_state`).
- A forged copy of a valid record cannot hide it: `status` reports the best envelope.

**Final.**
- The checkpoint state of #419 commits to no records, so finality is by epoch. A record stamped
  with epoch `e` is final once a checkpoint at an epoch above `e` is finalised (the gadget's
  `last_finalised`, or `finalise(epoch)`).
- A record from such an epoch that is still not sampled is checked by the node itself, because
  its verifiers were silent or slashed. So it ends `final` or `rejected`: a node does the work
  only where the others did not.

**Reassignment.**
- A key with verified evidence leaves the assignment, and so does a key the caller removes with
  `set_peers`.
- A record that is not sampled and now falls to this node is checked at once.

## Risk

Notation:

- `n` live nodes;
- `B = ⌊n·f⌋` byzantine nodes and `H = n − B` honest ones;
- `r` assigned verifiers, `k` needed for `sampled`;
- `s` the spot-check rate.

Honest nodes never attest a bad record. Byzantine nodes may attest anything, never spot-check
and never report.

**At `sampled`** (`risk_ppm`). A bad record reaches `k` attestations only if all `a` counted
attesters are byzantine: `risk ≤ f^a`. With `f = 0.3` and `a = 2` that is 90 000 ppm. If this
node checked the record itself, the risk is 0.

**Before final** (`undetected_risk`). A bad record is missed only if all `r` assigned verifiers
are byzantine and no honest node spot-checks it:

    records placed at random:      P_miss = C(B, r) / C(n, r) · (1 − s)^H
    author grinds the slot:        P_miss = (1 − s)^H              (0 when B < r)

- `k` does not enter `P_miss`; it only sets when a node treats a record as `sampled`.
- `risk_ppm` of a `final` record this node did not check is the random-placement `P_miss`.
- All risks are exact fractions (`Fraction`, `math.comb`), rounded up to parts per million.
  Configuration is in integers: `r`, `k`, and `s` and `f` in basis points.

Predicted detection `1 − P_miss` at `r = 3`, `s = 5 %`:

| f | n = 10 | n = 30 | n = 100 |
|---|---|---|---|
| 10 %, random placement | 100 % | 99.994 % | 99.9993 % |
| 10 %, grinding | 100 % (B < r) | 75.0 % | 99.0 % |
| 30 %, random placement | 99.42 % | 99.30 % | 99.93 % |
| 30 %, grinding | 30.2 % | 65.9 % | 97.2 % |

**Grinding.** The assignment is a deterministic function of the CID, so the author of a bad
record can vary it (about `1 / f^r` tries, 37 at `f = 0.3`) until all `r` verifiers are byzantine
nodes that will attest it. Only slots whose `r` verifiers are all byzantine can be ground into,
about `4096 · C(B, r) / C(n, r)` of them, and often none when `B` is small. Against that author
only the spot checks count, and the per-record bound above is weak for small webs.

In practice detection is correlated:

- One caught record convicts every key that attested it.
- A slashed key stops counting for all its other records, which are reassigned to honest nodes.
- So a byzantine group that lies more than once is caught almost surely. The benchmark below
  shows this.

### The beacon (#431)

With a `committee` (in `pulse node`: the witness keys), a record's slot also depends on a beacon
that nobody knows when the record is made. It works like this:

    slot = sha256("knitweb-coop-slot:v2|" ‖ beacon[e] ‖ "|" ‖ cid) mod 4096

Here `e` is the epoch in which this node first saw the record.

- **Not the checkpoint CID.** Checkpoints are deterministic (an epoch marker, the parent, the
  witness set), so anyone can compute a future checkpoint CID in advance. They cannot serve as the
  beacon.
- **Commit-reveal.** At epoch `t` every member signs one `coop-beacon` share (`share()`). It holds
  a commit `H(secret[t+1])` and the reveal of `secret[t−2]`.
  - A secret is `HMAC(key, epoch)`, so a restarted member still reveals what it committed to.
  - A commit counts only if it arrives before its epoch begins at the receiver, and a reveal
    only if it matches the commit.
- **A reveal threshold (#440).** `beacon[e] = H(e, the revealed members and their secrets)`.
  - Once every member has revealed, the beacon is made at once.
  - Otherwise it is made at the reveal deadline (epoch `e + BEACON_DELAY + 1`) from the reveals in
    hand, if there are at least `beacon_quorum`. The default is all members but a third, and at
    least all but one.
  - With fewer reveals the beacon is void, and every node checks the records of that epoch itself
    at finalisation.
  - After the deadline a late reveal no longer counts.
  - So one silent member no longer blanks the beacon.
- **Waiting.** Until the beacon exists, a record stays `received` (spot checks still run). Then
  its verifiers check it and attest in the next batch: the record is `sampled` about
  `BEACON_DELAY + 1 = 3` epochs after it arrived. The finalisation self-check waits that long
  too, or every node would check everything.
- **Late records.** A record that arrives after the beacon of its epoch exists (a node whose
  clock lags) is checked by the node itself: its author could have known the beacon.
- **Ties.** Two nodes that saw a record in different epochs use different beacons, so they may
  not count each other's attestations. Near epoch boundaries this costs a self-check at
  finalisation and is never unsafe.

With the beacon, a grinding author can grind only against the CID-only slot, which no longer
decides anything, so its bad records land at random. Detection under grinding is then the
random-placement figure above (see Measured).

**The bias trade-off.** How much an attacker can steer the slot depends on the rule:

| rule | liveness | what an attacker can choose |
|---|---|---|
| no beacon (CID only) | always | any slot: the author grinds the CID until the slot suits it |
| every member must reveal (#431) | one silent member voids it | nothing; it can only void the beacon, which costs savings, not safety |
| threshold `q` of `n` (#440, default) | up to `n − q` members may be silent | `B` withholding members can pick among `C(B,0) + … + C(B, min(B, n−q))` beacons (at most `2^B`), or void it |
| fall back to the previous beacon | always | everything: that beacon is known before the records of the epoch exist, so the author can grind against it |

- **Why a threshold and not a fallback.** Records of a fallback epoch would need a self-check on
  every node, which is no better than a void beacon. So the fallback was not taken.
- **The cost of the threshold.** Withholders reveal last. They see the honest secrets first, then
  choose which of them reveal. Leaving out `k ≤ n − q` of them gives a beacon, so there are
  `C(B,0) + … + C(B, min(B, n−q))` beacons to choose from, at most `2^B`. Leaving out more voids
  the beacon, which is safe. Their choice multiplies an attack's chance by at most that count.
  For example, with `n = 4`, `q = 3` and `B = 2` there are 3 beacons, against any slot under
  grinding.
- **Unpredictability.** The beacon stays unpredictable as long as `q` exceeds the number of
  byzantine members, because then at least one honest secret is in it.
- **Split views.** A member that reveals to some nodes only gives those nodes different beacons.
  - Each node counts only the batches of the verifiers it assigns itself.
  - A record without a quorum of those batches is checked by the node at the end of its window.
  - So a split costs checks and never makes a record final unchecked
    (`test_a_split_view_of_the_reveals_never_makes_a_record_final_unchecked`).

**In a running fabric (#440).** `FabricNode.coop_tick` sends this node's share before its batches,
and peers take shares as `attestation` messages, as the daemon does.

- **Epochs from the wall clock.** With a committee and no finality gadget, the epoch is the wall
  clock divided by `coop_epoch_s`, not a count of ticks. So every node stamps a record with the
  same epoch and computes the same beacon.
- **The devnet.** The first `coop_committee = 4` nodes make the beacon
  (`tests/devnet/test_devnet_coop.py`). `tests/interop/test_fabric_coop.py` runs five nodes, all
  in the committee, one of them silent.

Measured on the devnet with the beacon and peer sessions (#443), three runs, per node:

| per node | coop off | coop on, with the beacon |
|---|---|---|
| record signature checks (incl. batches and beacon shares) | 452 | 227 – 255 (50 – 56 %) |
| ECDSA verifications + ECDH of the process | 481 | 258 – 286 (54 – 59 %) |
| all records everywhere after | 12 – 24 s | 25 – 71 s |

- **Record checks.** They stay near `r/N + s` (about 160).
- **Share cost.** Each node checks one share per committee member and epoch, also in epochs without
  records: about 55 of the checks above in this short run.
- **Latency.** Records wait two epochs more for the beacon. The 71 s was one slow run; the stats
  `beacons`, `beacons_late` and `beacons_void` count how each beacon ended.

## Using a record before it is final

`UsePolicy(sampled_limit, max_risk_ppm).allows(status, amount)` is the opt-in rule:

- `final` is always usable;
- `sampled` is usable for amounts up to `sampled_limit`, when `risk_ppm ≤ max_risk_ppm`;
- the default, `UsePolicy()`, accepts nothing before `final`.

Against a grinding author a `sampled` record carries no assurance: keep `sampled_limit` to
amounts whose loss is acceptable. Received Knits are still confirmed by the #386 witness quorum;
this policy does not touch `AccountNode`.

## Fraud path

A batch that names an envelope failing the full check is a `vote-slashing` record with offence
`false-attestation`. It is the existing record kind, not a new format:

- `vote_a` is the signed batch;
- `vote_b` is the envelope `{record: {author, record}, sig}`;
- `verify_vote_slashing` re-checks, from the record's own bytes, that the batch is signed by
  `author_pub`, that it names the envelope id, and that the envelope's signature fails.

Who builds the evidence, and where it goes:

- The node whose own check (assigned or spot) finds the bad record builds the evidence against
  every batch that names it, also batches that arrive later.
- The evidence goes into the node's `outbox`, and to `FinalityGadget.add_evidence(evidence,
  verifiers=live keys)`. The gadget's `on_slash` hook fires once per key, and its
  `CheckpointDuty` gossips the evidence as `slashing-evidence`.
- Without a gadget, the verifier's own `on_slash` is called.
- A receiver re-verifies the evidence, rejects the record, slashes the key and reassigns that
  key's share.

## Measured

`python3 tools/coop_bench.py` runs `N` nodes in one process with real keys, ECDSA and CIDs:

- one epoch of 2000 records, 2 % of them bad (a broken author signature);
- `r = 3`, `k = 2`, `s = 5 %`;
- byzantine nodes attest every record assigned to them, bad ones too, check nothing and never
  report.

The columns:

- **sig checks/node**: the ECDSA verifications of an honest node, counting record checks, batch
  checks and two per evidence check.
- **CPU**: `time.process_time`, which includes CID recomputes, hashing and signing.
- **caught by own checks**: the share of bad records that an honest node's own check found. It
  is the per-record quantity the formula predicts.
- **bad records final anywhere**: bad records that some honest node holds as `final`, after
  slashing and reassignment.
- **bad records**: `random` places them by their CID; `grinding` lets the author pick the CID so
  that a record lands on a slot whose `r` verifiers are all byzantine, wherever such a slot exists.

Signatures are randomised, so the spot-check draws and these numbers vary slightly between runs.

**Reading the detection columns.** No bad record became final in any run, but that rests on the
bench's liars: each attests every record assigned to it, so the first lie caught convicts the
key, and its other lies are reassigned and caught. A key that lies once is caught at the
per-record rate, the "caught by own checks" column: at least 99.3 % predicted and 100 % measured
for random placement at `f ≤ 30 %`, but only about 30 %, 66 % and 97 % for grinding at
`f = 30 %` with `N = 10`, 30 and 100. Grinding is the open hole (see Limits).

| N | f | bad records | records | sig checks/node: before → after | ratio | r/N + s | CPU ratio | caught by own checks (predicted) | bad records final anywhere |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 0 % | random | 2000 | 2000 → 715 | 35.7 % | 35 % | 42 % | 100 % (100.0 %) | 0 of 36 |
| 30 | 0 % | random | 2000 | 2000 → 350 | 17.5 % | 15 % | 24 % | 100 % (100.0 %) | 0 of 36 |
| 100 | 0 % | random | 2000 | 2000 → 290 | 14.5 % | 8 % | 22 % | 100 % (100.0 %) | 0 of 36 |
| 10 | 10 % | random | 2000 | 2000 → 789 | 39.4 % | 35 % | 47 % | 100 % (100.0 %) | 0 of 36 |
| 30 | 10 % | random | 2000 | 2000 → 395 | 19.7 % | 15 % | 28 % | 100 % (100.0 %) | 0 of 36 |
| 100 | 10 % | random | 2000 | 2000 → 320 | 16.0 % | 8 % | 26 % | 100 % (100.0 %) | 0 of 36 |
| 100 | 10 % | grinding | 2000 | 2000 → 370 | 18.5 % | 8 % | 34 % | 100 % (99.0 %) | 0 of 36 |
| 10 | 30 % | random | 2000 | 2000 → 975 | 48.8 % | 35 % | 59 % | 100 % (99.4 %) | 0 of 36 |
| 10 | 30 % | grinding | 2000 | 2000 → 973 | 48.7 % | 35 % | 61 % | 19 % (30.2 %) | 0 of 36 |
| 30 | 30 % | random | 2000 | 2000 → 484 | 24.2 % | 15 % | 37 % | 100 % (99.3 %) | 0 of 36 |
| 30 | 30 % | grinding | 2000 | 2000 → 513 | 25.7 % | 15 % | 40 % | 69 % (65.9 %) | 0 of 36 |
| 100 | 30 % | random | 2000 | 2000 → 448 | 22.4 % | 8 % | 40 % | 100 % (99.9 %) | 0 of 36 |
| 100 | 30 % | grinding | 2000 | 2000 → 519 | 25.9 % | 8 % | 50 % | 100 % (97.2 %) | 0 of 36 |
| 100 | 0 % | random | 10000 | 10000 → 1141 | 11.4 % | 8 % | 19 % | 100 % (100.0 %) | 0 of 186 |

Each node still recomputes the CID of every record, which is the cheap integrity step (about
4 % of today's cost). Per-record bookkeeping (CID, envelope id, slot, spot draw) is why the CPU
ratio sits above the signature ratio.

At `N = 100`, `f = 0` the 14.5 % splits into 9.6 % record checks (`r/N + s` = 8 %, plus about
1.8 % re-checks of the 2 % bad records that nobody attests) and 4.9 % batch checks. Batch
checks shrink as an epoch holds more records: 1.8 % at 10000 records.

**Overhead.** On top of `r/N + s`:

- batch signature checks: at least one per active verifier per epoch, and about `r/256` per
  record once batches fill;
- the work of slashed liars, which their honest replacements take over;
- bad records that nobody attests, which every node checks at finalisation, as it does today.

With byzantine liars, all liars that lied once are caught and their share moves to the honest
nodes, so the honest work tends to `r/H + s`.

### With the beacon

`python3 tools/coop_bench.py --byzantine-bps 0,3000 --beacon both` runs every scenario twice:
once with slots from the CID alone (`CID`), once with the beacon (`beacon`). Every node is in the
committee. The grinding author grinds against the CID-only slot, the only one it can compute.

| N | f | bad records | seed | sig checks/node: before → after | ratio | share checks | caught by own checks (predicted) | bad records final anywhere |
|---|---|---|---|---|---|---|---|---|
| 10 | 0 % | random | CID | 2000 → 716 | 35.8 % | 0 | 100 % (100.0 %) | 0 of 36 |
| 10 | 0 % | random | beacon | 2000 → 725 | 36.2 % | 9 | 100 % (100.0 %) | 0 of 36 |
| 30 | 0 % | random | CID | 2000 → 348 | 17.4 % | 0 | 100 % (100.0 %) | 0 of 36 |
| 30 | 0 % | random | beacon | 2000 → 376 | 18.8 % | 29 | 100 % (100.0 %) | 0 of 36 |
| 100 | 0 % | random | CID | 2000 → 289 | 14.5 % | 0 | 100 % (100.0 %) | 0 of 36 |
| 100 | 0 % | random | beacon | 2000 → 386 | 19.3 % | 99 | 100 % (100.0 %) | 0 of 36 |
| 10 | 30 % | random | CID | 2000 → 973 | 48.6 % | 0 | 100 % (99.4 %) | 0 of 36 |
| 10 | 30 % | random | beacon | 2000 → 991 | 49.5 % | 9 | 97 % (99.4 %) | 0 of 36 |
| 10 | 30 % | grinding | CID | 2000 → 966 | 48.3 % | 0 | 28 % (30.2 %) | 0 of 36 |
| 10 | 30 % | grinding | beacon | 2000 → 988 | 49.4 % | 9 | 100 % (99.4 %) | 0 of 36 |
| 30 | 30 % | random | CID | 2000 → 494 | 24.7 % | 0 | 100 % (99.3 %) | 0 of 36 |
| 30 | 30 % | random | beacon | 2000 → 533 | 26.7 % | 29 | 100 % (99.3 %) | 0 of 36 |
| 30 | 30 % | grinding | CID | 2000 → 512 | 25.6 % | 0 | 69 % (65.9 %) | 0 of 36 |
| 30 | 30 % | grinding | beacon | 2000 → 530 | 26.5 % | 29 | 100 % (99.3 %) | 0 of 36 |
| 100 | 30 % | random | CID | 2000 → 439 | 22.0 % | 0 | 100 % (99.9 %) | 0 of 36 |
| 100 | 30 % | random | beacon | 2000 → 543 | 27.1 % | 99 | 100 % (99.9 %) | 0 of 36 |
| 100 | 30 % | grinding | CID | 2000 → 519 | 25.9 % | 0 | 100 % (97.2 %) | 0 of 36 |
| 100 | 30 % | grinding | beacon | 2000 → 505 | 25.2 % | 99 | 100 % (99.9 %) | 0 of 36 |

- **Detection under grinding.** At `f = 30 %`, records caught by own checks rise from 28 / 69 /
  100 % to 100 / 100 / 100 % (`N = 10 / 30 / 100`), the random-placement rate. In both settings
  no bad record became final.
- **Cost.** Each epoch, every node checks `N − 1` beacon shares: 9 / 29 / 99 signatures, or
  0.5 / 1.5 / 5 % of a 2000-record epoch. Batch and record checks are unchanged. A large web can
  keep the committee smaller than the verifier set. The beacon stays safe as long as one member
  is honest.
- **Latency.** A record is `sampled` two epochs later than without the beacon: it waits
  `BEACON_DELAY = 2` epochs for the beacon, then one batch round, as before
  (`tests/interop/test_p2p_coop.py`).

## In a running fabric

`FabricNode(coop=CoopVerifier(...))` routes ingest through the verifier (#430):

- **Own share.** A record this node checks (assigned or spot-checked) is woven at once. If its
  signature fails, ingest raises as before, so the relaying peer is penalised.
- **Parked.** Any other record is parked: it is not woven and not served, so nothing
  unverified enters the web or travels on.
  - It is woven once the assigned verifiers' batches make it `sampled`.
  - It is dropped when its window closes and this node's own check fails.
  - An edge also waits until both endpoints are woven.
  - Reconcile counts a parked record as held, so it is not fetched again.
- **Evidence.** `equivocation-report` records are always checked in full.
- **The epoch step.** `coop_tick()`, or `start_coop(interval=...)`:
  - closes the window of the epoch before last (without a finality gadget);
  - sends this node's batch and any fraud evidence to every peer;
  - weaves what became sampled.

  Peers take batches and evidence as `attestation` and `slashing-evidence` messages, as the
  p2p node does.

On the devnet (`coop = true`, `coop_epoch_s = 5`), `tests/devnet/test_devnet_coop.py` runs the
same workload twice: 10 nodes, 500 records woven across them, and one forged record. It reports
per node:

| per node | coop off | coop on |
|---|---|---|
| record signature checks (incl. batches) | 452 | 186 (41 %) |
| all ECDSA verifications of the process | 1693 | 1525 (90 %) |
| the same with peer sessions (#443), ECDH included | 481 | 200 (12 % of 1693) |

No node holds the forged record, and every node holds all 500.

The record path drops to about `r/N + s` (35 %) plus the batches. Without peer sessions, most of
the process's ECDSA work is something else: every fabric request carries a fresh identity proof,
which the receiver verifies (about 1240 of the 1693). With peer sessions, only the first proof
from each peer is verified by ECDSA (see `docs/p2p.md`). The process's total then falls with
the record path: 200 against 481 without coop (42 %), and against 1693 before both.

## Limits and next steps

- **Forger penalty.** With coop, a forged record is refused (and its relayer penalised) only by
  the nodes that check it. The others drop it silently when its window closes.
- **Latency.** A record that this node does not check is woven one or two epochs after it
  arrives.
- **Daemon.** `pulse node --checkpoints --coop` (`--coop-replication`, `--coop-quorum`,
  `--coop-spot-bps`, or `PULSE_COOP*`) runs a verifier over the witness keys, answers
  `record-state` and sends batches each epoch. Off by default. The wallet key must be a witness,
  so that every node sees the same verifier set.
- **Evidence gossip.** A peer that refuses false-attestation evidence (one without `--coop`) never
  acknowledges it, so the epoch duty sends it again each epoch.
- **Pruning.** Records, batches and indexes are kept for the life of the process, and
  `finalise()` scans every record each epoch.
- **Live set.** The assignment needs a common view of the live set. A node whose view differs
  counts fewer attestations (slower, never less safe).
- **Beacon liveness.** More than `n − beacon_quorum` silent members void the beacon: safe, but
  each node then checks everything, as without cooperative verification. The next step is to
  drop a member that committed and did not reveal, at the next finalised checkpoint.
- **Beacon committee.** The committee is fixed by configuration. A member slashed for a false
  attestation still holds its share of the beacon.
- **Grinding without a committee.** `CoopVerifier(committee=None)` (the default) still assigns
  from the CID alone, which can be ground (see Risk). The devnet and `pulse node --coop` pass a
  committee.
- **Clocks.** Fabric epochs come from each node's wall clock. A node whose clock is off by more
  than an epoch stamps other epochs and checks those records itself.
- **Idle shares.** A share is checked even when no record waits for its epochs. The next step is
  to check a share only when the beacon of its commit or reveal epoch places a record.
- **Signed rejections.** A signed "rejected" batch would spare the other nodes the check of a bad
  record that nobody attests. A false rejection is provable from the valid envelope.
