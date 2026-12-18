# Finality gadget: checkpoints, finalisation and slashable votes

Code: `src/knitweb/fabric/checkpoint.py` (gadget), `src/knitweb/fabric/equivocation.py`
(evidence), `src/knitweb/p2p/node.py` (wire), `src/knitweb/p2p/checkpoint_duty.py` and
`src/knitweb/app/cli.py` (daemon). Tests: `tests/property/test_finality_gadget.py`,
`tests/property/test_checkpoint_daemon.py`, `tests/interop/test_p2p_finality.py`,
`tests/interop/test_daemon_checkpoints.py`. Issues #403 and #417, part of #400.

The witness quorum of #386 confirms one received Knit at a time. The finality gadget adds
checkpoints that witnesses vote on. A finalised checkpoint cannot be reverted unless a third of
the witnesses sign votes that anyone can prove are slashable. The design follows Casper FFG,
the finality layer of Ethereum, in its simplest form.

## Records

All records are canonical CBOR (`core.canonical`). Votes use the signed attestation envelope
`{record, author_pub, sig}`, with author field `witness`, like `knit-debit`.

| Kind | Fields | Notes |
|---|---|---|
| `checkpoint` | `epoch`, `parent`, `state`, optional `witnesses` | `parent` is the CID of the checkpoint of epoch − 1 (`None` at genesis, epoch 0). `state` is the CID of the accepted state or feed head at the epoch boundary. `witnesses` (sorted keys) declares the next witness set. |
| `checkpoint-vote` | `network`, `source {epoch, cid}`, `target {epoch, cid}`, `witness` | Signed by the witness key. `network` is the web id of `Knit`. |
| `vote-slashing` | `offence`, `author_pub`, `vote_a`, `vote_b`, `reporter` | Two signed votes `{record, sig}`, sorted by record CID. |

## Rules

Let `n` be the size of the witness set and `q` its quorum (default `⌊2n/3⌋ + 1`, as in #386).
Checkpoints form a tree through `parent`. Two checkpoints *conflict* when neither is an ancestor
of the other.

1. **Link.** A vote counts for the link `s → t` only if `s` is an ancestor of `t` and
   `epoch(s) < epoch(t)`. A *quorum link* has votes from at least `q` witnesses.
2. **Justified.** Genesis is justified. `t` is justified when a quorum link goes from a
   justified `s` to `t`.
3. **Finalised.** Genesis is finalised. A justified `c` is finalised when a quorum link goes
   from `c` to its direct child (the checkpoint whose `parent` is `c`).
4. **Slashable.** One key must never sign:
   - a **double vote**: two different votes with the same target epoch;
   - a **surround vote**: votes `(s1, t1)` and `(s2, t2)` with `s1 < s2 < t2 < t1` (epochs).

   These are Ethereum's conditions. A double vote includes two different targets at one epoch.

The justified and finalised sets are a fixpoint over all stored votes. They do not depend on the
order in which votes arrive, and more votes can only add to them, so a checkpoint finalised in
one node's view is finalised in the view with all votes.

An honest witness votes from the highest justified ancestor of the target
(`FinalityGadget.source_for`) and signs through `CheckpointWitness`. That class refuses a vote
whose target epoch is not above its last target, or whose source epoch is below its last
source. Votes signed this way never form a double or a surround vote.

## Safety

**Claim.** If two conflicting checkpoints are finalised, at least `2q − n` witnesses signed a
slashable pair of votes. At the default quorum `2q − n > n/3`.

**Argument.** Let `a` be finalised through the quorum link `a → a′` (`a′` its direct child) and
let `b` be finalised and conflict with `a`. Take `epoch(a) ≤ epoch(b)` (swap if needed). `b`
is justified through quorum links `genesis = b0 → b1 → … → bk = b` along its ancestors.
`a` is not genesis, because genesis is an ancestor of every checkpoint.

- If `epoch(b) = epoch(a)`, the links into `a` and into `b` have the same target epoch and
  different targets: a double vote.
- Otherwise let `i` be the last index with `epoch(bi) ≤ epoch(a)`, so `epoch(bi+1) > epoch(a)`.
  - If `epoch(bi+1) = epoch(a) + 1`, then `bi+1 ≠ a′`, since otherwise `a` would be an ancestor
    of `b`. The links `bi → bi+1` and `a → a′` form a double vote.
  - If `epoch(bi) < epoch(a)` and `epoch(bi+1) > epoch(a) + 1`, the link `bi → bi+1` surrounds
    `a → a′`.
  - If `epoch(bi) = epoch(a)`, then `bi ≠ a`, for the same reason. The links into `bi` and
    into `a` form a double vote.

In each case two quorum links, each signed by at least `q` of the `n` witnesses, share at least
`2q − n` witnesses. Each of those witnesses signed a slashable pair. The pair is the
`vote-slashing` evidence for that key.

Honest witnesses never sign a slashable pair. So with fewer than `2q − n` byzantine witnesses
two conflicting checkpoints are never both finalised.

**Property test.** `test_safety_no_conflicting_finality_without_a_slashable_third` builds random
checkpoint trees and random honest/byzantine splits. Byzantine witnesses vote on two forks and
also cast random votes. The test checks four things:

- every conflicting finalisation comes with at least `2q − n` slashable keys;
- no honest key is ever slashable;
- the gadget's evidence names exactly the slashable keys;
- a node that sees a subset of the votes, in any order, finalises a subset of the checkpoints.

The adversary forces real conflicts in a share of the runs, and some runs reach the `2q − n`
bound exactly.

## Liveness

Suppose at least `q` witnesses of each set that a link needs (see below) are honest, online and
agree on each epoch's checkpoint, and their votes arrive within the epoch. Then every epoch's
checkpoint is justified and the previous one is finalised:

- the honest vote goes from the previous epoch's checkpoint, which is justified, to its direct
  child;
- `CheckpointWitness` allows it, because source and target epochs both rise by one.

This assumes the FFG fork-choice rule: the agreed checkpoint extends the branch of the latest
justified checkpoint. `CheckpointWitness` refuses a source epoch below one it already signed, so
an honest witness does not follow a branch whose highest justified ancestor is older.

When witnesses disagree on an epoch's checkpoint, that epoch is not justified. The next agreed
epoch continues from the latest justified checkpoint without any slashable vote: the source
epoch never decreases and the target epoch increases. `test_liveness_an_honest_quorum_finalises_every_epoch`
checks this with byzantine witnesses that stay silent, vote for a fork, or vote both ways.

## Witness-set changes

A set changes only at a finalised checkpoint.

- A checkpoint `f` that carries `witnesses` declares the next set. A declared set uses the
  default quorum.
- A link from `s` needs a quorum of every set in `L(s)`:
  - the set in force at the latest finalised checkpoint `g` at or below `s`;
  - every set declared between `g` and `s`.
- Until a checkpoint at or above `f` is finalised, the old set and the declared set must
  therefore both sign every link above `f`. The link that finalises the hand-over carries a
  quorum of both.
- After that, the declared set alone counts, and the old set's votes count for nothing.

**Why this keeps safety.** Every link needs a quorum of the newest set at or below its source.
Below a finalised hand-over checkpoint `h`, links also carry quorums of the old set. Take two
conflicting finalised checkpoints:

- if both are above `h`, the fixed-set argument applies to the new set;
- if one conflicts with `h`, it applies to the old set, which signed `h`'s finalisation and
  everything below it.

Without the co-signing, a node that has not yet seen `h` finalised could count old-set votes
above `h`. Those votes could then finalise a branch that conflicts with the new set's branch,
with no slashable vote by either set.

The claim becomes: some set `W` that was in force or declared has at least `2q(W) − |W|`
slashable members. `test_safety_holds_across_witness_set_changes` checks this on random trees
with random declarations.

## Slashing

- `FinalityGadget.add_vote` compares each new vote with the same key's stored votes. A
  slashable pair becomes a `vote-slashing` record (`prove_vote_slashing`).
- `verify_vote_slashing` checks a record from its own bytes:
  - both signatures against `author_pub`;
  - the same `witness` and `network` in both votes;
  - the offence, recomputed from the two records.

  An identical vote that was signed again is not an offence.
- `add_evidence` accepts records gossiped from elsewhere. It accepts them only for this web and
  for a key in a known witness set.

**Double debit.** The same record carries a third offence, `double-debit`: two `knit-debit`
attestations by one witness for the same `(from, network, from_nonce)` that name different
Knits.

- An honest `DebitWitness` attests at most one Knit per sender nonce, so an honest key is never
  reported. A vote paired with a debit is never an offence.
- A node with a gadget checks each incoming debit attestation before it looks for the pending
  Knit, because the conflicting twin usually names a Knit the node does not hold
  (`FinalityGadget.observe_debit`).
  - It indexes the first attestation per `(witness, from, network, from_nonce)`, but only for
    slots of Knits it holds pending. The index is never pruned, so it grows with the received
    Knits, as the braid does. In return, a twin that arrives after the Knit was confirmed is
    still caught.
  - A conflicting attestation is answered with status `slashable` and does not count toward the
    quorum.
- The evidence takes the same path as a double vote: `slashing-evidence`, `add_evidence` and
  `on_slash`.
- Until the removal is finalised, the key still counts for other Knits.

**False work (#412).** A fourth offence, `false-work`, is proven by one signed record and a
re-execution, not by two signatures. `vote_a` is a `pls-work-attestation` with verdict `useful`,
signed under author field `attester`. `vote_b` is the full job record (`SynapticCompileJob.to_record`,
`sig` empty), whose CID the attestation names. It is an offence when that job compiles to a digest
other than the attested `job_digest`.

- Re-execution lives above the fabric, so `verify_vote_slashing(evidence, work_check=...)` and
  `FinalityGadget(work_check=...)` take it injected (`pouw.job.job_record_contradicts`). Without
  a `work_check`, false-work evidence does not verify.
- An honest attester only attests work that reproduces, so it is never reported
  (`prove_false_work` returns `None`).
- The gadget accepts it only for a key registered with `register_attester`, not for witnesses
  by default, and ignores `network` (a work attestation is not bound to one web). The witness
  set is unaffected.
- Nothing registers attesters yet. The registry and the bond it forfeits need a lock that no
  single party can spend (#412, R2 #410).

**False units over a sampled unit (#448).** A sampled work attestation (`attest_sampled_work`)
also signs `units_root`, the worker's Merkle-sum commitment to its units, and `sample`
(`epoch`, `size`, `blocks`). Its `false-work` evidence has a `work-unit` record as `vote_b`:
the job record, one unit's index, weight, digest and path, and the beacon seed of the epoch.

- It verifies when the unit opens the signed root, the index lies in that attester's own sample
  (`pouw.units.unit_sample` from the seed, the job, the key and the root), and either the root's
  total differs from the signed `units` or re-executing that unit (`work_check` on the unit
  record) contradicts the leaf. An attestation without `sample` vouched for every unit.
- The seed must be the beacon's: `verify_vote_slashing(..., beacon=...)` and
  `FinalityGadget(unit_beacon=...)` take `seed(epoch) -> bytes | None`. Without one, such
  evidence does not verify, and a sampled attestation does not count toward k
  (`counted_attestations(beacon=..., sample_size=...)`, `Treasury.unit_beacon` and
  `unit_sample_size`). It also counts only if it re-executed at least the web's sample size.
- The epoch is not yet fixed by the protocol: the attestation names it. The detection numbers
  hold only for an epoch whose seed was unknown when the root and the attesters were fixed,
  for example the first beacon epoch after the escrow, with a freshness window at the
  witnesses. That rule comes with wiring the beacon of #438.
- An honest attester re-executed every unit of its sample before it signed, and nobody can open
  another leaf under the same root, so it is never reported. An attester whose sample missed a
  false unit is not reportable over it.
- The v1 evidence shape (the job record as `vote_b`) is unchanged.

**False attestation (#423).** A fifth offence comes from cooperative verification
([`COOPERATIVE_VERIFICATION.md`](COOPERATIVE_VERIFICATION.md)): a signed `records-verified` batch
that names a record envelope whose author signature fails. `vote_a` is the batch; `vote_b` is the
envelope `{record: {author, record}, sig}`. The offender is usually not a witness, so
`add_evidence(evidence, verifiers=...)` also accepts it for a key in the caller's live verifier
set. It reaches `on_slash` like the others. A witness among the offenders leaves the set the
usual way.

A slashed key faces two consequences:

1. **Removal from the witness set.** `FinalityGadget.propose(parent, state)` builds the next
   checkpoint. It declares the newest set minus every key with evidence. The removal takes
   effect when that checkpoint is finalised, like any set change. Until then the key still
   counts. The fixed-set argument already allows for its votes.
2. **Penalty hook.** `on_slash(evidence)` is called once per key, when its first evidence
   verifies. This is the place for a PLS penalty. The economics are escrow and release by
   independent attestation, with no cap. This module only calls the hook.
   - `evidence` is always a `VoteSlashing`.
   - `evidence.offence` is `double-vote`, `surround-vote`, `double-debit`, `false-work` or
     `false-attestation`; a penalty (such as the attester bond of #412) can switch on it.
   - `evidence.offender` is the witness key, the attester key for `false-work`, or the verifier
     key for `false-attestation`.

## Credits

A received Knit is still confirmed by the #386 debit-attestation quorum. This is backward
compatible: a node without a gadget behaves exactly as before.

With a gadget, `AsyncioP2PNode` sets `account.finality` to `gadget.policy()`, the witness set in
force at the latest finalised checkpoint. So credits follow witness-set changes, but only once a
change is final. Kept attestations of a removed witness stop counting, because
`count_confirmations` filters on the policy's keys.

Inclusion of a credit under a finalised checkpoint is not used to confirm it. A light client can
check that a record or a feed head is final with a compact proof: a quorum link from the checkpoint
to its direct child, plus a Merkle path under the checkpoint's state root
([`LIGHT_CLIENT.md`](LIGHT_CLIENT.md), #453).

## Witnessed issuance and one witness set per PLS web (#410)

The debit quorum above confirms a transfer only if the witnesses know the sender's balance.
Before #410 they knew only genesis and the transfers they attested, so minted PLS never
became final at a remote receiver. Now the witness set also credits issuance.

**One witness set per PLS web.**

- Every daemon of one web passes the same `--witness` keys and `--witness-quorum`. Quorum
  intersection, and with it the cost of a double spend, holds only inside one set: with n = 7
  and q = 5, a double spend between two receivers needs 3 corrupt witnesses with one set, and
  0 with a set per receiver (disjoint or half overlapping).
- `pulse node` prints the set's id, `FinalityPolicy.set_id(network)`, the CID of the sorted keys,
  the quorum and the web id, so operators can compare it.
- With `--checkpoints` the genesis checkpoint commits to the same set, and a daemon with
  another set computes another genesis, so its votes do not count. The set then changes only at
  a finalised checkpoint (see "Witness-set changes"). Without checkpoints, one set per web is a
  configuration rule that nothing enforces.

**Code.** `token/issuance.py` (claims), `ledger/finality.py` (`DebitWitness.credit_issuance`,
`issuance-credit`), `p2p/node.py` and `app/cli.py` (the witness role in the daemon).

**Release claim.** When a witnessed treasury (`Treasury(witnessed=True)`) releases a reward, it
does not credit it. The worker's daemon signs a `pls-release-claim` instead. The claim carries:

- the issuance record (unchanged, so its CID is unchanged);
- the job CID and the consumer's address;
- the consumer's settlement Knit, which pays the escrow;
- the counted `pls-work-attestation` records. Each now also signs `units`, the metered work
  units the attester reproduced;
- the owner records of the consumer, the worker and the attesters;
- the minter, `metered`.

The daemon sends the claim to every witness peer (`issuance-claim`).

**What a witness checks** (`verify_claim`), without re-executing anything:

1. The worker's signature, and that the claim is for this web.
2. `amount <= rate * min(escrow, units * unit_price)`, with the web's `--mint-unit-price`.
   `units` must be what every counted attestation signed.
3. The settlement Knit: signed by both parties, from the consumer, paying the escrow to the
   worker.
4. The owner records, resolved now, as on the release path.
5. At least `--attestations-required` distinct owners, other than the consumer's and the
   worker's, attested `useful`.
6. Each of those attesting keys holds a live attester bond (#439). The claim carries the bond
   proofs (`bonds`). A bond counts while its `until` epoch is after the last finalised epoch
   and the key has no slashing evidence and is not exposed. Without a bond there is nothing to
   burn, so the attestation does not count.

The configured witnesses are the mint authority. There is no other minter, and there is no mint
without attested work. A drawn committee (#411) is not checked, because its pool is the
worker's own view.

**What a witness credits** (`DebitWitness.credit_issuance`):

- It first attests the settlement Knit as a debit. If its view cannot attest it, nothing is
  credited, because an escrow nobody can confirm proves no demand.
- It then credits the minted amount to the worker in its view.
- It credits at most once per issuance, and at most once per job digest across the web. So a
  worker that replays one proof at two of its nodes gets one credit. Getting a second needs
  `2q − n` corrupt witnesses, as a double spend does.
- It signs `issuance-credit {issuance, to, amount, network, witness}`. The worker's treasury
  credits the reward once a quorum of those arrive (`Treasury.confirm_issuance`). Until then
  the reward is not spendable and stays in `total_pending`.

**Debits.** A daemon that receives a Knit asks the witness peers to attest the payer's debit
(`debit-request`). A witness attests against its view, which now holds the minted PLS.

**A witness that missed a claim** (#447). The worker resends a claim only while its daemon
runs. A witness that was offline then lacks the credit, and its view refuses the consumer's
next nonce or the worker's spend. On such a refusal (and on a claim it can no longer verify)
the witness answers `refused` or `bad-claim` at once, and in the background:

1. It asks each witness peer which credits it holds for the keys involved
   (`claim-request {pub}`, the newest 64), and keeps those missing in its own view.
2. For each one it asks the peers that hold it in turn (`claim-request {issuance}`): the first
   answer carries the issuance record and the settlement Knit that peer kept with its credit,
   and every answer carries that peer's own `issuance-credit` and `knit-debit` attestations. It
   stops at a quorum.
3. `credit_witnessed` credits only when the settlement Knit's signatures hold, it pays the
   escrow to the issuance's worker, and a witness quorum signed both the credit and the debit.
   It applies the fetched credits in the consumers' nonce order.

It does not re-run `verify_claim`: at least one honest witness in the quorum did when the
claim was fresh, and the checks that depend on the time (owner records that resolve now, a bond
that runs past the current epoch) would refuse an old claim that was valid. A key is fetched at
most once every 2 s. The next chase round of the worker or payee then finds the view complete.

**Persistence.** A witness daemon saves its view (balances, nonces, signed debit slots,
issuance credits, and since #447 the issuance record and settlement Knit of each credit, which
it serves to peers that missed it) in `<wallet>.witness` before any attestation leaves it. A witness that forgot
a nonce it attested could attest a second Knit for it, and that is slashable as a double debit.

**Compute.** Witnesses check signatures, owner records and integer bounds. Only the k attesters
re-execute the job, and a false `useful` attestation is `false-work` evidence. A daemon asks each
witness peer only for what it has not answered yet: claims in the order of the consumers'
nonces, then debits. It asks at once on a release or a received Knit, and then every
`witness_poll_s`.

**Spendable.** Minted PLS becomes spendable once it is quorum-attested. Inclusion under a
finalised checkpoint is not used: the epoch `state` carries no issuance yet (see "Credits").

### Locks and attester bonds in the daemon (#439)

Under witnessed issuance only bonded attesters count toward k, both at the worker
(`Treasury.bonded`) and at the witnesses (`ClaimCheck.bonds`). A bond is a lock (`ledger/lock.py`,
#436) with purpose `attester-bond`. Witnessed issuance therefore needs `--checkpoints`, because a
bond is released at a finalised epoch.

- **Locking.** With `--lock-bond N` the daemon locks N PLS-wei for `--bond-epochs` epochs past
  the last finalised one, and renews the bond when it runs out.
  - The lock takes the next sender nonce, so it waits for a Knit being sent, and it is on disk
    before any witness sees it.
  - The daemon sends `lock-request` to the witness peers. A witness debits the lock in its view
    and lock book and replies with the `knit-debit` record for the lock's CID.
  - At a quorum the daemon holds a bond proof (`bond_proof`: the signed lock plus the
    witnesses' debits). The proof rides along with its work attestations (`bonds`).
- **Bond proofs.** Any daemon keeps the proofs it receives in a `BondView`. It checks them
  against the witness set without a lock book. The worker counts a key as bonded if a proof
  covers at least `--attester-bond` and runs at least 2 epochs past its finalised epoch
  (`BOND_MARGIN`). A witness counts a bond while it runs past its own finalised epoch. The
  margin keeps a claim valid at witnesses that are one or two epochs further along; a
  daemon renews its bond an epoch before that margin. The release claim
  carries the proofs of the counted attesters, so a witness that missed the lock can still
  check the claim.
- **Release.** Once a checkpoint at or after the lock's `until` epoch is finalised, the daemon
  sends `release-request`.
  - A witness releases the lock if the key has no evidence against it: it credits the amount
    back in its view and replies `lock-release`. At a quorum the daemon credits the amount back
    to its braid.
  - If the key has evidence, the witness burns the lock instead and answers `lock-burned`.
- **Slashing.** Every slashable offence burns the offender's locks: `false-work`, a double or
  surround vote, a double debit, and `false-attestation`.
  - The daemon's gadget re-executes `false-work` evidence (`work_check`).
  - Before accepting such evidence it registers the attester with the bond it knows (from its
    lock book or a proof). An unbonded attester is not registered, and its attestations never
    counted.
  - On a slash, the gadget's `on_slash` bars the key in the `BondView` and burns its locks in
    the lock book. The daemon saves this before `slashing-ack`.
- **Exposure.** `report_exposure(record)` sends a `key-exposure` record (`d·G == pub`) to the
  witness and checkpoint peers. A daemon bars the key, and a witness burns its locks and freezes
  it. The daemon saves this before `exposure-ack`.
- **Persistence.**
  - A witness saves its lock book in `<wallet>.witness`, in the same file as its view. The view
    now also keeps its genesis, `funded` and the frozen keys.
  - Every daemon of a witnessed web saves the bond proofs it knows, the barred keys, and its
    own locks with their witness debits and releases in `<wallet>.bonds`.
  - All of it is written before any reply leaves the daemon.
- **Supply.** `LockBook.supply()` reports genesis, minted, circulating, locked and burned. In a
  daemon nothing else funds a witness view, so `genesis + minted = circulating + locked + burned`.

| Flag | Environment variable | Default | Effect |
|---|---|---|---|
| `--witness-peer ADDR` (repeatable) | `PULSE_WITNESS_PEERS` (comma-separated) | none | `HOST:PORT` or a peer URI of a witness daemon. With it, released rewards wait for the witness quorum, and received Knits are sent to the witnesses for their debit attestations. It needs `--checkpoints`. Without it, a released reward is credited at once, as before #410. It is then spendable locally, but never final at a remote receiver. |
| `--attester-bond N` | `PULSE_ATTESTER_BOND` | 1 | The least PLS-wei an attester must hold locked for its work attestations to count under witnessed issuance. It is the same for every daemon of the web. |
| `--lock-bond N` | `PULSE_LOCK_BOND` | 0 (off) | Keep N PLS-wei locked as this daemon's attester bond. Needs `--witness-peer`. |
| `--bond-epochs E` | `PULSE_BOND_EPOCHS` | 100 | Checkpoint epochs that one bond runs, at least 4. |
| `--dynamic-bond-epoch N` | `PULSE_DYNAMIC_BOND_EPOCH` | off | From finalised epoch N an attester bond follows demand and use (`docs/kip/KIP-0004-dynamic-attester-bond.md`): it must carry `terms_epoch` and meet the requirement folded for that epoch, for the duration folded for it. A daemon with `--lock-bond` locks the requirement plus 20% (`--lock-bond` is its ceiling) and `--bond-epochs` is not used. Bonds made without terms before N keep the static rule for `lock_max` epochs. Needs `--checkpoints`; every daemon of the web must set the same N and constants. `--attester-bond` must not exceed the floor. |
| `--bond-param NAME=VALUE` (repeatable) | `PULSE_BOND_PARAMS` (comma-separated) | see KIP-0004 | A constant of the dynamic bond: `c_num`, `c_den`, `demand_window`, `risk_window`, `latency_window`, `floor`, `cap`, `max_step_bps`, `lock_min`, `lock_max`, `sample_size`, `attesters`, `ref_units`, `ref_bad`, `terms_tolerance`. Needs `--dynamic-bond-epoch`. |

A daemon whose wallet key is in `--witness` is a witness. `run_node(witness_genesis=...)` seeds
its view with development balances. Production has no genesis allocation.

## Wire

- **Votes.** `send_attestation(peer, vote, checkpoints=[...])` sends an `attestation` message.
  The checkpoint records it needs ride along, oldest first, each with a known parent.
  - The reply is `attestation-ack` with status `kept`, `duplicate` or `slashable`.
  - A second, conflicting vote is kept, not dropped as a duplicate: it is the evidence.
  - `cast_checkpoint_vote(witness, target, peers)` is one epoch's step for a witness node.
- **Evidence.** `gossip_slashing_evidence(peer, evidence)` sends `slashing-evidence`.
  - The reply is `slashing-ack`, or the error `unverified-evidence`.
  - A node without a gadget answers both messages with `unknown-subject`.

## Daemon

`pulse node` runs the gadget when it is enabled. It is off by default, so a daemon behaves as
before.

| Flag | Environment variable | Default | Effect |
|---|---|---|---|
| `--checkpoints` | `PULSE_CHECKPOINTS` (`1`/`0`, `true`/`false`, `yes`/`no`, `on`/`off`) | off | Run the finality gadget. |
| `--checkpoint-genesis-ms MS` | `PULSE_CHECKPOINT_GENESIS_MS` | none | Genesis time in ms, shared by all daemons of the web. Required with `--checkpoints`. |
| `--epoch-ms MS` | `PULSE_EPOCH_MS` | 60000 | Epoch length. |
| `--checkpoint-peer ADDR` (repeatable) | `PULSE_CHECKPOINT_PEERS` (comma-separated) | none | `HOST:PORT` or a peer URI that receives this daemon's votes and slashing evidence. |

- **Witness set.** The gadget's initial set is `--witness` with `--witness-quorum`, the same set
  that confirms received Knits. There is no second key list: with a gadget, `account.finality`
  follows the set of the latest finalised checkpoint.
- **Shared genesis and epochs.** The genesis checkpoint commits to the web id, the witness set,
  the quorum, the genesis time and the epoch length. The epoch of a time is
  `(now_ms − genesis_ms) // epoch_ms`. Daemons with the same configuration therefore agree on
  both without coordinating.
- **Each epoch** (`CheckpointDuty.tick`):
  1. The daemon gossips evidence that a peer has not acknowledged yet. Every daemon does this,
     witness or not, so a receiving daemon that catches a double debit tells the witnesses.
  2. If its wallet key is a witness, the daemon rebuilds the epoch's checkpoint with `propose()`
     from the latest justified checkpoint. It never builds on its own earlier proposal, so
     daemons that briefly held different evidence converge again.
  3. It votes from the highest justified ancestor. It sends each peer every vote of its own
     that the peer has not acknowledged and whose target is not finalised yet, with the
     checkpoint records above its latest finalised checkpoint.

  Each send has a timeout. A failed send is retried next epoch, so a peer that missed a vote
  still justifies that epoch, and one dead peer does not stall the loop.
- **State.** By default an epoch's `state` is a marker without payload (`epoch_state`), the
  same on every daemon. `run_node(checkpoint_state=…)` can supply a real head.
- **Slashing protection.** The witness's last `(source epoch, target epoch)` is written to
  `<wallet>.checkpoint` before a vote leaves. After a restart the daemon refuses any vote that
  could be slashable: it votes again only once a source at or above the stored one is justified
  in its view.
- **Hooks.** `run_node(on_slash=…)` is passed to the gadget unchanged.

### Catch-up from peers (#447)

A daemon that was offline pulls what it missed from its peers and checks it as if it had seen
it live (`p2p/catchup.py`).

- **Checkpoints.** The epoch loop runs `catch_up` before the first epoch after a start (unless
  the web is younger than two epochs), and again whenever a peer votes from a source this
  daemon has not justified (`sync_hint`).
  1. It asks one checkpoint peer at a time with `checkpoint-sync {network, after, cid}`: its
     last finalised checkpoint.
  2. The peer answers `checkpoint-chain` with every checkpoint from there up to its last
     justified one, and its slashing evidence. For each justified checkpoint it adds one
     quorum of the votes of a link that justifies it (`FinalityGadget.justifying_votes`: the
     parent link first, and only as many keys as the requester needs, not every vote). The
     quorum is sized for the requester's view: above its last finalised checkpoint a declared
     set has not been handed over yet, so the old set must co-sign there. A reply
     holds at most 64 justified checkpoints; `more` says another page follows.
  3. The daemon checks the evidence from its own bytes, adds the checkpoints, and replays the
     votes through `add_vote`. That checks each signature, the witness sets (including the
     hand-over of a declared set) and the 2/3 threshold, and derives justification and
     finality itself. A peer cannot make it finalise anything the witnesses did not sign: a
     chain with too few valid votes, or with votes by keys outside the set, moves nothing.
  4. It stops at the first peer that moved it forward. The witness then votes from a justified
     source at or above its stored one, so its slashing protection lets it vote again.
- **Issuance credits.** See [Witnessed issuance](#witnessed-issuance-and-one-witness-set-per-pls-web-410):
  a witness whose view refuses a claim or a Knit fetches the credits it lacks for those keys
  (`claim-request`) and credits each one only with a witness quorum of credits and settlement
  debits (`token.issuance.credit_witnessed`).
- **Devnet.** `checkpoints = true` in the devnet config makes the node wallet keys the witness
  set. `tests/devnet/test_devnet_catch_up.py` kills a node, lets the others finalise three
  epochs, restarts it, and checks that the others count its votes again.

### Protocol v2 activation (KIP-0002)

Two rules start together at one **finalised epoch** `E`, taken from the `activation` table of the
release (`core/activation.py`, `RELEASE_ACTIVATION`) or from `--activation protocol_v2=E` on a
devnet or testnet. The default is no epoch, and then nothing changes. A node treats the rules as
active once its **last finalised checkpoint** has epoch `E` or more, so the lag of finality, not the
clock, decides when a node switches on.

- **Low-s at ingest.** A new signature that a message introduces must be low-s: an `attestation`
  push, a Knit proposal (`from_sig`) or finalisation (`to_sig`), a release claim, a lock request. The
  error is `high-s-signature`. Replay (`checkpoint-chain`), fetched credits, snapshots, evidence, bond
  proofs and everything stored keep both forms.
- **Witnessed issuance.** `Treasury.witnessed_when` turns on: a released reward waits for a witness
  quorum whether or not `--witness-peer` is set, and only bonded attesters count toward k.
- **Constraints.** An epoch needs `--checkpoints` (a node without them refuses to start), and
  `--released-ms` (the release time): the epoch must lie at least a week of epochs after it. A node
  warns at start and once at 7 days, 3 days, 1 day, 6 hours and 1 hour before `E`, and prints a line
  when the rules turn active. A node that is neither a witness nor has `--witness-peer` warns that
  its released rewards stop being credited at `E`.

| Flag | Environment variable | Default | Effect |
|---|---|---|---|
| `--activation protocol_v2=E` (repeatable) | `PULSE_ACTIVATION` (comma-separated) | none (inactive) | The finalised epoch at which protocol v2 switches on; `protocol_v2=none` clears an entry of the release. Needs `--checkpoints`. |
| `--released-ms MS` | `PULSE_RELEASED_MS` | none | Unix ms of the release that sets the epoch; the one-week margin is checked against it. |

## Limits

- The gadget does not choose an epoch's `state`. Witnesses must agree on it, for example the
  head of a feed they all replicate.
- A restarted daemon replays the chain from genesis or from its last finalised checkpoint
  (#447): the gadget is not saved, so one peer must answer the first sync. With no peer
  reachable it stays an observer until one is, and its slashing protection keeps it from
  signing slashable votes meanwhile. The replay checks one quorum of signatures per epoch;
  `--fast-sync` skips the old epochs by restoring a state snapshot of a finalised checkpoint and
  anchoring the gadget there (`FinalityGadget.anchor`, [`FAST_SYNC.md`](FAST_SYNC.md), #460).
- After a restart, evidence and declared sets come back with the first sync, and at most 64
  pieces of evidence travel per reply. Until that sync `account.finality` is the configured
  `--witness` set, including keys that were removed before the restart.
- The default epoch `state` carries no payload yet.
- Removing a slashed key relies on the next checkpoint being built with `propose()`.
  `cast_checkpoint_vote` votes for any target, including one that keeps the key. Nodes that
  hold different evidence propose different checkpoints, so an epoch may not be justified
  until the evidence has spread.
- Votes, evidence and the debit index live in memory. Only the witness's last vote persists.
- Bonds (#439) follow the gadget's last finalised epoch. Right after a restart that epoch is
  genesis again until the first sync (#447), so a bond that has expired can count briefly, and
  no lock is released before then. A slashed or exposed key stays barred
  (`<wallet>.bonds`), and a burned lock stays burned (`<wallet>.witness`).
- A reward that the worker released on a bond the witnesses no longer accept waits for the
  witnesses forever, because their answer `bad-claim` is final. This happens when they hold
  evidence that the worker has not seen, or when they have finalised more than `BOND_MARGIN`
  epochs beyond the worker.
