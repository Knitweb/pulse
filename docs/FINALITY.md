# Finality gadget: checkpoints, finalisation and slashable votes

Code: `src/knitweb/fabric/checkpoint.py` (gadget), `src/knitweb/fabric/equivocation.py`
(evidence), `src/knitweb/p2p/node.py` (wire). Tests: `tests/property/test_finality_gadget.py`,
`tests/interop/test_p2p_finality.py`. Issue #403, part of #400.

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

A slashed key faces two consequences:

1. **Removal from the witness set.** `FinalityGadget.propose(parent, state)` builds the next
   checkpoint. It declares the newest set minus every key with evidence. The removal takes
   effect when that checkpoint is finalised, like any set change. Until then the key still
   counts. The fixed-set argument already allows for its votes.
2. **Penalty hook.** `on_slash(evidence)` is called once per key, when its first evidence
   verifies. This is the place for a PLS penalty. The economics are escrow and release by
   independent attestation, with no cap. This module only calls the hook.

## Credits

A received Knit is still confirmed by the #386 debit-attestation quorum. This is backward
compatible: a node without a gadget behaves exactly as before.

With a gadget, `AsyncioP2PNode` sets `account.finality` to `gadget.policy()`, the witness set in
force at the latest finalised checkpoint. So credits follow witness-set changes, but only once a
change is final. Kept attestations of a removed witness stop counting, because
`count_confirmations` filters on the policy's keys.

Inclusion of a credit under a finalised checkpoint is not used to confirm it. A compact proof of
that is the light-client item of #400.

## Wire

- **Votes.** `send_attestation(peer, vote, checkpoints=[...])` sends an `attestation` message.
  The checkpoint records it needs ride along, oldest first, each with a known parent.
  - The reply is `attestation-ack` with status `kept`, `duplicate` or `slashable`.
  - A second, conflicting vote is kept, not dropped as a duplicate: it is the evidence.
  - `cast_checkpoint_vote(witness, target, peers)` is one epoch's step for a witness node.
- **Evidence.** `gossip_slashing_evidence(peer, evidence)` sends `slashing-evidence`.
  - The reply is `slashing-ack`, or the error `unverified-evidence`.
  - A node without a gadget answers both messages with `unknown-subject`.

## Limits

- The gadget does not choose an epoch's `state`. Witnesses must agree on it, for example the
  head of a feed they all replicate.
- The daemon (`pulse node`) has no epoch timer or flags for the gadget yet.
- Removing a slashed key relies on the next checkpoint being built with `propose()`.
  `cast_checkpoint_vote` votes for any target, including one that keeps the key. Nodes that
  hold different evidence propose different checkpoints, so an epoch may not be justified
  until the evidence has spread.
- Votes, evidence and the `CheckpointWitness` memory live in memory. A witness that restarts
  without its memory could sign a slashable vote.
- Conflicting `knit-debit` attestations are not slashable evidence yet. Credit safety still
  rests on quorum intersection (#386).
