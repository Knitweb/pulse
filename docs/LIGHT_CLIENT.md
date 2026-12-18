# Light-client finality proofs

Code: `src/knitweb/fabric/finality_proof.py` (export and verify) and `verifyFinalityProof` in
`web/lightnode.js` (verify). Tests: `tests/property/test_finality_proof.py`, and the vector set
`spec/vectors/v3/finality_proofs.json`, which both clients run. Measurements:
`tools/light_proof_bench.py` and `tools/light_proof_bench.mjs`. Issue #453, part of #400.

A full node runs the finality gadget (`docs/FINALITY.md`). A light client, such as the browser
node, holds no votes and no checkpoint tree. A finality proof lets it check one statement by
itself:

> the record (or signed feed head) with CID `X` is final as of epoch `E`.

The client also needs one trusted value, the id of the web's witness set, which it pins out of
band.

This is the check that a paid query needs: a node that serves stale data cannot produce a proof
for a recent epoch, and a client that requires "final at epoch ≥ E" refuses the stale answer.

## The state root

A checkpoint commits to `state`, the CID of the accepted state at the epoch boundary. For a proof,
that state is a `checkpoint-state` record:

| field | value |
|---|---|
| `kind` | `checkpoint-state` |
| `root` | SHA-256 Merkle root, hex: the duplicate-last tree of `core.crypto.merkle_root`, the same tree a feed uses |
| `length` | number of items |

- **Leaves.** A leaf is `sha256(canonical(item))`, which is also the digest of the item's CID. Leaves are sorted, so the same items give the same root on every node.
- **Items.** An item is a record (a map) or a signed feed head in its wire form `{feed, root, length, fork, sig}`.
- **One head per feed.** `StateTree` keeps at most one head per feed. The head in a final state is therefore that feed's head as of the epoch. This is what "the latest data" means for a light client.
- **Agreement.** Witnesses must agree on the state, as they already must for any `state` (`docs/FINALITY.md`, Limits).

## The proof

`export_proof(gadget, checkpoint, tree, item)` returns one canonical record:

| field | content |
|---|---|
| `kind` | `finality-proof` |
| `network` | the web id, as in every signed vote |
| `witnesses`, `quorum` | the witness set in force at the checkpoint, sorted, and its quorum. Together with `network` they hash to the set id `FinalityPolicy.set_id(network)` |
| `checkpoint` | the finalised checkpoint `c` |
| `child` | its direct child `c'` (`c'.parent` is the CID of `c`, `c'.epoch = c.epoch + 1`) |
| `votes` | `[pub, sig]` pairs, sorted by key: a quorum of the set signed the vote `c -> c'`. The verifier rebuilds each vote record, so the record does not travel |
| `state` | the `checkpoint-state` record whose CID is `c.state` |
| `item`, `index`, `path` | the item, its leaf index and one sibling hash per tree level |

The exporter refuses four cases:

- a checkpoint that is not finalised in its gadget;
- a checkpoint, or a child, that declares a new witness set;
- a set whose quorum is not above 2/3;
- an item that is not in the state.

## What the verifier checks

`verify_proof(proof, trusted_set=..., network=..., min_epoch=...)` and `verifyFinalityProof(proof,
{trustedSet, network, minEpoch})` run the same checks in the same order. They return the first
failing reason, or `ok` with the epoch, the item's CID and its kind (`record` or `feed-head`).
Neither ever throws.

| reason | refused when |
|---|---|
| `malformed` | the record does not have the exact shape above, a key or hash is not in canonical lowercase notation, or a value has no canonical bytes |
| `wrong-network` | the proof is for another PLS web |
| `untrusted-set` | `witnesses`, `quorum` and `network` do not hash to the pinned set id. The set is never taken from the proof alone |
| `weak-quorum` | the quorum is at most 2/3 of the set, so the "more than 2/3" rule holds even for a web that runs with a low `--witness-quorum` |
| `set-change` | the checkpoint or its child declares a new witness set |
| `not-a-child` | the child does not extend the checkpoint by exactly one epoch |
| `stale` | the checkpoint's epoch is below `min_epoch`, the client's freshness requirement |
| `state-mismatch` | the state record is not the checkpoint's `state` |
| `not-a-record` | the item is not a map |
| `bad-path` | the index is out of range, the path length is not the tree height, the last node of an odd level does not pair with itself, or the path does not lead to the root |
| `bad-feed-head` | the item has the shape of a feed head, but the feed author's signature fails |
| `bad-vote` | a vote entry is not a `[pub, sig]` pair, is repeated or unsorted, or comes from a key outside the set |
| `too-few-votes` | fewer votes than the quorum |
| `bad-signature` | a vote signature does not verify over the rebuilt vote record |

**Order.** The cheap checks run first. The ECDSA checks run last: at most one for a feed head,
then one per vote.

**Path binding.** The index is bound to the path. A path has exactly the tree height, and the
direction at each level comes from the index bits. A duplicated last node must pair with itself.
An item therefore has one provable position, and the phantom twin of the last leaf cannot be
claimed.

## Why one link is enough

The proof carries one quorum link, `c -> c'`. It does not replay the justification of `c` from
genesis:

1. An honest witness votes from the highest justified ancestor of its target
   (`FinalityGadget.source_for`). For a target whose parent is `c`, that source is `c` only if
   `c` is justified in the witness's view.
2. The gadget's safety assumption is fewer than `2q − n` byzantine witnesses, which is in
   particular fewer than `q`. Under it, at least one of the `q` signers is honest, so `c` is
   justified in some honest view.
3. Justification only grows as votes arrive, so `c` is justified in the view that holds all the
   votes.
4. There, the quorum link from `c` to its direct child finalises `c`.

If the assumption fails, a proof can be forged. At that point the gadget's safety has failed too,
and its slashing evidence names the keys. A proof is therefore exactly as strong as finality
itself.

**Lag.** Epoch E is final once its child at E + 1 has a quorum. A proof for E therefore exists one
epoch after E, plus the time the votes take to arrive.

## Witness-set changes

A proof is checked against one pinned set. A checkpoint that declares a new set, and the child
that would finalise it, are refused (`set-change`).

After the change is final, the client pins the new set id, which `pulse node` prints. A proof
under the old pin is then `untrusted-set`.

A chain of hand-over proofs, in which the old set finalises the checkpoint that declares the new
one, would let a client follow changes without re-pinning. It is not implemented. Witness sets
change only when a key is slashed.

## Measurements

`python tools/light_proof_bench.py --dump DIR`, then `node tools/light_proof_bench.mjs DIR/*.json`.
Apple M2, Python 3.12, Node 26. Each time is the median of 50 runs. The Python times are cold:
the signature caches of `core.crypto` are emptied before every run, as for a proof a client sees
once. `web/lightnode.js` verifies secp256k1 in BigInt arithmetic, without a native library.

| witnesses n | quorum q | state leaves | path length | proof, canonical CBOR | proof, JSON | verify, Python | verify, `web/lightnode.js` |
|---|---|---|---|---|---|---|---|
| 4 | 3 | 6 | 3 | 1,582 B | 1,676 B | 0.69 ms | 3.5 ms |
| 7 | 5 | 10,000 | 14 | 2,938 B | 3,055 B | 1.16 ms | 6.1 ms |
| 21 | 15 | 100,000 | 17 | 6,214 B | 6,379 B | 3.33 ms | 17.1 ms |

- **Size.** Keys, signatures and hashes travel as hex text, so each costs twice its raw size:
  - about 210 bytes per vote, a key and a DER signature;
  - 68 bytes per key of the witness set;
  - 66 bytes per tree level.

  The set and the quorum dominate.
- **Time.** The ECDSA checks dominate, one per vote. The Merkle path costs microseconds.

## Limits

- **The daemon does not yet commit a state tree.**
  - `pulse node` still votes on the marker state `epoch_state`.
  - `run_node(checkpoint_state=...)` can supply `StateTree(...).cid` once the witnesses agree on the items of an epoch.
  - Until then, proofs come from a gadget that a caller drives, as in the tests.
- **No wire message.** A light client cannot yet ask a daemon for a proof. Catch-up from peers (#447) already sends finalised checkpoints with their justifying votes between daemons. A `finality-proof` request is a follow-up.
- **Proofs are per item.** A batch of items under one checkpoint could share the votes and use a multiproof (`fabric/feed_multiproof.py`).
- **A feed head proves the head, not the entries.**
  - The client verifies each entry against the head's root with `fabric/feed_proof.py`, or with the light node's `FeedVerifier`.
  - "Final" also says nothing about entries appended after the epoch. A client that needs a newer head requires a higher `min_epoch`.
