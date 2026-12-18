# State snapshots and fast sync

Code: `src/knitweb/fabric/state_snapshot.py` (format, offer, checks), `src/knitweb/p2p/fastsync.py`
(export, serve, fast sync), `FinalityGadget.anchor` in `src/knitweb/fabric/checkpoint.py`,
`DebitWitness.state_items` / `adopt_items` (`ledger/finality.py`) and `LockBook.state_items` /
`adopt_items` (`ledger/lock.py`). Tests: `tests/property/test_state_snapshot.py`,
`tests/property/test_fast_sync.py`, `tests/interop/test_daemon_fast_sync.py`,
`tests/devnet/test_devnet_fast_sync.py`. Measurements: `tools/snapshot_bench.py`. Issue #460, part
of #400.

A node that joins late, or was offline for long, should not replay all of history. Catch-up from
peers (#447, `docs/FINALITY.md`) replays the finalised chain from genesis: one quorum of
signatures per epoch, and nothing for the state behind it. With a snapshot the joiner

1. asks the checkpoint peers for an offer and verifies it by itself against the witness-set id
   it pins from its own configuration;
2. downloads the chunks and checks each against the manifest;
3. restores the state and anchors its gadget at the finalised checkpoint of the snapshot;
4. catches up above that checkpoint with the existing path.

It trusts no peer for anything it cannot prove. Both halves are off by default.

| Flag | Env | Meaning |
|---|---|---|
| `--snapshot-every N` | `PULSE_SNAPSHOT_EVERY` | A witness daemon cuts a snapshot of its state at the first tick of every N-th epoch, writes it to `<wallet>.snapshots/`, and serves the last two that are committed to a finalised checkpoint. Default 0, off. Needs `--checkpoints`. |
| `--fast-sync` | `PULSE_FAST_SYNC` | A daemon that starts from genesis first restores a finalised snapshot from the `--checkpoint-peer`s, then catches up. Without an offer it falls back to the plain catch-up. Default off. Needs `--checkpoints` and a checkpoint peer. |

## The snapshot

The state is a set of canonical maps, one per fact. Every witness has the same items for the
same state, in any order.

| Item | Holds |
|---|---|
| `snapshot-meta` | version, web id, epoch, the witness set (validator set) and quorum in force. Exactly one. |
| `snap-account` | a key, its balances and its sender nonce (the view of a witness, `DebitWitness`) |
| `snap-supply` | `minted` and `funded` of the view, and `bootstrap_minted` when it is not 0; with the lock book's `snap-burned` these are the supply counters |
| `snap-bootstrap` | the next record number of one bootstrap-allowance authority (`docs/PLS_ECONOMICS.md` §3.2); only when the web has credited an allowance |
| `snap-frozen` | a key that was exposed: no debit from it is attested |
| `snap-issued` | a work digest and the issuance that credited it, so a restored witness never credits the same work twice |
| `snap-lock`, `snap-burned`, `snap-exposure` | the lock book: every signed lock with its state (`locked`, `released`, `burned`), the burned total and the key exposures. The attester set is the locks of purpose `attester-bond`. |
| a feed head | a signed `{feed, root, length, fork, sig}`, at most one per feed, when the caller has feeds to commit |

**Not in a snapshot.**

- A witness's *own* signatures: its debit attestations, issuance credits and lock releases. Another
  witness cannot sign for that key. A witness that adopts a snapshot keeps the signatures it made
  itself, so it still returns the same attestation for a nonce it signed and refuses a second Knit
  for it (no double debit).
- The escrow (#393). It is the treasury of one daemon, not state the witnesses share, so witnesses
  could never agree on a root that contains it. It stays in `<wallet>.escrow`.
- Bond proofs and the bar set of `BondView` (`<wallet>.bonds`): each node learns them from peers.
- Evidence and declared witness sets: they come with the first `checkpoint-sync` above the anchor.

### Root and chunks

The items are the leaves of a `StateTree` (#455): `sha256(canonical(item))`, sorted, under the
duplicate-last SHA-256 Merkle root. That is the `checkpoint-state` record `{kind, root, length}`, so
an item of a snapshot can also be proved to a light client with the proofs of `docs/LIGHT_CLIENT.md`.

The sorted leaves are cut into aligned runs of `2^k`, the chunks. The largest `k` (at most 10) is
taken for which every chunk stays under 1 MiB.

The **manifest** is `{kind, v, network, epoch, checkpoint, state, chunk_leaves, nodes}`. `nodes` is
the tree level above one run of leaves (`StateTree.layer(k)`); the last run may be shorter. A joiner
checks it once: the nodes fold to `state.root`, and their number is `⌈length / chunk_leaves⌉`. Then
each chunk on its own: it has exactly the expected number of leaves, canonical map items in strictly
increasing leaf order, and hashes (duplicate-last, `k` rounds) to its node. A truncated, padded,
reordered, altered or misplaced chunk fails. The checks are the same on every chunk, so chunks can
come from different peers in any order.

### The commitment, and the checkpoint record

The root has to be tied to a checkpoint that is final. **The checkpoint record does not change**
(`{epoch, parent, state, witnesses?}`; no field is added, no version flag is needed). Two ways
bind the root to it, and a joiner accepts either:

1. **`Checkpoint.state` is the snapshot's `checkpoint-state` CID.** This needs the witnesses to agree
   on the items of an epoch (`run_node(checkpoint_state=...)`; `docs/FINALITY.md`, Limits).
2. **A quorum certificate.** A quorum of the witness set in force signed a `snapshot-attestation`
   `{kind, v, network, epoch, checkpoint, state, witness}` naming the epoch, the checkpoint and the
   state CID. This is what `--snapshot-every` produces.

The daemon does not put the snapshot root in `Checkpoint.state`. Witnesses' views are not identical at
an epoch boundary (a debit reaches some witnesses first), and the checkpoint chain has no escape from
a split: every later checkpoint is a descendant of the one that was voted on, so witnesses that
disagree on the state of one epoch would stall finality from then on. A certificate that does not reach a
quorum costs nothing: no snapshot is offered for that epoch, and the next one is tried.

The state root does not depend on the checkpoint CID (the meta item has the epoch, not the CID),
so a web that does use way 1 can compute the state first and the checkpoint after it.

## Export and serve

`pulse node --snapshot-every N`, on a daemon whose wallet key is a witness:

1. At the first tick of epoch `E`, `E mod N = 0`, before any peer step, the daemon cuts its state
   (`CheckpointDuty.snapshot_step`), writes the snapshot atomically to `<wallet>.snapshots/`, signs
   a `snapshot-attestation` of its root and keeps it.
2. It sends that attestation to the checkpoint peers every tick until they hold it, as an
   `attestation` message. A peer keeps an attestation only from a key of a known witness set, for
   its web, with a valid signature, and at most four distinct roots per epoch.
3. A snapshot is **offered** only when its checkpoint is finalised in this node's own gadget with a
   quorum link to its child, and it is committed (way 1 or 2). A snapshot of a checkpoint that is
   not final is never offered and none of its chunks is served.
4. Retention: the last two offerable snapshots, plus any newer ones that are not offerable yet (at
   most four). The only finalised snapshot is never deleted because newer ones piled up. Older
   files are removed.

Wire (one request kind, all canonical CBOR, inside the usual frame cap):

| Message | Reply |
|---|---|
| `{kind: "snapshot-request", network, want: "offer"}` | `{kind: "snapshot-offer", manifest, link, certificate}`: the newest offerable snapshot. `link` is a `finality-link`: the quorum link from the checkpoint to its direct child (the proof of #455 without an item). `certificate` is the sorted `[pub, sig]` pairs of the quorum, empty for way 1. |
| `{kind: "snapshot-request", network, want: "chunk", manifest, index}`, with `manifest` the CID of the offered manifest | `{kind: "snapshot-chunk", manifest, index, items}` |
| `attestation` carrying a `snapshot-attestation` | `attestation-ack` |

A node without `--snapshot-every` answers `unknown-subject`. An older node answers `unknown-kind` to a
`snapshot-request` and `bad-attestation` to a `snapshot-attestation`; the sender goes on without it.

## Fast sync

`fast_sync(p2p, peers)` (`--fast-sync`, run by the epoch loop before the first catch-up, three tries):

1. **Offers.** It asks up to eight checkpoint peers for an offer. Each offer is verified exactly
   (`verify_offer`), in this order:
   - the shape;
   - the `finality-link` against the witness-set id of its own configured set (never a set taken from
     the offer): a quorum above 2/3, each signature on the rebuilt vote record, and no set change;
   - the manifest names that checkpoint, epoch and web, and its nodes fold to its root;
   - the root is committed: `Checkpoint.state` equals the state CID, or a quorum of that set signed it.

   A peer whose offer fails is not asked again. The newest verified epoch wins.
2. **Chunks.** Each chunk is requested from a peer that offered the winning manifest, rotating, and
   checked (`verify_chunk`). A chunk that does not verify is dropped, its peer is marked bad for
   the rest of the sync, and the chunk is asked from the next peer. If no peer has it, the sync fails
   and **nothing has changed**.
3. **Meta.** The assembled items hold exactly one `snapshot-meta` that matches the verified web, epoch,
   witness set and quorum.
4. **Restore.** The witness view and lock book are replaced together, or not at all
   (`state_snapshot.adopt`). Every lock signature and exposure is checked again. If this node's own
   view is *ahead* of the snapshot (it attested a nonce, issued work or froze a key that the snapshot
   does not show), it keeps its own state and only anchors.
5. **Anchor.** `FinalityGadget.anchor(checkpoint, policy)` makes the checkpoint justified and finalised,
   the base of the chain, with the set that signed its link. Its ancestors and their votes stay unknown:
   a vote whose source is below the anchor is refused as an unknown checkpoint, and parent walks stop at
   it. The gadget never counts a key outside the anchored set.
6. **Catch up.** `catch_up_checkpoints` then fetches the chain above the anchor (#447), with every vote
   checked by `add_vote`.

Only epochs after the anchor are ever replayed. The restored view is saved before fast sync returns.

**First statistical, then exact.** What a snapshot costs to check is one hash per leaf and one quorum
of signatures, so every chunk is checked exactly and nothing is sampled. The statistical stage belongs to
what comes after the checkpoint: records arrive as `received`, become `sampled` with the attestations of
cooperative verification and `final` below a finalised checkpoint (`docs/COOPERATIVE_VERIFICATION.md`),
and the gadget's `last_finalised` after the anchor is the epoch that closes their windows. The joiner
asks several peers for offers and takes the newest verified one, so one stale or lying peer does not
set the starting point.

## Protocol note (KIP style)

This is the protocol note for the item. It is not a KIP (`docs/kip/KIP-0000-process.md`): the owner decides
what becomes one, and a Draft can be cut from this section. The wire kinds are in
`spec/openapi/pulse-node-v1.yaml`.

- **Summary.** Add snapshot records, one attestation kind, one request kind and a gadget anchor, so a
  node can start from a finalised checkpoint.
- **Checkpoint record.** Unchanged. `Checkpoint.state` keeps its meaning (an opaque CID). No version
  flag is needed, and `spec/vectors/v1` to `v3` are not touched.
- **New record kinds.** `snapshot-meta`, `snap-*` items, `snapshot-manifest`, `snapshot-attestation`
  (author field `witness`), `finality-link`, `snapshot-offer`. All are canonical CBOR; none is hash
  critical for existing records.
- **New messages.** `snapshot-request` and its replies; `snapshot-attestation` over `attestation`.
- **Compatibility.** An old node needs none of the new kinds: it only receives them from a peer that runs
  with `--snapshot-every` or `--fast-sync`, and it refuses them with an error (see above). A web may mix
  nodes with and without the flags.
- **Security.** A snapshot is as strong as finality: a forged one needs a quorum of the pinned witness
  set to sign a link and a root. Under the gadget's assumption (fewer than `2q − n` byzantine
  witnesses) at least one signer of the link is honest, so the checkpoint is final. A witness signs a
  root only for the state it holds. A set change before the anchor is refused (the offer's link fails
  `untrusted-set` against the configured set), so such a web uses the plain catch-up.
- **Open point.** Putting the root in `Checkpoint.state` (way 1) needs witnesses to agree on the state
  of an epoch. A future version could add a field or a declared cut to the checkpoint once the
  protocol has an agreed order for the records behind the state; that would be a record change and
  go behind a version flag.

## Measurements

`python -m tools.snapshot_bench` starts a devnet of real daemons with checkpoints and
`--snapshot-every`, sends the transfers that every daemon attests, runs until the epochs are final and
a snapshot of a finalised checkpoint is offered, and then joins a fresh node twice, with the signature
caches emptied. Apple M2, Python 3.12, five daemons, epoch 600 ms, 500 transfers to 100 payees (103 state items), a node joining after
53 finalised epochs; the median of 5 joins, one process on loopback, so link latency is not in it.

| part | replay time | replay bytes | snapshot time | snapshot bytes |
|---|---|---|---|---|
| checkpoint chain | 112 ms | 118,200 B | 6 ms | 17,472 B |
| view: records behind it / snapshot | 292 ms | 254,412 B | 7 ms | 26,362 B |
| **total** | **403 ms** | **372,612 B** | **13 ms** | **43,834 B** |

- **Replay** is the checkpoint chain from genesis (`checkpoint-sync`) plus the work to rebuild the view
  from the records behind it. No peer serves those records today, so that row is a lower bound: the
  canonical bytes of the 500 Knits and the time to attest them again in a fresh view. A real replay
  also has to find them.
- **Snapshot** is the offer, the link, the manifest, one chunk and the restore, then `checkpoint-sync`
  above the anchor (epoch 50).
- Bytes are the canonical encoding of every request and reply, without frame headers.
- Both joiners end with the same witness view; the tool asserts it.
- The replay rows grow with history, the snapshot row with the number of accounts: more transfers between
  the same accounts add records to replay and nothing to the snapshot.

## Limits

- **Witnesses must hold the same state at the cut.** With transfers in flight at the boundary the roots
  differ, no certificate reaches a quorum, and no snapshot is offered for that epoch. On a busy web
  that can repeat; a shorter `--snapshot-every` helps. An agreed cut is future work (see the open point).
- **A restart forgets the attestations.** The snapshots on disk are reloaded, but the certificates are
  kept in memory, so a node offers again from its next snapshot epoch, not from the ones it cut before.
- **A set change before the anchor** sends a joiner back to the plain catch-up. It pins the configured
  set, and the proof refuses a checkpoint that changes the set or whose child does.
- **Escrow and bonds stay local** (see above), as do evidence and the declared sets above the anchor.
- **One manifest in one frame.** The offer carries 64 hex characters per chunk, so the 8 MiB frame
  cap allows about 120,000 chunks of up to 1,024 items.
- **No serve budget.** A chunk request is answered like any other request; the snapshot messages have no
  budget of their own yet.
- **Feed heads.** The format carries signed feed heads (`Snapshot.build(heads=...)`), but the daemon does
  not capture any: it gossips no fabric records yet (`docs/DEVNET.md`), and heads that differ between
  witnesses would keep the roots apart. A daemon snapshot holds none.
- **A restored witness view is a witness's own.** It has not signed the debits it adopted, so it serves
  no credit it did not sign (`claim-request` fetches them from peers as before).
