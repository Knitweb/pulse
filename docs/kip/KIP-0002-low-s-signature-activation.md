---
kip: 2
title: Low-s signatures and their activation
status: Accepted
type: Standards
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: spec/vectors/v1/signatures.json, spec/vectors/v4/ingest.json
---

# KIP-0002: Low-s signatures and their activation

## Summary

An ECDSA signature has two valid spellings, `(r, s)` and `(r, n - s)`. Since #434 the code signs in
the low-s form but accepts both. This KIP decides how the high-s form is refused, and when:

* **Activation** is a **finalised epoch number** `E`, taken from an `activation` table in the
  release, not a date. The default is `None`: inactive, and nothing changes.
* From `E` on, a **new** signature that a message introduces must be low-s (an **ingest** policy).
  Replay, snapshots, finality proofs and stored records keep accepting both forms, so history
  stays valid, including the frozen FinField ops-feed head.
* It is one bundled upgrade, **protocol v2**: the same epoch also makes witnessed issuance
  mandatory (see "Bundled with witnessed issuance").
* `(r, s)` and `(r, n - s)` are one signature for dedup at all times.

## Motivation

A third party can turn a valid signature into its twin without the key. Wherever the bytes of a
signature are part of something that is hashed, stored, compared or counted, the twin is a second
spelling of the same signed statement. The attestation CID is not affected, because it covers the
record and not the signature. A record that embeds a signature is. Refusing the high form at the
door removes the second spelling from everything that is new, without invalidating anything that
exists.

Issue #410 also lists making witnessed issuance mandatory as an open decision "together with the
low-s activation point". Both need an agreed switch-over, so they share one.

## Specification

### Behaviour of today (and of every historical check)

`src/knitweb/core/crypto.py`:

* `sign` and `Signer.sign` return DER, in lower-case hex, in low-s form (`s <= n // 2`).
* `canonical_signature(sig)` folds either spelling to the low-s one. It refuses anything that is
  not minimal DER with both scalars in `1 .. n - 1` (`ValueError`). `is_low_s(sig)` tests for the
  form, `is_high_s(sig)` for a well-formed high form, `signature_identity(sig)` gives the
  spelling-independent identity used for dedup.
* **`verify` accepts both spellings, and does not change.** The fuzz property
  `check_signature_twin` pins this. `web/lightnode.js` (`secp256k1Verify`) folds `s` to its low
  form before it verifies, so it also accepts both.

Measured at #434 (`tools/signature_s_share.py`): 4 distinct minimal-DER signatures in the
repository, 1 of them high-s: the frozen live FinField ops-feed head in
`tests/fixtures/lightnode_vectors.json`. Signatures made before #434, outside the repository, can be
high-s as well.

### The rule (decided)

`crypto.verify_ingest(pub, msg, sig, require_low_s=...)` is the ingest check. It refuses a
well-formed high-s signature when `require_low_s` is true, and otherwise is `verify`. The low-s
test runs before the verified-signature cache, so a high-s signature that a historical check cached
cannot pass at ingest. `core.activation.signature_accepted` is the reference verdict of the
vectors:

```
accepted(sig, context, finalised_epoch, E) =
    verify(pub, msg, sig)
    and not (context == "ingest" and E is not None and finalised_epoch >= E and is_high_s(sig))
```

* **Active** means: the node's last **finalised** checkpoint has epoch `>= E`. The epoch is the
  finality gadget's, not the wall clock's (`docs/FINALITY.md`). A node that is behind by the
  finality lag switches on later than one that is ahead. This is a local ingest policy and not a
  consensus rule: an honest signer always signs low-s, so the difference of a few epochs refuses or
  keeps only a message that a non-conforming signer made.
* **Ingest** is the outer, fresh signature that a message introduces. Checked, with the one error
  code `high-s-signature`:

  | path | signature |
  | --- | --- |
  | `attestation` push, every kind (checkpoint votes, debits, issuance credits, releases, work attestations, snapshot, beacon and batch attestations), including the witness replies a node asked for, which enter by the same handler | the attestation's `sig` |
  | `knit-proposal` | the sender's `from_sig` |
  | `knit-finalize` | the receiver's `to_sig` |
  | `issuance-claim` | the claim's outer `sig` |
  | `lock-request` | the lock's `sig` |

* **Historical**, never checked, so both forms stay valid: replay of the checkpoint chain
  (`checkpoint-chain`), credits fetched from peers (`claim-credit`), state snapshots and fast
  sync, slashing evidence and equivocation reports, bond proofs, the Knit and the attestations
  that a claim embeds, signed feed heads and feed replication, finality proofs, and everything
  stored. The light node's own checks (`secp256k1Verify` on a feed head, finality proofs) are
  historical too.
* **Not covered**: content-record gossip of `FabricNode` (it has no finality gadget, so it has no
  finalised epoch), and the envelope ids of cooperative verification, which bind the exact
  signature on purpose (`coop.envelope_id`: a valid record with someone else's broken signature
  must not frame an honest verifier). Both are unchanged.
* **Dedup.** Wherever a signature is part of a key, `(r, s)` and `(r, n - s)` are one signature,
  before and after activation: `crypto.signature_identity` folds them. The batch dedup of
  cooperative verification (`CoopVerifier._seen`) uses it. Other keys in the code are by author or
  by record CID and already ignore the signature.

### Parameters

| parameter | value | where |
| --- | --- | --- |
| feature | `protocol_v2` | `core/activation.py` (`FEATURES`) |
| default activation epoch | `None` (inactive) | `RELEASE_ACTIVATION`, keyed by network id; `NodeConfig.activation` (`--activation protocol_v2=E`, `PULSE_ACTIVATION`) replaces an entry on a devnet or testnet |
| comparison | active when `finalised_epoch >= E` (the epoch `E` itself counts) | `Activation.active` |
| margin | `genesis_ms + E * epoch_ms >= released_ms + 7 days`: at least a week of epochs after the release (10,080 epochs of one minute) | `MIN_MARGIN_MS`, checked at start |
| soak | at least 2 weeks on the devnet or testnet before a release sets a mainnet epoch | `SOAK_MS`. A process rule for the owner's release: the code cannot know how long a testnet ran |
| warning | at start when `E` is within a week, then once at each of 7 days, 3 days, 1 day, 6 hours and 1 hour left, and a line when it turns active | `WARN_AT_MS`, `near_warning`, `CheckpointDuty.activation_notices` |
| refusal | `high-s-signature` | `AsyncioP2PNode._high_s_refusal`; in `spec/openapi/pulse-node-v1.yaml` |

A release sets `E` and `RELEASE_MS` together, in the same commit, never earlier than a week
before its own publication and never before the soak has run.

### Bundled with witnessed issuance

At `E`, `Treasury.witnessed_when` turns on: a released reward is credited only once a quorum of the
web's witnesses has checked its release claim (#410), whether or not `--witness-peer` is set, and
only attesters with a live bond count toward k (#439). Before `E` nothing changes. This needs
checkpoints, because the epoch is a finalised epoch and a bond is released at one. So:

* a node configured with an activation epoch (by the release table or by `--activation`) and
  without `--checkpoints` **refuses to start**, with a message that says so;
* an activation epoch needs a release time (`--released-ms`, `PULSE_RELEASED_MS`, or `RELEASE_MS`),
  and a node refuses an epoch that is closer than a week;
* a node that is neither a witness nor has `--witness-peer` starts, and prints a loud warning that
  from `E` its released rewards are not credited.

### Choice among the options of the Draft

The Draft listed four options. This KIP takes **C, from a checkpoint epoch**, and narrows it to
what C could not do alone: the rule is on ingest, so no stored signature is invalidated and no list
of exceptions is needed. A (never refuse) is rejected because the second spelling then stays
possible for new records. B (from a release) splits peers that update at different times. D (a wire
version) does not cover stored records, which the ingest rule leaves alone anyway.

## Test vectors

* `spec/vectors/v1/signatures.json` is **unchanged**. Its four high-s verdicts stay
  `accept-for-now`, and they are now the permanent historical rule: `verify` accepts both forms.
* `spec/vectors/v4/ingest.json` has 26 cases of a new op, `ingest_signature`, with the fields
  `pub`, `msg`, `sig`, `finalised_epoch`, `activation_epoch` (or `null`) and `context` (`ingest` or
  `historical`). It covers: high-s accepted before the epoch, refused at the epoch and after it
  (also at epoch 0 and at the largest safe integer), accepted for any epoch when there is none,
  accepted as history at any epoch, low-s always accepted, signatures that do not verify refused
  in both contexts, and the live ops-feed head, which is accepted as history and refused if it were
  ingested as new.
* Why a new op and new ids, and not `verify` cases with `expect: "reject"` in a later version: a
  later version replaces an earlier case with the same `id`. A `reject` under a
  `signatures/verify/high-s-*` id would turn the historical rule of `v1` into a refusal, and would
  make `verify` refuse the form that replay and snapshots must keep accepting. The ingest rule is
  not a verdict of `verify`, so it has its own op.

Both clients run them: `tests/test_conformance_vectors.py` (Python, `core.activation.signature_accepted`)
and `tests/js/conformance.test.mjs` (`web/lightnode.js`, `signatureAccepted`). The status stays
Accepted until the vectors are released on `main` and pass in both clients; the owner then moves it
to Final.

## Backwards compatibility

* **Default: nothing changes.** With no activation epoch (the default of every release until the
  owner's release sets one) a node accepts both forms and credits rewards as before. The vectors
  `v1` to `v3` pass unchanged, and no CID or golden value moves.
* **History is valid.** Signatures made before activation, stored or replayed after it, verify as
  they did, including the high-s feed head of the FinField ops feed.
* **Peers that have not updated.** A peer on code from before #434 signs high-s about half the time,
  and from `E` the updated nodes refuse its new signatures. The margin of a week, the soak of two
  weeks and the warnings are there so that every operator has updated by `E`.
* **Objects in flight at `E`.** An object signed before #434 and first pushed after `E` (a stored
  claim, a lock) is refused as new. It is re-signed by its owner, which yields a low-s signature.
* **Witnessed issuance from `E`.** A daemon that credited its own rewards at once must have witness
  peers by then (`--witness-peer`) or its rewards wait.

## Security considerations

* Low-s does not make a signature stronger. It removes a second spelling that a third party can
  make, from everything new.
* Until `E`, a record that embeds a signature can be given a second CID by anyone, without the key.
  Code that needs a stable identity for such a record folds the signature first
  (`signature_identity`).
* Checking only the outer signature of a message is enough because an embedded signature is
  introduced by the message that first carried it, and that message was checked then. An embedded
  high-s signature from before `E` stays valid on purpose.
* The rule is local, so an attacker cannot use it to make nodes disagree on finality: it decides
  which new messages a node keeps, never what finality or history says.
* The audited-library work (#454) is tracked separately. Whichever library `verify` uses, the rule
  is the one this decision sets.
* The refusal reveals no key material and costs one DER parse per message, and only from `E` on.
* A margin that is too short splits peers that update late. The one-week minimum, the two-week soak
  and the loud warnings address that. The owner can always move `E` later in a release, never
  earlier than a week before its publication.

## Owner decisions

* 2026-12-18, a message to the coordinating session, quoted as stated: "kies zelf een activatiepunt
  en groote en looptijd dynamisch afhankelijk vraag en gebruik" (choose the activation point, and
  the size and duration, yourself, dynamically depending on demand and usage). The activation
  mechanism, its constants and this rule were chosen by the author under that delegation. They are
  placeholders that a review can revise. Size and duration of the attester bond are KIP-0004.
* Open for the owner: the **mainnet epoch**. No release sets one yet. A release does, after the
  soak of two weeks on the devnet or testnet and at least a week before its publication.

## References

#400, #410 (mandatory witnessed issuance), #429 (fuzzing, where the twin was noted), #432, #434,
#454, #455, #467, `src/knitweb/core/crypto.py`, `src/knitweb/core/activation.py`,
`tools/signature_s_share.py`, `tests/fuzz/fuzzsupport.py` (`check_signature_twin`),
`tests/property/test_protocol_v2_activation.py`.

## History

- 2026-12-18: Draft. The activation point is open.
- 2026-12-18: Accepted (the owner delegated the parameters on 2026-12-18). The activation point is a
  finalised epoch, the rule is an ingest policy, and it is bundled with mandatory witnessed
  issuance as protocol v2. Vectors `v4` added. Final once they are released and pass in both clients.
