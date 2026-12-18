# Cross-client conformance vectors

One versioned set of test vectors that every Knitweb client runs, so that two clients agree on the
same bytes, CIDs, signatures and verdicts. Part of the protocol-maturity roadmap (#400, #437).

```
spec/vectors/
  RELEASED            one released version per line (v1, v2, v3, v4)
  v4/
    manifest.json
    ingest.json       the ingest rule of protocol v2: high-s refused for a new signature (KIP-0002)
  v3/
    manifest.json
    finality_proofs.json  light-client finality proofs (docs/LIGHT_CLIENT.md, #453)
  v2/
    manifest.json
    limits.json       decode limits: the largest input accepted and the first one refused
  v1/
    manifest.json     version, capabilities, case count and sha256 of every file
    canonical.json    canonical CBOR: encode, strict decode, and what must be refused
    cid.json          CIDv1 of arbitrary bytes
    keys.json         public key notation (#384) and the address derived from a key
    signatures.json   secp256k1 ECDSA verify, low-s and high-s (#434), DER and notation cases
    node_records.json light-node records signed with Ed25519 and ECDSA P-256
    signed_records.json  check_record: signed, content-addressed records
    attestations.json    attestation envelopes
    checkpoint_votes.json  checkpoint records and checkpoint-vote records
    vote_slashing.json   evidence of double vote, surround vote and double debit
```

`tools/gen_conformance_vectors.py` writes and checks the files. It uses fixed keys and RFC 6979
signatures, so regenerating gives the same bytes.

## Versioning rule

**A released version is immutable. New cases go into a new version.**

* A version is released once it is listed in `RELEASED` on `main`. Its directory is then never
  edited, renamed, extended or deleted: not to fix a typo, not to add a case, not to change a
  verdict. A client that ran `v1` yesterday must run the same `v1` today.
* A new case, a corrected case, or a changed verdict is a new version (`v2/`). `v2` holds the
  cases that are new or different. A client runs every released version in `RELEASED` order, and a
  case with the same `id` in a later version replaces the earlier one (both runners in this
  repository do exactly that), so `v1` stays as it was and the new verdict wins.
* A verdict that the protocol has not decided yet is `accept-for-now`. The high-s form of an ECDSA
  signature is the one such case in `v1` (#434). It was decided in KIP-0002, and the decision is
  **not** a new verdict of `verify`: `verify` keeps accepting both spellings for history (replay,
  snapshots, finality proofs, stored records), so the `v1` cases stay as they are. What is refused is
  a *new* high-s signature at ingest from the activation epoch of protocol v2, which is a different
  question and has its own op, `ingest_signature`, in `v4`, with new ids. Carrying the `v1` cases in a
  later version with `expect: "reject"` would not work: a later case with the same `id` replaces the
  earlier one, so it would turn the historical rule into a refusal.
* Enforced in CI: `python tools/gen_conformance_vectors.py --immutable-since origin/main` fails a
  pull request that changes, deletes or adds a file in a version released on its base branch, or
  drops a version from `RELEASED`. `tests/test_conformance_vectors.py` checks the files against the
  manifest hashes and checks that the generator reproduces them byte for byte.
* To add a version: add `build_v2` to the generator (leave `build_v1` alone), add it to `BUILDERS`,
  run `python tools/gen_conformance_vectors.py --version v2`, and list `v2` in `RELEASED` in the pull
  request that releases it. The generator refuses to write into a version directory that exists.

## Case format

Every file is `{"version", "suite", "note", "cases": [...]}`. A case has an `id` (`suite/op/name`,
unique), an `op` that says what to run, the input, and `expect`:

| `expect` | meaning |
| --- | --- |
| `accept` | the client must accept, and produce exactly the stated output |
| `reject` | the client must refuse, with its typed error (`CanonicalError` for canonical bytes, an error or a `false` verdict from the verifiers). Any other failure, such as a `TypeError`, a crash, or accepting a different value, is a failure |
| `accept-for-now` | accepted today, not decided; run it as `accept` (see the versioning rule) |

Optional fields: `why` (a short reason, `reason` for `check_record`), `source` (where the case came
from, such as the #429 fuzz corpus), `requires` (see capabilities).

JSON cannot carry every value, so values are tagged:

| tag | value |
| --- | --- |
| `{"$bytes": "<hex>"}` | byte string |
| `{"$int": "<decimal>"}` | integer outside the 53-bit range |
| `{"$utf16": "<hex>"}` | text from UTF-16 code units (4 hex digits each), so a lone surrogate survives every JSON reader |
| `{"$float": "0.5"}` | a float (only in `reject` cases; `nan`, `inf` and `-inf` as words) |
| `{"$map": [[k, v], ...]}` | a map with keys that are not plain text: integers, byte strings, or text with a lone surrogate |

The `cbor` field of a case is hex, or, for input too big to write out (`v2`), `{"$repeat": {"head": "<hex>", "fill": "<hex>", "count": n}}`: the bytes of `head` followed by the bytes of `fill` repeated `count` times.

The files are written with `ensure_ascii`, so every non-ASCII character is a `\u` escape.

### Ops

| op | input | what the client does |
| --- | --- | --- |
| `encode` | `value`, `cbor`, `cid` | `encode(value) == cbor`, `cid(value) == cid`, `decode(cbor) == value` |
| `encode_reject` | `value` | `encode(value)` raises `CanonicalError` |
| `decode_reject` | `cbor` | `decode(cbor)` raises `CanonicalError` (strict decode: shortest heads, sorted unique map keys, no indefinite lengths, floats, tags or trailing bytes, and the limits of `v2`) |
| `decode_accept` | `cbor`, `check` | `decode(cbor)` succeeds, is of the type `check.type` (`bytes`, `text`, `array`, `map`) and length `check.length`, and encodes back to `cbor` (`v2`) |
| `cid_of_bytes` | `bytes`, `digest`, `cid` | CIDv1 (dag-cbor, sha2-256, base32) of these bytes |
| `address` | `pub`, `address` | the `pls1` address of a canonical key, or refusal of any other spelling |
| `verify` | `pub`, `msg`, `sig`, `low_s` | `verify(pub, msg, sig)`; and `is_low_s(sig)` when `low_s` is given |
| `canonical_signature` | `sig`, `low` | the low-s spelling of a DER signature, or refusal |
| `node_record` | `record`, `cid` | verify a light-node record over the canonical bytes of the record without `sig` |
| `check_record` | `record`, `cid`, `author_pub`, `sig`, `author_field`, `reason` | `{ok, reason}` as `fabric.attest.check_record` |
| `attestation` | `record`, `author_pub`, `sig`, `author_field`, `cid` | `verify_record`, and the record's CID |
| `cid_of_record` | `record`, `cid` | CID of a checkpoint record |
| `vote_epochs` | `record`, `epochs` | `[source_epoch, target_epoch]` of a well-formed vote, else `null` |
| `slashable_offence` | `a`, `b`, `offence` | the offence two signed records prove, else `null` |
| `vote_slashing` | `record`, `cid` | verify a `vote-slashing` record from its own bytes (no re-execution available) |
| `finality_proof` | `proof`, `trusted_set`, `network`, `min_epoch`, `reason`; on accept also `epoch`, `cid`, `kind` | `verify_proof(proof, trusted_set=..., network=..., min_epoch=...)` (`v3`). The verdict and the reason code must both match. On accept, the item is final as of `epoch`, with CID `cid` and kind `record` or `feed-head` |
| `ingest_signature` | `pub`, `msg`, `sig`, `finalised_epoch`, `activation_epoch` (an integer, or `null`: none), `context` (`ingest` or `historical`) | the signature is accepted iff it verifies and, when `context` is `ingest` and `finalised_epoch >= activation_epoch`, it is not high-s. In the `historical` context it is `verify` alone, at any epoch (`v4`) |

The reference for every verdict is `knitweb.core.canonical`, `knitweb.core.crypto`,
`knitweb.fabric.attest` and `knitweb.fabric.equivocation` at the commit that released the version.
The generator does not trust them alone: the RFC 8949 appendix A examples carry hand-copied bytes,
a second encoder in the generator cross-checks every canonical case, addresses and CIDs are
recomputed with `hashlib`, signatures are made and checked with `cryptography` directly, and one
signature is the published RFC 6979 test vector.

### Capabilities

A case lists in `requires` the capabilities its **accept** path needs. A client without one may
skip that accept path, but must say so (the JS runner commits the exact list of skipped ids) and must
still fail closed: the bytes are refused, never half-decoded. Reject cases are always run.

| capability | meaning |
| --- | --- |
| `map-key-non-text` | maps with integer or byte-string keys. JS objects have text keys only |

## Running the set

| client | runner | cases run |
| --- | --- | --- |
| pulse Python (`knitweb.core`, `knitweb.fabric`) | `tests/test_conformance_vectors.py` | all of `v1`, `v2`, `v3` and `v4` |
| `web/lightnode.js` | `tests/js/conformance.test.mjs` (`node --test`) | all of `v1`, `v2`, `v3` and `v4`; the accept path of 4 `map-key-non-text` cases is skipped and listed |
| ledgerfield/ledgerfield | its `tests/p2p/test_pulse_conformance.py`, fed by a CI step that fetches this set | canonical, `cid_of_bytes`, and the Ed25519 `node_record` cases (ledgerfield has no secp256k1) |
| Knitweb/bt | none | see below |

Both runners in this repository run in the `test` job of `.github/workflows/ci.yml`, the JS one as
its own step with its own Node, so a missing Node fails the job instead of skipping.

**Consuming the set from another repository.** Fetch the files of the versions you run at a pulse
commit SHA, check each file against its `sha256` in `manifest.json`, and pin both the SHA and the
manifest hash. Because a released version never changes, bumping the SHA to a later commit is
mechanical.

```
curl -sSfL "https://raw.githubusercontent.com/Knitweb/pulse/$PULSE_COMMIT/spec/vectors/v1/canonical.json"
```

## Knitweb/bt is not on this set, by design

BT signs and identifies records with canonical JSON, not canonical CBOR: sorted keys, `ensure_ascii`,
bytes as base64, decimals as strings, IDs of the form `prefix_<sha256 hex, 32 characters>`, and an
Ed25519 signature over those JSON bytes (`src/bt/canonical.py`). `docs/ARCHITECTURE.md` in bt says
each side signs its own encoding. No byte-for-byte vector can be shared between the two
encodings, so bt does not run these vectors and forcing it would only produce a second, different
set. What the two have in common is the `did:key` of an Ed25519 key (bt `descriptor.did_key`,
ledgerfield `records.did_key`, `nodeIdFor` in `web/lightnode.js`); a later version may pin it.

## What `v4` adds

`v4` holds one suite, `ingest.json`, with 26 cases of the op `ingest_signature`: the ingest rule of
protocol v2 (KIP-0002). A node refuses a high-s signature that a message newly introduces once its
last finalised checkpoint has epoch `activation_epoch` or more, and accepts it before that epoch and
always as history. The cases cover the boundary (one epoch before, at, and after the activation
epoch, epoch 0, the largest safe integer), no activation epoch, both contexts, signatures that do not
verify, notation, and the live FinField ops-feed head, which is high-s, valid as history and refused
if it were ingested as new. The generator makes them with `Key.sign_high`, so the output is
deterministic. `signatures/verify/high-s-*` in `v1` is untouched.

## What `v3` adds

`v3` holds one suite, `finality_proofs.json`, with 38 cases. The cases are light-client finality
proofs: a quorum of the pinned witness set signed the link from a checkpoint to its direct child,
and a Merkle path puts a record or a signed feed head under the checkpoint's state root
(`docs/LIGHT_CLIENT.md`). The cases cover:

* every reason code;
* the phantom twin of a duplicated last leaf;
* a forged feed head behind a valid path;
* votes for another target.

The generator builds each proof by hand:

* the Merkle tree with `hashlib`;
* the CIDs with the second encoder;
* the signatures with `cryptography`.

It does not use `fabric.finality_proof`, which both runners check against the result.

## What is not in `v1`

* `false-work` and `false-attestation` evidence: verifying them needs a re-execution or the
  cooperative-verification envelope check. `v1` only pins that false-work evidence never verifies
  without one. `web/lightnode.js` reports both as unverifiable (`false`).
* Resource limits are in `v2` (`limits.json`), not in `v1`: `v1` was released without them and is
  immutable. `canonical.py` and `web/lightnode.js` both cap a decoded string at 1 MiB, an array or map
  at 4,000,000 items and a buffer at 1,048,576 objects (`MAX_STRING_LEN`, `MAX_ARRAY_LEN`,
  `MAX_ITEMS`); the nesting depth cap of 64 is in `v1`. A claimed length above `MAX_ARRAY_LEN` is
  refused by every client anyway (the items needed to fill it would pass `MAX_ITEMS` first), so those
  cases pin the verdict, not a difference.
* Signing. `web/lightnode.js` only verifies secp256k1; it signs with Ed25519 or P-256.
* The legacy `tests/fixtures/lightnode_vectors.json`, which `tests/js/lightnode.test.mjs` and
  `tests/test_lightnode_vectors.py` still use for the feed and delegation tests. Its canonical,
  Merkle and secp256k1 sections are covered here; they stay until those tests move over.

## What running `v1` found

The first run of `v1` against the existing clients found these disagreements. Each is a case in `v1`.

| client | disagreement | status |
| --- | --- | --- |
| `web/lightnode.js` encode | a lone surrogate was written as U+FFFD (`63efbfbd`), where Python refuses it: two different strings, one CID | fixed in the PR that adds `v1` |
| `web/lightnode.js` decode | a leading BOM was dropped (`64efbbbf61` decoded to `"a"`, which re-encodes to `6161`): non-canonical bytes accepted | fixed (`ignoreBOM`) |
| `web/lightnode.js` decode | a `__proto__` key was lost (`{"__proto__": 1}` decoded to `{}`) | fixed (`defineProperty`) |
| `web/lightnode.js` decode | invalid UTF-8 raised `TypeError`, not `CanonicalError` | fixed |
| `web/lightnode.js` | integer and byte-string map keys are refused; Python accepts them | by design, capability `map-key-non-text` |
| `web/lightnode.js` decode | no `MAX_STRING_LEN`, `MAX_ARRAY_LEN` or `MAX_ITEMS`: a 1 MiB + 1 string or a buffer of more than 1,048,576 objects was accepted where Python refuses it | fixed, pinned by `v2` |
| ledgerfield `p2p/canonical.py` | a lone surrogate raised `UnicodeEncodeError`, not `CanonicalError` (the class of bug #429 fixed in pulse) | fixed in its consumer PR |
