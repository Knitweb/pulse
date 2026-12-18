---
kip: 2
title: Low-s signatures and their activation
status: Draft
type: Standards
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: spec/vectors/v1/signatures.json
---

# KIP-0002: Low-s signatures and their activation

## Summary

An ECDSA signature has two valid spellings, `(r, s)` and `(r, n - s)`. Since #434 the code signs in
the low-s form but still **accepts both**. This KIP records that state and the options for refusing
the high-s form. **When, or whether, to refuse it is an open owner decision.** This KIP takes no
position.

## Motivation

A third party can turn a valid signature into its twin without the key. Wherever the bytes of a
signature are part of something that is hashed, stored or compared, the twin is a second spelling
of the same signed statement. The attestation CID is not affected, because it covers the record and
not the signature. A record that embeds a signature is. Refusing the high-s form removes the second
spelling. It also invalidates every stored high-s signature, so it is a protocol decision with an
activation point.

## Specification

**Behaviour of today** (`src/knitweb/core/crypto.py`):

- `sign` and `Signer.sign` return DER, in lower-case hex, in low-s form (`s <= n // 2`).
- `canonical_signature(sig)` folds either spelling to the low-s one. It refuses anything that is not
  minimal DER with both scalars in `1 .. n - 1` (`ValueError`). `is_low_s(sig)` tests for the form.
- `verify` accepts **both** spellings. The fuzz property `check_signature_twin` pins this.
- `web/lightnode.js` (`secp256k1VerifyDigest`) folds `s` to its low form before it verifies, so it
  also accepts both.

**Measured at #434** (`tools/signature_s_share.py`, signatures kept in the repository): 4 distinct
minimal-DER signatures, 1 of them high-s. That one is the frozen live FinField ops-feed head in
`tests/fixtures/lightnode_vectors.json`. Before #434 the signer produced the high form about half
the time, so signatures made earlier, outside the repository, can be high-s as well.

**Not decided: the activation point. OPEN, owner decision.** The mechanisms the repository already
has give these options. None is recommended here.

| option | what it is | what it needs | what it does to stored high-s signatures |
| --- | --- | --- | --- |
| A. Never refuse | `verify` keeps accepting both. A place where signature bytes are identity folds them with `canonical_signature` | no activation, and no vector change | nothing |
| B. From a release | `verify` refuses the high-s form from the release that ships it | every client changes at once, Python and JavaScript. The JavaScript client stops folding | all stop verifying, unless they are named on a list of exceptions |
| C. From a checkpoint epoch | the high-s form is accepted before epoch `E` of the finality gadget and refused from `E` (`docs/FINALITY.md`) | an epoch `E`, agreed by the witnesses, set far enough ahead for clients to update | those made before `E` keep verifying, if the verifier knows the epoch a signature belongs to |
| D. From a wire version | frames at wire version `N + 1` carry only low-s signatures, negotiated per connection (`src/knitweb/p2p/negotiation.py`, `docs/P2P_ROLLING_UPGRADE.md`) | a wire bump and the staged rollout | not covered: the rule is on frames, not on stored records |

Any option may add a short, fixed **list of exceptions** for signatures that are frozen and cannot
be re-signed, such as the ops-feed head above. The list and its owner are part of the decision.

## Test vectors

`spec/vectors/v1/signatures.json` has 96 cases. Four of them are `accept-for-now`, the high-s
verdicts (`signatures/verify/high-s-record`, `-empty`, `-long` and `live-feed-head-high-s`). When the
owner decides to refuse the high form, a **new** vector version carries the same cases with
`expect: "reject"` and `v1` stays as it is (`spec/vectors/README.md`). No such version exists yet,
which is why this KIP cannot be Final.

## Backwards compatibility

Today nothing is refused, so nothing breaks. The choice among A to D decides what breaks, for whom
and when. A signature made after #434 is low-s and is valid under every option. Under B, C and D a
peer that runs a release from before #434 signs high-s about half the time and would be refused.

## Security considerations

- Low-s does not make a signature stronger. It removes a second spelling that a third party can make.
- Until the high form is refused, a record that embeds a signature can be given a second CID, by
  anyone, without the key. Code that needs a stable identity for such a record should fold the
  signature first.
- A refusal that starts without warning splits peers that disagree on the rule. An activation point
  with a margin avoids that, and options C and D are built for it.
- The audited-library work (#454) is tracked separately. Whichever library `verify` uses, the rule
  is the one this decision sets.

## Owner decisions

- Activation point: **OPEN**.

## References

#429 (fuzzing, where the twin was noted), #432, #434, `src/knitweb/core/crypto.py`,
`tools/signature_s_share.py`, `tests/fuzz/fuzzsupport.py` (`check_signature_twin`).

## History

- 2026-12-18: Draft. The activation point is open.
