---
kip: 0
title: The KIP process
status: Draft
type: Process
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: none
---

# KIP-0000: The KIP process

## What a KIP is

A Knitweb Improvement Proposal (KIP) is a numbered document that states, precisely, one part of the
protocol: the bytes, the records or the rules that more than one client must agree on. It either
documents what the code does today or proposes a change, and it says which.

A KIP is for anything that two clients could implement differently and then disagree: an encoding,
a signature rule, a record layout, a verdict, a wire message, an economic rule. It is not for a bug
fix with no protocol effect, product prose, or a roadmap item. Those stay issues and pull requests.

Files live in `docs/kip/` as `KIP-NNNN-slug.md`. `KIP-0000` is this document. The number is the next
free one. A KIP is a pull request that adds its file, so that its text is reviewed like code.
[`docs/SPEC_INDEX.md`](../SPEC_INDEX.md) lists every KIP and maps each protocol area to its document,
its code and its vectors.

## Header

Every KIP starts with a front-matter block:

| key | meaning |
| --- | --- |
| `kip` | the number |
| `title` | a short title |
| `status` | one of the statuses below |
| `type` | `Standards` (a rule two clients must agree on) or `Process` (this document) |
| `created` | the date, `YYYY-MM-DD` |
| `author` | who wrote it. An agent says so |
| `decider` | `owner` |
| `vectors` | the paths under `spec/vectors/` that pin it, or `none` |
| `supersedes` | optional: the KIP it replaces |

## Statuses

| status | meaning | who sets it |
| --- | --- | --- |
| **Draft** | written, not yet reviewed. It may be incomplete, and its open questions are marked | the author, by opening the pull request |
| **Review** | the owner has started to review it. Its text changes only in answer to review | the owner |
| **Accepted** | the owner has decided it. The code may now be written, or changed, to match | the owner |
| **Final** | accepted, implemented, and pinned by released vectors that both clients pass. Its specification no longer changes | the owner, once the Final conditions below hold |
| **Withdrawn** | not going ahead. It stays in the repository, with the reason | the author for a Draft of their own, the owner for any other |

A change of status is a pull request that changes the `status` line and adds one line to the
history at the end of the KIP. **The owner decides.** An agent never moves a KIP past Draft, never
records an owner decision that the owner did not state, and never approves or merges a pull request
that does either. An owner decision is recorded with its date and its source (an issue, a pull
request or a message), quoted as stated. A decision that has not been made is marked `OPEN`.

## Required sections

A `Standards` KIP has these sections, in this order. In a Draft a section may say that it is not
written yet, but it must be there.

1. **Summary**: one paragraph.
2. **Motivation**: the problem, and who it affects.
3. **Specification**: exact enough for a second client to implement it. When the KIP documents
   current behaviour it says so, and names the code. When it proposes a change it separates the
   behaviour of today from the proposal, and marks every undecided point `OPEN`, with its options.
4. **Test vectors**: the vector files that pin it, as paths in `spec/vectors/`, or `none`, with the
   reason.
5. **Backwards compatibility**: what changes for existing records, signatures, peers and stored
   data, and the activation point. A KIP that changes behaviour names its activation point or marks
   it `OPEN`.
6. **Security considerations**: what an attacker can do before and after.

It may add **Owner decisions** (dated), **Open questions**, **References** and **History**.

## Final

A KIP is Final only when all of these hold:

1. The owner has accepted it.
2. **Vectors in `spec/vectors/` exist for it and are released**: the version is listed in
   `spec/vectors/RELEASED` on `main`, and so is immutable (`spec/vectors/README.md`).
3. **Both clients pass them**: the Python runner (`tests/test_conformance_vectors.py`) and the
   JavaScript runner for `web/lightnode.js` (`tests/js/conformance.test.mjs`), in CI on `main`.
4. The code that implements it is merged, and its row in `docs/SPEC_INDEX.md` says so.

A rule that cannot be written as vectors cannot be Final. It is split until its protocol part can.
After Final, the specification is changed only by a new KIP that `supersedes` it. A fix that changes
no behaviour (a typo, a clearer sentence) is allowed.

## Steps

1. Open an issue, or start from a roadmap item, and write the KIP as a Draft pull request. A KIP
   that documents current behaviour adds no protocol decision. One that proposes a change lists
   the options and leaves the choice to the owner.
2. Add vectors in a **new** vector version. A released version is never edited.
3. The owner moves it to Review, then to Accepted or Withdrawn.
4. Implementation pull requests name the KIP. When the vectors are released and both clients pass
   them, the owner moves it to Final.

## Checks in CI

`tests/test_spec_index.py` checks that every KIP has a valid header and the required sections, that
a Final KIP names vectors that exist, that `docs/SPEC_INDEX.md` lists every KIP with its status, and
that every path in the index exists.

## History

- 2026-12-18: Draft.
