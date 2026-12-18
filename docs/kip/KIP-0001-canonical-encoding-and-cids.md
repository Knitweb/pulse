---
kip: 1
title: Canonical encoding and CIDs
status: Draft
type: Standards
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: spec/vectors/v1/canonical.json, spec/vectors/v1/cid.json, spec/vectors/v2/limits.json
---

# KIP-0001: Canonical encoding and CIDs

## Summary

Every hash and every signature in the protocol is taken over canonical bytes: a strict,
float-free subset of CBOR, with a CIDv1 (dag-cbor, sha2-256) as the content identity. This KIP
**documents the behaviour of today**. It proposes no change.

## Motivation

Two clients agree on a CID or a signature only if they produce, and accept, exactly the same
bytes. The rule lives in `src/knitweb/core/canonical.py` and in `web/lightnode.js`. A second
description that is checked against both keeps them from drifting, and gives every later KIP one
place to point at.

## Specification

This section describes `src/knitweb/core/canonical.py` (`encode`, `decode`, `cid`,
`cid_of_encoded`). Where the two clients differ, the difference is stated.

**Value model.** `null`, booleans, integers, byte strings, text strings, arrays, and maps.

- Integers are in `-2^64 .. 2^64 - 1`. A larger value has no encoding.
- A text string is Unicode and is written as UTF-8. A string that is not valid Unicode (a lone
  surrogate) has no encoding.
- A map key is a text string, an integer or a byte string. A boolean, `null`, array or map key has
  no encoding and is refused on decode.
- Floats, tags (CBOR major type 6), indefinite-length items and the simple values other than
  `false`, `true` and `null` are not part of the model. Money and state are integers.

**Encoding** (RFC 8949 section 4.2, core deterministic encoding, restricted to the model above).

- An argument uses the shortest head: values 0 to 23 in the initial byte, then 1, 2, 4 or 8 bytes.
- `false`, `true` and `null` are `0xf4`, `0xf5` and `0xf6`.
- A map is written with its entries sorted bytewise by the **encoded key**, ascending, and a key
  appears once.

**Decoding is strict.** A decoder accepts exactly the byte strings an encoder can write, so a
value has one byte string and `encode(decode(b)) == b` for every `b` that decodes. It refuses:
a non-minimal head, a map whose keys are out of order or repeated, an indefinite length, a tag, a
float or other simple value, invalid UTF-8, truncated input and trailing bytes. The refusal is the
typed error `CanonicalError`, and nothing else.

**Limits.** These only refuse input. They never change the bytes of a value inside them, so they
are not hash-critical, and they are pinned by the `v2` vectors:

| limit | value |
| --- | --- |
| nesting depth, on encode and on decode | 64 |
| objects decoded from one buffer | 1,048,576 |
| length of one text or byte string | 1 MiB |
| items in one array or map (the claimed length is refused before the items are read) | 4,000,000 |

A wire frame is a separate limit, 8 MiB (`knitweb.p2p.wire.MAX_FRAME_BYTES`).

**Content identity.** `cid(value)` is a CIDv1 string:
`"b" + lowercase_base32_without_padding(0x01 0x71 0x12 0x20 || sha256(encode(value)))`.
`0x01` is CID version 1, `0x71` the dag-cbor codec, `0x12 0x20` the sha2-256 multihash with its
32-byte length. The CID of an attestation is the CID of its record, and the signature is not part
of that record.

**Signed bytes.** A record is signed over `encode(record)`, so it has one signing input, and
two spellings of one value cannot be signed by accident.

## Test vectors

- `spec/vectors/v1/canonical.json`: 205 cases. 88 encode, 91 refused on decode, 26 refused on encode.
- `spec/vectors/v1/cid.json`: 11 cases.
- `spec/vectors/v2/limits.json`: 12 cases, each limit at its edge and one past it.

Run by `tests/test_conformance_vectors.py` (Python) and `tests/js/conformance.test.mjs`
(`web/lightnode.js`). JavaScript objects have only text keys, so the client declares no
`map-key-non-text` capability. Four accept cases with non-text keys are not run on the accept path,
and the client still refuses their bytes instead of half-decoding them (`EXPECTED_SKIPS`). A
released version never changes (`spec/vectors/README.md`).

## Backwards compatibility

None changes. The KIP records what is in use. Every CID and every signature in existence depends on
these bytes, so a change to the encoding is not an edit of this KIP. It is a new encoding with its
own identifier, introduced by a new KIP, and the old one stays readable.

The limits may be tightened or loosened without changing any CID, because they apply only to what is
refused. A client that disagrees on a limit still agrees on every value inside both limits, and the
`v2` vectors show where it differs.

## Security considerations

- Strict decoding is what makes the encoding canonical. A permissive decoder would let a third party
  produce another byte string, and so another CID, for the same value.
- The limits bound memory and time for input from a peer: depth, object count, string size and a
  claimed array length are all checked before they are spent.
- Fuzzing found and fixed defects in this area (#429): boolean map keys that collapsed onto `1` and
  `0`, an invalid UTF-8 string that raised the wrong error, a lone surrogate that raised the wrong
  error on encode. `docs/FUZZING.md` describes the properties that now pin it.
- Floats are excluded so that no value depends on a floating-point environment.

## Open questions

None that change a byte. A client that cannot represent non-text map keys says so with a
capability.

## References

`src/knitweb/core/canonical.py`, `web/lightnode.js`, `spec/vectors/README.md`, `docs/FUZZING.md`,
`CLAUDE.md` (non-negotiables).

## History

- 2026-12-18: Draft. Documents the behaviour at `main` after #457.
