# Specification index

Where each part of the protocol is specified, implemented and pinned by vectors. It is the map from
a protocol area to its document, its code and its test vectors, and it says how far each one has
come. Proposals follow [`docs/kip/KIP-0000-process.md`](kip/KIP-0000-process.md).

`tests/test_spec_index.py` runs in CI. It checks that every path in the tables exists, that every
area below is present, and that every KIP is listed with its real status.

## Protocol areas

| Area | Spec document | KIP | Code | Vectors | Status |
| --- | --- | --- | --- | --- | --- |
| Encoding and CIDs | `docs/kip/KIP-0001-canonical-encoding-and-cids.md` | `docs/kip/KIP-0001-canonical-encoding-and-cids.md` | `src/knitweb/core/canonical.py` | `spec/vectors/v1/canonical.json`, `spec/vectors/v1/cid.json`, `spec/vectors/v2/limits.json` | Executable |
| Signatures and keys | `docs/kip/KIP-0002-low-s-signature-activation.md` | `docs/kip/KIP-0002-low-s-signature-activation.md` | `src/knitweb/core/crypto.py`, `src/knitweb/core/activation.py` | `spec/vectors/v1/signatures.json`, `spec/vectors/v1/keys.json`, `spec/vectors/v4/ingest.json` | Executable. `verify` accepts both spellings as history (the high-s verdicts of `v1` stay `accept-for-now`). From the activation epoch of protocol v2 a new high-s signature is refused at ingest (`v4`). KIP-0002 is Accepted, and no release sets an epoch yet |
| Records | `docs/LIGHTNODE.md` for node records. None yet for signed content records | none | `src/knitweb/fabric/attest.py`, `src/knitweb/fabric/items.py` | `spec/vectors/v1/signed_records.json`, `spec/vectors/v1/node_records.json` | Executable, with no spec document for signed content records |
| Attestations | `docs/COOPERATIVE_VERIFICATION.md` | none | `src/knitweb/fabric/attest.py`, `src/knitweb/fabric/coop.py` | `spec/vectors/v1/attestations.json` | Partly executable. The envelope has vectors. Cooperative verification states are pinned by Python tests only |
| Finality | `docs/FINALITY.md` | none | `src/knitweb/fabric/checkpoint.py`, `src/knitweb/fabric/equivocation.py`, `src/knitweb/ledger/finality.py` | `spec/vectors/v1/vote_slashing.json` | Partly executable. Slashing evidence has vectors. The gadget is pinned by Python tests and the devnet |
| Checkpoints | `docs/FINALITY.md` | none | `src/knitweb/fabric/checkpoint.py`, `src/knitweb/p2p/checkpoint_duty.py`, `src/knitweb/p2p/catchup.py` | `spec/vectors/v1/checkpoint_votes.json` | Partly executable. Records and votes have vectors. Catch-up from peers is pinned by Python tests |
| Light proofs | `docs/LIGHT_CLIENT.md` | none | `src/knitweb/fabric/finality_proof.py`, `web/lightnode.js` | `spec/vectors/v3/finality_proofs.json` | Executable. No daemon request serves a proof yet |
| State snapshots and fast sync | `docs/FAST_SYNC.md` | none | `src/knitweb/fabric/state_snapshot.py`, `src/knitweb/p2p/fastsync.py`, `src/knitweb/fabric/finality_proof.py` | none | Specified, with the wire kinds in `spec/openapi/pulse-node-v1.yaml`. Python tests, a fuzz target and a devnet scenario pin it. No vectors and no JavaScript verifier yet, and the protocol note in the document is not a KIP. The checkpoint record is unchanged |
| Receipts | `docs/PLS_ECONOMICS.md` | `docs/kip/KIP-0003-query-receipts-and-fees.md` | `src/knitweb/token/query_fees.py` | none | Specified, library only. No vectors, no JavaScript verifier, and `pulse node` does not use it yet |
| PLS economics | `docs/PLS_ECONOMICS.md` | `docs/kip/KIP-0004-dynamic-attester-bond.md` | `src/knitweb/token/mint.py`, `src/knitweb/token/issuance.py`, `src/knitweb/ledger/lock.py`, `src/knitweb/token/bond_policy.py` | none | Specified and simulated (`tools/pls_sim.py`). No vectors. Open owner decisions are listed in the document |

**Status words.** *Executable*: a spec document, the code and released vectors exist, and both the
Python runner (`tests/test_conformance_vectors.py`) and the JavaScript runner
(`tests/js/conformance.test.mjs`) run the vectors. *Partly executable*: vectors pin part of the
area. *Specified*: a document and code, with Python tests and no vectors.

## Proposals

| KIP | Title | Status |
| --- | --- | --- |
| `docs/kip/KIP-0000-process.md` | The KIP process | Draft |
| `docs/kip/KIP-0001-canonical-encoding-and-cids.md` | Canonical encoding and CIDs | Draft |
| `docs/kip/KIP-0002-low-s-signature-activation.md` | Low-s signatures and their activation | Accepted |
| `docs/kip/KIP-0003-query-receipts-and-fees.md` | Query receipts and query fees | Draft |
| `docs/kip/KIP-0004-dynamic-attester-bond.md` | Dynamic attester bond and lock duration | Accepted |

## Vector sets

`spec/vectors/README.md` describes the format and the rule that a released version never changes.
Released: `v1` (encoding, CIDs, keys, signatures, records, attestations, checkpoint votes, vote
slashing), `v2` (decode limits), `v3` (light-client finality proofs), `v4` (the ingest rule of
protocol v2: high-s refused for a new signature from the activation epoch, KIP-0002). The list is
`spec/vectors/RELEASED`.
