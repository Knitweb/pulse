---
kip: 3
title: Query receipts and query fees
status: Draft
type: Standards
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: none
---

# KIP-0003: Query receipts and query fees

## Summary

PLS can pay for a query ("give me the latest data"), not only for storage. The client signs a
cumulative receipt per (client, server) pair, and the server settles the latest one once per
checkpoint as one Knit. A fee is a **transfer from the requester, never a mint.** This KIP records
the design as implemented in the library (#457) and the owner decision of 2026-12-18. It adds no
protocol decision. It is not served by `pulse node` yet.

## Motivation

A query fee is only fair if the client can check the answer: a node must not serve stale data and
still be paid (`docs/LIGHT_CLIENT.md`, #455). A Knit per query would cost more than the query, so
payment is cumulative, and is checked in three steps (received, sampled, final).

## Specification

The design is in `docs/PLS_ECONOMICS.md` section 11, and the code is `src/knitweb/token/query_fees.py`.

**The rule.** A query fee moves PLS from the requester's escrow to the server, and from there to the
origin and the attesters. Nothing on this path creates an issuance, a coinbase or a work
attestation. A `query-receipt` is not a `pls-work-attestation`, so it never counts as metered work.

**Receipt.** `query-receipt` is a fabric attestation envelope, author field `client`, over:
`network`, `client`, `server`, `nonce`, `epoch`, `units`, `amount`, `queries`.

- `nonce` rises by one per receipt, `units` (answers covered so far) and `amount` (PLS-wei owed so
  far) only grow, and `epoch` does not go back.
- `queries` is a running SHA-256 over the CIDs of the queries answered, so the client signs for
  exactly the answers that were served. One receipt can cover a batch.

**Received, sampled, final.**

- *Received:* the server checks that each receipt continues the last one exactly, against what it
  served and its advertised pricing. No signature check.
- *Sampled:* the server verifies the signature on a secret sample (HMAC of a server secret and the
  envelope id, 5% by default), and whenever the unchecked amount would pass a credit limit. A bad
  signature refuses the client.
- *Final:* once per checkpoint the server fully verifies the latest receipt and settles it as one
  Knit from the client's escrow, once per epoch. If the latest receipt fails, the last checked one
  is settled, so the server's loss is bounded by the credit limit. An unfunded escrow settles
  nothing, and the receipt stays due.

**Pricing: owner decision of 2026-12-18.**

- The **freshness tier** is the primary unit. A `final` answer, a fresh one that carries a
  light-client finality proof, is charged. `provisional` and `cached` answers are free or
  near-free. `older` reads are free.
- **Bytes served are only a cap:** the fee of an answer is the smaller of its tier fee and a limit
  from its size. Bytes never raise a fee.
- **Records scanned are not charged.**
- The magnitudes are settings (`QueryPricing`). They are not part of this KIP, and it makes no
  statement about prices or value.

**Split** (`FeeSplit`, in basis points of the settled amount): the origin or curator, the
attesters (the R4a rule, `attester_fee`), the server keeps the rest. The **burn share is 0 and is
an open owner decision.** There is no sink for it yet, and the code refuses a non-zero burn share.

## Test vectors

None. The behaviour is pinned by `tests/property/test_query_fees.py` and the query rows of
`tests/property/test_pls_sim.py`, which are Python tests, not cross-client vectors. A receipt
verifier in `web/lightnode.js` does not exist yet either. Both are needed before this can be Final.

## Backwards compatibility

Opt-in and library-only. No existing record, signature or wire message changes, and `pulse node`
does not use it yet. When it is wired in, it needs a wire request for pricing and receipts, which
is a new KIP or an amendment to this one.

## Security considerations

- **No supply from self-dealing.** Where one owner is client, server, origin and attester, PLS moves
  between its own wallets and none is created. A test over 20 checkpoints and the `tools/pls_sim.py`
  query scenario check it. An AST test checks that `query_fees` never imports or calls the mint path.
- **Stale answers are not paid as final.** A client signs a `final` receipt only after
  `verify_proof` (`docs/LIGHT_CLIENT.md`) accepts the answer's proof, and a proof below the
  required epoch is refused.
- **Replay.** A receipt carries the web id (`network`), the pair and a rising nonce.
- **Cost of metering.** Sampling keeps the server's work per answer below the cost of the cheap query
  once a receipt covers about 10 answers (measured, `tools/query_fee_bench.py`).

## Owner decisions

- 2026-12-18: charge on freshness, bytes as a cap, records scanned not charged. Source: #453 and #457.
- Burn share: **0, and OPEN**.
- Open, not decided: the magnitudes, the origin and attester shares, and who the attesters of an
  answer are (the witnesses in its proof, or the cooperative verifiers of the record).

## References

#453, #455, #457, `docs/PLS_ECONOMICS.md` section 11, `docs/LIGHT_CLIENT.md`,
`src/knitweb/token/query_fees.py`.

## History

- 2026-12-18: Draft.
