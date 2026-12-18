# Public testnet bootstrap kit

Deployment-*readiness* half of the "Public testnet with an explorer" item of #400. Nothing in
this directory deploys anything, signs anything real, or opens a socket to a non-localhost
address. It is config templates and documentation so that, once the owner makes the decisions in
[`LAUNCH_CHECKLIST.md`](LAUNCH_CHECKLIST.md), turning this into a running testnet is translation,
not design work.

| File | What it is |
|---|---|
| [`genesis.example.toml`](genesis.example.toml) | Every field a testnet genesis needs, with placeholder values. Tested against the daemon's real `NodeConfig` (`tests/test_testnet_genesis_template.py`) so it cannot silently drift. |
| [`bootstrap_peers.example.json`](bootstrap_peers.example.json) | The schema `pulse node --bootstrap-peers` reads to find initial peers (see "How a node joins" below). Validated offline by `tools/check_bootstrap_peers.py` (never resolves or dials an entry) with the exact same checker the daemon uses. |
| [`deploy/docker-compose.example.yml`](deploy/docker-compose.example.yml) | A Compose template for one witness daemon. |
| [`deploy/pulse-node.service.example`](deploy/pulse-node.service.example) | A systemd unit template for the same. |
| [`LAUNCH_CHECKLIST.md`](LAUNCH_CHECKLIST.md) | The owner decisions that must be made before any of this is deployed for real. |

## How a genesis is actually produced

`pulse node` has no genesis file. What makes a set of daemons one testnet is: every node using
the **same** witness set, witness quorum, `--checkpoints`, `--checkpoint-genesis-ms` and
`--epoch-ms` (so they all compute the same genesis checkpoint and agree on epoch boundaries —
`docs/FINALITY.md`, "Shared genesis and epochs"), and the same network id (`pulse wallet new
--network`). `genesis.example.toml` is a single place to write those values down before copying
them into each node's own `--flag`/`PULSE_*` invocation; it is not something the daemon reads.

The only thing in a testnet's genesis that is actually **signed** is the bootstrap allowance
(seeding PLS into a web that starts at zero supply, because every reward is a fraction of an
escrow and a web with no PLS can never pay one — `docs/PLS_ECONOMICS.md` §3.2/§12, G9, #472). That
signing step is entirely **the owner's, off-repo, with the root key**: this kit holds no key, no
amount and no recipient, and `genesis.example.toml` ships with the allowance closed
(`allowance_cap = 0`). Read `docs/PLS_ECONOMICS.md` §12 ("Owner runbook: bootstrap allowance")
before opening it for a real testnet — it is the full runbook (decide → configure every witness
identically → `pulse allowance sign` → `pulse allowance show` → `pulse allowance redeem` →
verify). This document does not repeat the key-handling steps; the root key's own handling is the
owner's root-DID manual, not something this kit re-describes.

## How a node joins

`pulse node --bootstrap-peers FILE` (`PULSE_BOOTSTRAP_PEERS`) reads a bootstrap-peers file —
exactly `bootstrap_peers.example.json`'s schema — and does the translation an operator used to
do by hand: every entry whose `roles` include `witness` or `checkpoint` is added to this node's
`--witness-peer` / `--checkpoint-peer` lists (additively — an explicit `--witness-peer`/
`--checkpoint-peer` keeps working unchanged, and a peer named by both collapses to one), and
**every** entry, any role, is also dialed once at start as a peer-exchange seed to grow the
general peer directory. `FILE` is always a local path — the schema has no signature field, so
there is nothing to verify a *fetched* list against, and this daemon never fetches one over the
network; give it a `--bootstrap-peers FILE` you already have on disk. A `witness`-role entry
also switches on witnessed issuance (`Treasury(witnessed=True)`) and the witness-chase loop,
exactly as giving the same peer by `--witness-peer` already does.

A few things this flag deliberately does **not** do:

- **It never supplies `--witness KEY` itself.** A `peer_id` in the file is format-checked only
  (a well-formed public key hex), never authenticated against anything — so it is used only to
  recognise and skip this node's own entry, never to decide who is a trusted witness. The witness
  set still decides the genesis checkpoint (`docs/FINALITY.md`, "One witness set per PLS web") and
  must already be identical, by separate configuration, on every daemon before any of them starts.
- **It cannot feed a `role: relay` entry into `--relay`.** This kit's `address` field is a bare
  peer endpoint (`HOST:PORT` or a peer URI); `--relay` needs an http(s) mailbox base URL
  (`RelayPool`), a different shape entirely. A relay-role entry is still dialed as a
  peer-exchange seed, same as any other role, but reaching an actual relay pool still needs
  `--relay URL` or a signed `bootstrap-registry` (below), by hand.
- **An unreachable entry never blocks or refuses the start.** The peer-exchange dial runs in the
  background, after the daemon is already listening; a dead entry (normal for a real network) is
  skipped and logged (`bootstrap peers (FILE): reached R/N (...)`), not fatal. A
  witness/checkpoint-role entry that never answers is simply retried every epoch tick, same as a
  dead `--checkpoint-peer` given by flag always was.
- **It does nothing while `--checkpoints` is off.** Witness/checkpoint-role entries have no flag
  to feed without checkpoints running; the daemon says so once at start and still uses every
  entry as a peer-exchange seed.

The node still reaches the rest of a testnet through the flags that already existed:

- **`--witness KEY` (repeatable) / `--witness-quorum N`** — the trusted witness set every node of
  the web must agree on (`PULSE_WITNESSES`, `PULSE_WITNESS_QUORUM`). Always explicit, never from
  `--bootstrap-peers` (above).
- **`--witness-peer HOST:PORT` (repeatable)** — witness daemons this node asks to confirm a
  received credit or a release claim (`PULSE_WITNESS_PEERS`). Needs `--witness`.
- **`--checkpoint-peer HOST:PORT` (repeatable)** — peers this node sends checkpoint votes and
  slashing evidence to, and syncs finality from (`PULSE_CHECKPOINT_PEERS`). Needs `--checkpoints`.
- **`--relay URL` (repeatable)** — mailbox relays this node is reachable through when it is behind
  a firewall (`PULSE_RELAYS`); **`--bootstrap FILE` / `--bootstrap-publisher KEY`** — a
  *publisher-signed* `bootstrap-registry` record (`src/knitweb/p2p/bootstrap.py`) listing relays a
  node's pool should pick up, ranked by region. This existing "bootstrap" is relay discovery, not
  the same thing as "initial peers" in the general sense — don't confuse the two, and don't
  confuse either with `--bootstrap-peers` (plural) above.

`tools/check_bootstrap_peers.py` and `pulse node --bootstrap-peers` share one validator
(`knitweb.p2p.bootstrap_peers.check_bootstrap_peers`), so the offline check and the daemon can
never silently drift on what counts as a well-formed bootstrap-peers file.

## `--checkpoints` and the witness set from day one

A testnet needs `--checkpoints` on and the full witness set configured identically at every node
**from the first node that starts**, not added later:

- **Witnessed issuance (#410, #433)** only credits a release claim once a quorum of the
  configured witnesses attest it, and a witness without `--checkpoints` cannot run attester
  bonds at all (bonds are locks that release only at a finalised epoch — `docs/FINALITY.md`,
  "Locks and attester bonds in the daemon").
- **Lock/burn (#436, #442)**: a slashed or exposed key's locks are burned through the same
  finality gadget; without checkpoints there is no finalised epoch to burn or release against.
- **The bootstrap allowance (#472)** is checked against "the last finalised epoch" (the sunset
  rule) — meaningless without checkpoints.

Practically: every witness daemon gets `--witness` (the same list, same order doesn't matter but
same *set*), the same `--witness-quorum`, `--checkpoints`, the same `--checkpoint-genesis-ms`
and the same `--epoch-ms`. A daemon with a different witness set computes a different genesis
checkpoint and its votes never count for the others (`docs/FINALITY.md`, "One witness set per PLS
web") — this is a fail-safe, not a fail-open, mismatch.

## What is NOT included here

- A live host or a DNS name. Every address in this kit is an RFC 2606/5737 placeholder
  (`*.example`, TEST-NET IPs) — see `tools/check_bootstrap_peers.py --strict-placeholder`.
- A real genesis signature or a real bootstrap-allowance record. `allowance_cap = 0` throughout;
  the placeholder `allowance_authority` in `genesis.example.toml` is deliberately invalid base58
  so it fails `parse_authority` if copied as-is.
  `tests/test_testnet_genesis_template.py::test_commented_allowance_authority_placeholder_fails_closed`
  checks this.
- A real witness, checkpoint or relay keypair. Every `peer_id` and witness key in this kit is
  correctly shaped hex nobody holds the private key for.
- A funded faucet, or any PLS allocation to anyone, anywhere, in this kit.
- An activation epoch. KIP-0002's mechanism (`--activation FEATURE=EPOCH`, `--released-ms`, #473)
  is merged and real, but `genesis.example.toml` leaves it unset: *when* `protocol_v2` turns on
  for this testnet is an owner decision (`LAUNCH_CHECKLIST.md`), not a template default. The
  template shows the shape as a commented-out example.
- Which explorer serves this testnet, and its CORS/rate-limit posture. See
  `LAUNCH_CHECKLIST.md` and `docs/API.md` / `spec/openapi/pulse-node-v1.yaml` for the existing
  relay's own CORS (`Access-Control-Allow-Origin: *`) and rate-limit defaults (120 req/min/IP),
  which an explorer's own API does not automatically inherit.
- Any deployment, DNS change, or outward network call. Deploying from this kit still needs a
  **separate** owner go-ahead naming the actual host/domain (`LAUNCH_CHECKLIST.md`).
