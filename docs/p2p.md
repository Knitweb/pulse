# P2P Architecture

How a Knitweb peer reaches other peers, replicates signed state, discovers the
rest of the Web, polices misbehavior, and self-heals after churn. This documents
the `knitweb.p2p` package and the two node stacks that consume it
(`knitweb.p2p.node.AsyncioP2PNode` and `knitweb.fabric.node.FabricNode`).

A single, load-bearing invariant runs through everything below: **a frame is
opaque, length-prefixed canonical CBOR, and no carrier ever re-encodes it.** A
signed record (a `Knit`, a `FeedHead`, an `EquivocationReport`, an author-signed
fabric record) keeps byte-identical bytes from the moment it is framed to the
moment a peer verifies it, so a fresh Knit's CID is the same whether it crossed a
TCP socket or an HTTP relay mailbox.

## Layering

```
                      AsyncioP2PNode            FabricNode
                  (feeds, Knits, PEX,        (Web record gossip
                   equivocation gossip)       + convergence)
                          \                       /
                           \                     /
                            +--- _dispatch ------+      carrier-agnostic handler:
                            |                           request map in, map out
        ----------------------------------------------------------------
         transport.Dialer  ──routes by PeerAddress.transport tag──►
         transport.Transport (Protocol): dial() / listen() / close()
              │                                   │
         TcpTransport ("tcp")             RelayTransport ("relay")
         asyncio sockets                  HTTP store-and-forward mailbox
              │                                   │
        ----------------------------------------------------------------
         wire: write_frame_bytes / read_frame_bytes
               (4-byte big-endian length prefix + canonical CBOR)
              │
         core.canonical (float-free canonical CBOR — the byte-identity floor)
```

Cross-cutting primitives sit beside the carriers and are reused by **both** node
stacks: `discovery` (PEX), `reputation` + `policing` (the consequence ledger),
`anti_entropy` (the convergence loop), and `metrics` (integer observability).

## The wire (`p2p/wire.py`)

The framing is deliberately boring so the security properties stay in the feed
and ledger primitives, not the transport. `write_frame_bytes` is the single
source of truth: it `core.canonical.encode`s the map and prepends a 4-byte
big-endian length. `read_frame_bytes` reverses it and re-decodes through
`canonical.decode`, rejecting any non-canonical encoding as a `WireError`.
`read_frame` / `write_frame` wrap the byte functions for an `asyncio` stream;
`RelayTransport` calls the byte functions directly. Because both carriers emit
**the same bytes from the same map**, signed-record byte-identity is carrier-
independent.

Guards: `MAX_FRAME_BYTES` (8 MiB) caps a frame on both encode and decode; an
empty, truncated, oversized, or non-canonical frame is a `WireError`.

Typed (de)serializers convert domain objects to/from canonical wire maps:
`feed_head_{to,from}_record`, `multiproof_{to,from}_record`,
`knit_{to,from}_record`, and `equivocation_report_{to,from}_record`. These do
structural validation only; the cryptographic checks live in the fabric/ledger
layers and are always re-run from the received bytes.

## Pluggable transport (`p2p/transport.py`)

Real Knitweb peers are mostly behind NAT/firewalls, so a node cannot assume
inbound raw TCP works. The wire layer is therefore split from the *carrier*:

- **`Transport`** (a `runtime_checkable` `Protocol`) is the carrier. It knows how
  to `dial(peer, request) -> response` (one-shot request/response) and how to
  `listen(handler)` (accept inbound requests and feed each decoded map to the
  handler). It never inspects the payload. `close()` releases resources and
  `local_address()` returns the `PeerAddress` peers should dial.

- **`PeerAddress`** is a frozen, hashable dataclass carrying a `transport` tag
  (`"tcp"` / `"relay"`), classic `host`/`port`, and an opaque `params` map. It
  has a canonical string form via `uri()` / `parse_peer_uri` (`tcp://host:port`
  or `relay://mailbox@base_url`).

- **`Dialer`** routes each outbound dial to the transport that owns the peer's
  `transport` tag (`Dialer.register` / `Dialer.dial`). One node holds a single
  `Dialer` registered with every transport it speaks, so directly-dialable TCP
  peers and NAT'd relay-mailbox peers coexist behind one `dial` call.

### TcpTransport (`tag = "tcp"`)

The original direct-socket behavior, extracted verbatim. `dial` opens a one-shot
`asyncio.open_connection`, writes one request frame, reads one response frame,
and closes. `listen` runs an `asyncio.start_server` accept loop. Two
deterministic, integer carrier-level knobs bound it against floods (PRs #41):

- **`max_inbound`** (default `DEFAULT_MAX_INBOUND = 64`) — an `asyncio.Semaphore`
  caps how many inbound connections are *served* at once; excess connections
  queue without fanning out unbounded handler coroutines.
- **`read_timeout_s`** (default `DEFAULT_READ_TIMEOUT_S = 30`) — a single-frame
  read deadline; a slow-loris peer that stalls mid-frame is dropped at the
  deadline, freeing its slot.
- **`connect_timeout_s`** (default `DEFAULT_CONNECT_TIMEOUT_S = 5`) and
  **`request_timeout_s`** (default `DEFAULT_REQUEST_TIMEOUT_S = 10`) bound the
  outbound side (#405).
  - `dial` gives up on the connect after the first, and on writing the request and
    reading the reply after the second.
  - Either way it raises `TimeoutError`. That is an `OSError`, so every caller that
    already skips an unreachable peer also skips a silent one.
  - A timed-out connection is aborted, not flushed.
  - A `FabricNode` then backs off from that peer. It skips the peer for at least 1 s, then
    doubles per consecutive timeout up to 30 s (`PEER_BACKOFF_MIN_S` /
    `PEER_BACKOFF_MAX_S`). One answered request clears the backoff.
  - `reconcile_tick` reconciles its peers concurrently. A silent peer then costs a
    tick at most one deadline, and never delays the others.

Exactly one frame is read per connection, so a peer cannot pipeline a flood down
a single accepted socket. Both knobs are integers with no randomness and live
entirely in the carrier — they never touch the framing bytes, so byte-identity
is untouched.

### RelayTransport (`tag = "relay"`, `p2p/relay.py`)

An HTTP client for a store-and-forward PHP relay (`api/relay/send` and
`api/relay/fetch`; server-side implementation and deploy tooling live in
`deploy/5mart/`). A firewalled node *listens* by registering a mailbox and
polling `fetch`; a peer reaches it by `send`-ing to that mailbox instead of
opening a socket. The relay is a dumb pipe: it carries **the same opaque,
length-prefixed canonical-CBOR frame** the TCP transport carries, base64-wrapped
only to survive the HTTP/JSON hop. The relay never decodes the payload and this
client only base64-(de)codes the exact bytes `wire` would have written to a
socket — so no signed bytes change.

Request/response correlation over a one-directional mailbox: each request frame
is tagged with a fresh integer `_relay_rid` and a `_relay_reply_to` mailbox; the
responder sends its reply (carrying the same `rid`) back to `reply_to`. These
`_relay_*` keys live in the **transport envelope** only — `_strip_envelope`
removes them before any signed/business logic, so they never enter
canonical/hashed bytes. `HttpPoster` is an injectable stdlib-`urllib` seam (run
off-loop via `asyncio.to_thread`) so tests drive an in-memory relay without a
socket.

### Hole-punch seam (`tag = "hp"`, `p2p/holepunch.py`)

The STUN-assisted hole-punch transport slots in behind the same `Transport`
protocol: it implements `listen` exactly as TCP does, differing only in how its
listening socket becomes reachable (rendezvous → simultaneous-open → hand the
connected socket to the same handler loop). Neither the protocol nor the node
layer needs to change. See the `HOLE-PUNCH SEAM` note on `Transport.listen`.

The coordination spider is an injected `Rendezvous`. `InMemoryRendezvous`
serves tests; **`HttpRendezvous` is the production binding** to a relay host's
`api/relay/punch` endpoint (`deploy/5mart/api/relay/punch.php`), speaking a
four-action JSON API (`whoami`/`register`/`resolve`/`unregister`) over the same
injectable `HttpPoster` seam the relay transport uses. BitTorrent-tracker
model: the public host is server-observed (unspoofable), the port is the
listener's declared bound port; registrations are owner-pinned per IP and
expire on a short TTL. A resolved-but-undialable endpoint (crashed listener,
symmetric NAT) is treated ICE-style as a dead candidate: `dial` falls back to
the peer's relay mailbox instead of failing, so the relay is the floor and a
punched direct TCP session — byte-identical frames — is the fast path.

## Node stacks

Both nodes are constructed with an optional `transport` (defaults to a
`TcpTransport`) plus optional `extra_transports`, register them all on a shared
`Dialer`, and expose a single **carrier-agnostic** `_dispatch(msg) -> msg`
handler that the listening `Transport` feeds every decoded request to — whether
it arrived over a TCP stream or a relay mailbox poll. The TCP path additionally
wraps `_dispatch` in a per-socket `_handle_peer` that owns connection-level
concerns (the banned-peer gate keyed on the socket endpoint, and malformed/
oversized-frame penalties). The relay path has no socket, so it stamps the
sender's mailbox identity onto the request as the `ENVELOPE_PEER_KEY` transport
envelope key; `_dispatch` honours the *same* ban gate, then drops the key.

### AsyncioP2PNode (`p2p/node.py`)

The Phase-3 peer: static peers, signed feed replication, partial Merkle
sync, equivocation gossip, PEX, and a two-party Knit (payment) handshake.

- **Full feed sync** — `sync_feed(peer, feed_id)` requests every entry
  (`count = null`) and checks the full entry set against the signed `FeedHead`
  via `fabric.feed.verify_entries`.
- **Partial (range) feed sync** (PR #30) — `sync_feed_range(peer, feed_id,
  start, count)` transfers `count` entries plus an `O(count + log n)` range
  multiproof (`fabric.feed_multiproof.prove_range`) instead of the whole log,
  then authenticates the slice against the signed head with
  `verify_range_multiproof`. A verified `FeedSlice` is trusted exactly as much as
  the feed author without holding the full history. The server side is
  `_serve_feed`, which serves a whole feed only from `start == 0` and otherwise
  serves the requested window plus the shared-path proof.
- **Conflict quarantine + consequence** (PR #31) — `_merge_replica` compares an
  incoming `FeedReplica` against what the node holds. `_conflict_reason` detects
  same-`(length, fork)`-different-root equivocation (`check_conflict`) or a
  rewrite of an already-signed prefix (`check_prefix_conflict`). On conflict the
  feed is frozen (`frozen_feeds`) and `_consequence_on_conflict` either builds a
  portable `EquivocationReport` (`fabric.equivocation.prove_equivocation`) and
  bans the feed key, or applies a graded `FEED_CONFLICT` penalty for a prefix
  rewrite.
- **Equivocation gossip** — `gossip_equivocation_report` sends a proven report;
  `_handle_equivocation_report` re-verifies it from its own bytes
  (`verify_equivocation_report`) before banning + freezing, so a forged report is
  a no-op on the receiver.
- **Knit handshake** — `send_knit` runs propose → accept → finalize over three
  round-trips, validating each step with `ledger.knitweb.validate_knit` and
  applying the Knit locally only after the peer finalizes the identical Knit.
  `_handle_knit_proposal` / `_handle_knit_finalize` are the server side, with
  per-sender-nonce replay protection (`_seen_incoming_nonces`).
- **Provisional credit** — the receiver cannot see the sender's balance, so a
  finalized incoming Knit is held in `AccountNode.pending` (`pending_balance`),
  not in the spendable balance. `confirm_received(knit_id, attestations)` moves
  it to the Braid once a quorum of trusted witnesses (`ledger/finality.py`:
  `FinalityPolicy`, default quorum `⌊2n/3⌋ + 1`) has signed `knit-debit`
  attestations. A `DebitWitness` attests at most one Knit per sender nonce and
  only when its view of the sender's balance covers the amount. **A node with no
  witness keys configured never confirms: its received PLS stays pending.**
- **Attestations** — `send_attestation(peer, att)` pushes one signed envelope
  `{record, author_pub, sig}` as an `attestation` message; the reply is
  `attestation-ack` with a `status`. `_handle_attestation` keeps it only for a
  subject the node holds pending, once per attester key, after checking it:
  - `knit-debit` (witness): the Knit id must be in `account.pending` and the key
    in its `FinalityPolicy`. At quorum the credit is confirmed (`"confirmed"`).
    On a node with a `gadget`, an attestation that conflicts with an earlier one
    of the same witness for the same sender nonce is answered with `"slashable"`
    and becomes `double-debit` evidence.
  - `pls-work-attestation` (re-execution): the issuance CID must be escrowed in
    the node's `treasury`. The record names the job CID, the result digest and the
    verdict `"useful"`. The attester's owner comes from the signed `node-profile`
    and owner `node-delegation` that ride along (`p2p/owner.py`, the same record
    types as `web/lightnode.js`, with a secp256k1 node key); without them the
    owner is unknown and the attestation is refused. At `attestations_required`
    distinct foreign owners the reward is paid out (`"released"`). Browser and
    BT nodes (Ed25519 or P-256 keys) cannot sign work attestations yet.
  - `checkpoint-vote` (finality gadget, `fabric/checkpoint.py`): only on a node
    with a `gadget`. The checkpoint records the vote needs ride along in
    `checkpoints`. The status is `"kept"`, `"duplicate"` or `"slashable"`. A
    conflicting second vote is kept as evidence. With a gadget,
    `account.finality` is the witness set of the latest finalised checkpoint.
  - `records-verified` (cooperative verification, `fabric/coop.py`): only on a
    node with a `coop` verifier. One signed batch of the record envelopes its
    sender checked. The status is `"kept"`, `"duplicate"` or `"slashable"` (it
    names a record this node found bad). `query_record_state(peer, cid)` asks a
    node for a record's state (`record-state`: `received`, `sampled`, `final` or
    `rejected`, with `risk_ppm`). See
    [`COOPERATIVE_VERIFICATION.md`](COOPERATIVE_VERIFICATION.md).
  - `coop-beacon` (#431): only on a node with a `coop` verifier that has a beacon
    committee. One committee member's share of an epoch: a commit to its next
    secret and the reveal of an earlier one. The status is `"kept"`,
    `"duplicate"` or `"own"`.

  A repeated or re-signed attestation returns `"duplicate"` and counts once.
  How a witness learns of a debit is unchanged (`DebitWitness`).
- **Slashing evidence** — `gossip_slashing_evidence` sends a `vote-slashing`
  record (a double or surround vote, a double debit, or a false record attestation) as
  `slashing-evidence`. The receiver
  re-verifies it from its own bytes before the key is slashed; the reply is
  `slashing-ack`. Checkpoints, finalisation, witness-set changes and the safety
  argument are in [`FINALITY.md`](FINALITY.md).

### Running a node (`pulse node`)

> **With no witnesses configured (`--witness` / `PULSE_WITNESSES`), received
> PLS stays pending and cannot be spent.** This is the default. Confirmation
> needs a trusted witness set and a quorum of their attestations.

`pulse node --wallet w.cbor --listen 127.0.0.1:9100` runs `run_node` from
`app/cli.py`, an `AsyncioP2PNode` over the wallet. It autosaves the wallet when
its state changes. How it settles is set by `NodeConfig`. Flags override
environment variables.

| Flag | Environment variable | Default | Effect |
|---|---|---|---|
| `--witness KEY` (repeatable) | `PULSE_WITNESSES` (comma-separated) | none | Trusted witness public keys. Lowercase compressed secp256k1 hex. |
| `--witness-quorum N` | `PULSE_WITNESS_QUORUM` | ⌊2n/3⌋+1 | Witness attestations needed to confirm a received Knit. |
| `--attestations-required K` | `PULSE_ATTESTATIONS_REQUIRED` | 1 | Independent owners needed to release a reward escrowed in this node's treasury. |
| `--delegation PATH` | `PULSE_DELEGATION` | none | An owner-signed `node-delegation` (JSON) for the wallet's key. |
| `--relay URL` (repeatable) | `PULSE_RELAYS` (comma-separated) | none | Mailbox relay base URLs (e.g. `https://5mart.ml`). The node is also reachable through them, next to TCP. |
| `--bootstrap PATH` | `PULSE_BOOTSTRAP` | none | A signed `bootstrap-registry` record (JSON). Its relays join the pool after the `--relay` URLs. |
| `--bootstrap-publisher KEY` | `PULSE_BOOTSTRAP_PUBLISHER` | none | The public key the registry must be signed by. Required with `--bootstrap`. |
| `--region TAG` | `PULSE_REGION` | none | This node's coarse region, `EU` or `EU-NL`. Registry relays in that region are tried first. |
| `--checkpoints` | `PULSE_CHECKPOINTS` | off | Run the finality gadget over the `--witness` set ([`FINALITY.md`](FINALITY.md#daemon)). |
| `--checkpoint-genesis-ms MS` | `PULSE_CHECKPOINT_GENESIS_MS` | none | Genesis time shared by all daemons of the web. Required with `--checkpoints`. |
| `--epoch-ms MS` | `PULSE_EPOCH_MS` | 60000 | Checkpoint epoch length. |
| `--checkpoint-peer ADDR` (repeatable) | `PULSE_CHECKPOINT_PEERS` (comma-separated) | none | `HOST:PORT` or peer URI that receives checkpoint votes and slashing evidence. |

- **Relays.** The relays form a `RelayPool` sharing one random mailbox; the node
  prints its `relay://mailbox@url` address at start.
  - A dial goes to 2 relays at once (`fanout`) and takes the first reply. If both
    fail or time out it fails over to the next relays.
  - A relay that fails is tried last for 30 s (`_BACKOFF_S`).
  - A request that arrives through several relays is handled once.
  - One URL works like a single relay.
- **Bootstrap registry** (`p2p/bootstrap.py`). A `bootstrap-registry` record lists
  relays, each with an optional region. The publisher signs it like a
  `node-profile`, and each update names the record it replaces by CID in `prev`.
  - The daemon accepts the record only if the pinned `--bootstrap-publisher` key
    signed it; otherwise it does not start. `verify_chain` audits a series of
    updates.
  - A region is a continent code with an optional ISO 3166-1 country code: `EU`,
    `EU-NL`. Nothing finer is accepted. The continent comes first because AF, AN,
    AS, NA and SA are also country codes.
  - `order_relays` puts relays in the same country first, then the same continent,
    then the rest, keeping the publisher's order within each group. The pool dials
    in that order, so the first fanout goes to the nearest relays, and the node
    advertises the first one.
  - A region is self-declared and optional. No code derives it from an IP address.
- **Witnesses.** With witness keys set, a received Knit stays pending until
  `attestation` messages from a quorum of those keys arrive. It is then
  confirmed and spendable.
  - Without witness keys, received credit stays pending.
  - No witness set is trusted by default, because trusting arbitrary keys
    would confirm anything.
- **Treasury.** Every daemon holds a `Treasury`. A reward escrowed in it is
  released by work attestations from `K` owners that differ from both the
  consumer's owner and the worker's owner.
  - `complete_job(p2p, consumer, job, proof, escrow=…, timestamp=…,
    consumer_owner=(profile, delegation))` records a finished job.
    - It completes the job the way `Marketplace.run_job` does:
      `reward_verified_work` re-verifies the work, settles the escrow from the
      local `consumer` to the daemon's wallet, and escrows the bounded reward.
    - Call it from `run_node(..., on_start=...)`, which gives access to the
      live node.
  - **Escrow persists** in `<wallet>.escrow`.
    - It is an atomic canonical-CBOR snapshot (`store.save_escrow` /
      `store.load_escrow`). The autosave writes it after the wallet, and it is
      loaded at start.
    - It holds:
      - the escrowed issuances (each CID re-checked on load);
      - the rewarded job digests and `total_minted`, so a proof is not
        rewarded twice across a restart;
      - the verified owner records, so the consumer's owner is known again.
    - An entry the wallet already shows as paid is dropped on load.
- **Delegation.** At start, the daemon signs its `node-profile` naming the
  delegation, and it fails to start if the delegation is not valid for its key.
  - Its outgoing attestations then carry the profile and the delegation, so
    receivers can resolve its owner.
  - When this daemon is the worker, it knows its own owner.
  - An owner creates a delegation with
    `knitweb.p2p.owner.delegation_record(owner_priv, node_pub, not_before=…, expires=…)`
    (times in ms) and saves it as JSON.
- **Invalid settings.** A malformed key, an out-of-range quorum or an invalid
  delegation stops the daemon at start.

**Limits.**
- The consumer of a job is a local `AccountNode`. A payment flow from a remote
  consumer is not part of the daemon yet.
- Kept attestations live in memory. With `K > 1`, a restart drops a partial
  set, so attesters have to send them again.
- Do not change the wallet or `<wallet>.escrow` from another process while
  the daemon runs: the autosave writes them from memory.
- The owners of a job's consumer and worker must be known before the
  attestation that would release it arrives. They come from attestation riders
  or a local `learn_owner` call. An attestation that arrives earlier stays kept,
  and nothing retries it.

### FabricNode (`fabric/node.py`)

The smallest useful "live Web" peer (issue #9): it owns a fabric `Web`, signs
each locally woven record under its author key, and gossips it to every known
peer. `weave(record)` weaves locally and broadcasts; `sync_from(peer)` pulls a
peer's full record set for catch-up. Because `Web.weave` is content-addressed and
idempotent, gossip converges to an identical node set regardless of arrival order
or duplicates — once settled, two nodes share the same
`fabric.items.web_state_root` (they have **converged**). `_ingest_signed`
verifies a domain-separated author signature (`_RECORD_TAG`) before weaving;
`_handle_peer` turns a forged author signature into an `INVALID_SIGNATURE`
penalty on the relaying peer.

This node reuses the Phase-3 primitives directly rather than inventing a new
transport: the same `wire` framing, the same `PeerAddress`/`Dialer`/`Transport`,
the same `reputation`/`metrics`.

## Peer discovery — PEX (`p2p/discovery.py`)

For the Web to grow beyond hand-configured peers, a node tells a peer the
addresses it knows, the peer merges them and replies with its own, and over a few
rounds the component converges on the same peer set — classic peer-exchange, the
bootstrap Bitcoin/libp2p use before a full DHT.

The module is a **transport-free core**: `PeerDirectory` (dedup + merge +
deterministic, sort-ordered sample), the canonical `peer-exchange` message
(`PEER_EXCHANGE_KIND`), and a pure `handle_peer_exchange` (merge-and-reply). A
share is bounded by `DEFAULT_SHARE_K = 32` so an advertised set never grows with
the directory. Dedup is carrier-aware: `PeerDirectory`'s key folds in the
transport tag and sorted `params`, so a relay mailbox peer and a TCP peer never
collide.

`AsyncioP2PNode` wires it in (PR #36): the directory is seeded from the
`StaticPeerBook` (`directory_from_peerbook`), and `bootstrap_peers(seeds)` runs
one PEX round against each seed through the shared `Dialer` — identical frame
bytes over `tcp://` or `relay://` — folding replies in via `bootstrap_round` and
returning the count of newly-learned peers. An unreachable or non-PEX seed is
skipped without sinking the round.

## Reputation + policing — the consequence loop

Detection without a consequence is toothless, so the **detect → prove →
consequence** loop is closed across two modules (PR #31):

- **`p2p/reputation.py`** — `PeerReputation` holds a per-peer integer
  misbehavior score; `penalize` adds an `Offense`'s weight and returns whether
  the peer is now banned (`is_banned` at or above `DEFAULT_BAN_THRESHOLD = 100`).
  `Offense` weights are graded by how objective/severe the offense is:
  `MALFORMED_FRAME` (10) and `OVERSIZED_FRAME` (20) are cheap noise;
  `INVALID_SIGNATURE` and `STALE_OR_FORGED_PROOF` (50) are serious; a
  `FEED_CONFLICT` or `EQUIVOCATION` (100) is cryptographically provable and
  triggers a one-shot ban. `decay` / `decay_all` (called explicitly per Pulse
  epoch) rehabilitate. **No wall-clock and no randomness** — two honest nodes
  observing the same offense stream reach the same ban verdict.

- **`p2p/policing.py`** — pure glue from proof to consequence:
  `police_equivocation_report` (verifies a report, then bans the offending feed
  key), `police_feed_conflict` (bans on a genuine `check_conflict`), and
  `police_invalid_proof`. Each penalizes only when the evidence verifies, so a
  node never penalizes on hearsay.

Where consequence is applied: the per-socket `_handle_peer` gates banned peers
and penalizes bad frames; `_dispatch` gates banned relay senders via
`ENVELOPE_PEER_KEY`; `sync_feed` penalizes a `STALE_OR_FORGED_PROOF`;
`_merge_replica` funnels conflicts through `_consequence_on_conflict`.

### Peer sessions for identity proofs (#443)

Every dial is a new TCP connection, and every request carries an identity proof
bound to its body (#58, #90). Checking a signed proof costs one ECDSA verification,
so the cost grows with each request. A peer session reduces this to one ECDSA
verification per peer:

- **First request.** It carries the signed proof, as before. When the proof
  verifies, the receiver's `PeerIdentityGate` derives a pairwise key, the ECDH of
  the two identity keys (`network_signing_key`, #89) hashed with a tag. It keeps that key for 600 s
  (`DEFAULT_SESSION_TTL_S`), at most 1024 keys, oldest first out. Its reply carries
  its identity public key under `_relay_id_session`, so the dialer can derive the
  same key.
- **Later requests.** The proof carries `mac`, an HMAC-SHA256 under the pairwise
  key over the same bytes the signature would cover (tag, timestamp, body binding,
  nonce). Checking it costs no ECDSA.
- **Same checks as a signed proof.** The binding, the freshness window, the
  `SeenProofCache` and the canonical key notation (#384) still apply.
- **Fallback.** A session proof without a live session falls back to the carrier
  key, and the reply carries `""`. The dialer then drops its key and signs the next
  proof.
- **Renewal.** The dialer keeps its key for half the TTL, so its next signed proof
  renews the receiver's session before it lapses.
- **What it cannot do.** A session proof only opens a session that already exists,
  so it never triggers an ECDH. A key is pairwise, so a proof for one receiver
  fails at any other.
- **Relay.** On the relay carrier the reply key is stripped, so dials there keep
  signing every proof.

`crypto.ecdh_info()` counts the ECDH multiplications, and the devnet status
reports them next to `ecdsa`.

## Self-healing convergence — anti-entropy (`p2p/anti_entropy.py`)

A live Web is never static: peers crash, partition, and rejoin. The primitives to
*recover* exist (`bootstrap_peers` re-grows the directory, `sync_feed` re-pulls a
feed, `FabricNode.sync_from` re-pulls Web state) but nothing *drives* them on a
loop. `AntiEntropy` is that missing convergence engine, the same background
reconciliation loop every production P2P stack carries (Cassandra/Dynamo
anti-entropy, Bitcoin's reconnect loop).

It is the **transport-free, socket-free core** so it can drive either node stack
without editing the node modules:

- A `SyncRound` is an injected coroutine that performs one reconciliation attempt
  and returns the integer *progress* it made (peers learned, entries pulled). A
  raised exception (an unreachable peer) is treated as a failed round.
- `Backoff` is **integer attempt-count based** — the delay before retry
  `attempt` is `base * 2**attempt` clamped to `ceiling`, with no wall-clock and
  no randomness, so two peers replaying the same success/failure sequence
  schedule identically. A `BackoffState` resets to `0` on progress and lengthens
  (capped) on failure.
- Sleeping is injected, so tests advance a virtual clock and drive thousands of
  rounds deterministically with no real time. `run_cycle` runs every round once;
  `run(cycles)` is a bounded loop.

It touches no signed record, no reputation gate, and no hash path — a fresh
Knit's CID is identical whether or not a node is healing.

Both nodes wire it in opt-in (PRs #43, #45): `start_anti_entropy(peers, feeds=…)`
builds one bootstrap round plus one round per feed and launches them on a
background task; nothing runs until called, so a plain `start()` keeps its
existing behavior. `stop_anti_entropy` / `stop` cancel the loop cleanly. A single
bad peer among several never sinks a round; the driver swallows a failed round and
lets backoff govern the retry cadence.

## Observability — metrics (`p2p/metrics.py`)

`Metrics` is a flat, **integer-only** registry of named counters
(`incr`, monotonic) and gauges (`gauge`), with a name never seen reading as `0`.
The point is `snapshot()`: a `dict[str, int]` with **sorted keys**, so it is
directly canonical-CBOR-encodable and byte-identical across two nodes that
observed the same event stream. No float, no wall-clock, no randomness. The
canonical series are enumerated in the shared `FABRIC_METRICS` vocabulary
(`records_woven`, `broadcasts_sent`/`broadcasts_failed`, `sync_pulls`,
`frames_in`/`frames_out`, `frames_malformed`/`frames_oversized`,
`banned_refusals`).

**Both** node stacks are metered against this one vocabulary, not just the
fabric node. After the `BaseNode` unification each node owns a `Metrics()`
(allocated in `BaseNode.__init__`), and the shared per-connection prologue
(`_handle_peer`) increments the wire-path series — `frames_in`/`frames_out`,
`frames_malformed`/`frames_oversized`, and `banned_refusals` — for **both**
`FabricNode` and `AsyncioP2PNode` (the latter's wire path was wired in #48, and
#23 lifted the registry onto the common base). The fabric node additionally
emits the domain series (`records_woven`, `broadcasts_sent`/`broadcasts_failed`,
`sync_pulls`) from its weave/broadcast/sync paths. Because the two stacks share
one `FABRIC_METRICS` name set, a dashboard enumerates one vocabulary for either
node, and two nodes observing the same event stream produce byte-identical
snapshots. Metering touches no hash path.

## Interop export (`fabric/jsonld.py`)

Orthogonal to the live carriers, `export_web` / `import_web` (PR #34) render a
fabric `Web` as a JSON-LD/DKG document — nodes (any canonical record, keyed by
its CID) and first-class typed edges, with a `ual_for_node` UAL per node — for
OriginTrail-style interop. Records keep their own CID identity regardless of who
relays or exports them.

## Byte-identity, determinism, and money

These hold across the whole layer:

- **Canonical byte-identity is sacred.** Every carrier moves opaque,
  length-prefixed canonical-CBOR frames and never re-encodes them. Transport
  envelope keys (`_relay_*`, `ENVELOPE_PEER_KEY`) are stripped before any
  signed/business logic. A fresh Knit's CID is unchanged whether it crosses TCP
  or a relay.
- **Integers only on hashed/state paths.** Reputation scores, offense weights,
  backoff delays, metrics, frame lengths, and feed `length`/`fork` are all
  integers; canonical CBOR rejects floats outright.
- **Determinism where it counts.** Reputation, backoff, PEX sampling, and metrics
  snapshots are pure functions of their input event stream — no wall-clock, no
  randomness on any path that two honest nodes must agree on. Carrier-only
  timeouts (`read_timeout_s`, relay poll intervals) are policy knobs that never
  touch a signed or hashed value.
