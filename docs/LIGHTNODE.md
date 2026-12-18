# Browser light node

Any open browser can be a small Knitweb node. It re-checks signed Knitweb
data while the machine is idle, using at most 5 % of one core by default:

- canonical-CBOR CIDs;
- Merkle roots;
- secp256k1 feed-head signatures.

Unless the user opts out of sharing, the node also tells the web who it is,
through a signed **node profile**. This is verification work only: there is
no proof-of-work and no speculative compute.

```html
<script type="module" src="/lightnode.js" data-lightnode
        data-relay="https://5mart.ml/api/relay/"
        data-feed="https://raw.githubusercontent.com/FinField/feed/main/ops/"
        data-default="on"></script>
```

| File | Role |
|---|---|
| `web/lightnode.js` | ES module: canonical CBOR/CID, secp256k1 verify (curve arithmetic from the vendored `@noble/curves`, `web/vendor/`), identity, profile, scheduler, badge. It has no top-level DOM access. |
| `web/lightnode-worker.js` | The single module Worker. It runs one verification job at a time and reports its own run time. |
| `web/lightnode.html` | Demo and status page. `?selftest=1` runs the two-tab leader check. |
| `tests/js/lightnode.test.mjs` | `node --test` suite: golden vectors, budget, pausing, states, leader election. |
| `tests/test_lightnode_vectors.py` | Pins the same vectors against `knitweb.core.canonical` and `crypto`, and runs the JS suite when `node` is on PATH. |
| `tools/gen_lightnode_vectors.py` | Produces `tests/fixtures/lightnode_vectors.json` and the small signed test feed. |

## Three states

The badge has two switches: **Meedoen als node** and **Profiel delen met het
netwerk** (the owner's label). Both are on by default.

| State | Badge | Work | Publishes |
|---|---|---|---|
| **A · Actief met profiel** (default) | "Actief · profiel gedeeld" | `verify`, `relay`, `heartbeat` | Signed profile (and every new version), a heartbeat at most every 5 min, and signed verify attestations. These can count toward reputation or rewards through the owner DID. |
| **B · Actief zonder profiel** | "Actief · anoniem (geen profiel)" | `verify`, `relay` | Nothing that names the node. Verified third-party feed heads are forwarded unchanged and without `from`. No profile, no heartbeat, no attestation, no reward claim. |
| **C · Uit** | "Uit" | none | Nothing. No worker runs, and no key is generated. |

Transitions:

- **A → B**: publishes one final profile version with `status: "withdrawn"`, then the node goes quiet.
- **A → C**: publishes one final version with `status: "offline"`.
- **B → A**: mints a new `active` version whose `prev` is the withdrawn one.
- **B → C**: publishes nothing.

Each choice takes one click and is persisted in `localStorage`.

The scheduler only assigns a job class that is allowed both by the state
table (`JOBS` in `lightnode.js`) and by the current profile's `jobs`. A
withdrawn or offline profile allows no attributed work.

To the web, a profileless node is an unprofiled peer. It gets base trust and
the default rate limits. Its node key never leaves the browser. The relay send
used today needs no transport signature, so B sends unsigned, unattributed
frames. A future transport that requires signatures must use a rotating
ephemeral key that is not linked to the node key.

**First run.** In state A or B the badge shows a non-blocking notice: "Deze
browser helpt mee als Knitweb-node: alleen controlewerk, max 5 % rekenkracht
als je niets doet." It has two buttons, *Uitzetten* and *Oké*. The badge stays
visible afterwards. An embedding page can set `data-default="off"` to start in
C. A choice the user already stored always wins over the attribute.

**Consent.**
- Default-on is meant for the owner's own sessions and for logged-in members
  who accepted the terms.
- For anonymous public visitors, running compute on their device without prior
  consent can conflict with ePrivacy art. 5(3).
- Browsers and antivirus tools may also flag unannounced background compute as
  cryptojacking.
- Public sites should therefore show the notice before any work starts, or
  embed with `data-default="off"`.

## One node per browser profile

- **Leader election.** Every tab calls `navigator.locks.request('knitweb-lightnode', …)`.
  - The lock holder is the node; other tabs are viewers.
  - The leader posts its status on `BroadcastChannel('knitweb-lightnode')`.
  - Controls changed in a viewer tab are sent to the leader, which signs any
    new profile version.
  - When the leader tab closes, the lock passes to a waiting tab. That tab
    loads the same key and profile from IndexedDB.
- **Identity.** The key, the profile chain and an optional delegation live in
  IndexedDB (`knitweb-lightnode`).
  - One browser profile on one origin means one key, one node and one profile
    record.
  - Each browser, or each profile in a browser, is its own node. Several nodes
    on one machine is intended.
  - Web Locks and IndexedDB are per origin, so the same browser profile on
    knitweb.art and on 5mart.ml is two nodes.
- **Without Web Locks** (very old browsers), each tab acts alone.

## Records

All records are canonical CBOR maps: integers only, no floats. They are signed
over `canonical.encode(record without "sig")`. `sig` is hex. On the wire, a
record travels as `frame = base64(canonical.encode(record))` in a pulse relay
`send`. A Python consumer decodes it with `canonical.decode` and gets the CID
with `canonical.cid`.

**Node profile** (`type: "node-profile"`, `ns: "knitweb-lightnode:v1"`):

| Field | Value |
|---|---|
| `node_id` | `did:key` of the node key (`z6Mk…` for Ed25519, `zDna…` for P-256) |
| `pubkey` | `{alg: "ed25519" \| "ecdsa-p256", key: hex}`. P-256 is raw uncompressed. |
| `delegation` | CID of an owner delegation record, or `null` |
| `kind`, `channel` | `"browser-light"`, `"web"` |
| `platform` | `{brand, platform}` from UA-CH. Otherwise the coarse `navigator.platform` family (`macOS`, `Windows`, …). No version numbers and no high-entropy hints. |
| `jobs` | `["verify", "relay", "heartbeat"]` |
| `budget` | `{duty_pct: 1‥25, max_threads: 1}` |
| `schedule` | `{idle_only: true, charging_only: bool}` |
| `software`, `status` | `"knitweb-lightnode/0.1.0"`; `"active"`, `"withdrawn"` or `"offline"` |
| `prev`, `created_at` | CID of the previous version (`null` for the first); integer ms |

A new version is signed only when the content or status changes. Moving the
budget slider counts on `change`, not on every `input`. Toggling "alleen bij
laden" or attaching a delegation also creates a new version. Each version
names the previous one in `prev`, so the whole history can be audited. At
node start, an unchanged version is re-announced only if it was not sent in
the last 5 minutes. The send times live in IndexedDB, so reloads and tab
hand-overs do not flood the relay; the same holds for heartbeats. The
status panel shows the current version in Dutch, for example "Deze node:
browser op macOS · alleen controleren · max 5 % CPU · alleen bij laden".

Every record also carries `pubkey`, so it verifies on its own (see
`verifyNodeRecord`). The other record types are:

- `node-heartbeat`: `{node_id, profile: CID, status, at}`.
- `verify-attestation`: `{node_id, profile, subject: {feed, root, length, fork}, scope: "root" | "head", ok, reason, records, at}`.
- `node-delegation`, signed by the **owner**: `{owner: did:key, node_id, jobs, not_before, expires, sig}`.
  - A secp256k1 owner (a pulse wallet key as `did:key:zQ3s…`) signs DER over SHA-256, exactly like `knitweb.core.crypto.sign`.
  - An Ed25519 owner signs the raw bytes.
  - The browser only verifies the record (`attachDelegation`, `verifyDelegation`). It never sees an owner key.

**Keys and the value path.** The value path is secp256k1-only, per CLAUDE.md,
and WebCrypto has no secp256k1. Node keys are therefore Ed25519, or ECDSA P-256
where Ed25519 is missing. They are generated `extractable: false`, and WebCrypto
P-256 signatures are raw `r‖s` (64 bytes), not DER. These keys sit outside the
value path: they never hold PLS, never sign a Knit and never derive a `pls1`
address. Any value flows to the **owner's** wallet through the delegation.

## Several nodes, one owner: counting

A laptop running Chrome, Safari and a second Chrome profile has three nodes and
three profiles. All three can carry delegations from the same owner DID.

Rewards, votes and reputation must be counted **per owner** (personhood or
DID), never per node. Otherwise opening more browsers would farm the web.

- Per-node data is useful for capacity and availability: how many nodes, which
  budgets, which platforms.
- A collector deduplicates attestations by `(owner, subject)`. An owner who
  verifies the same feed head from three browsers counts once.
- A node without a delegation is its own anonymous owner, with base trust only.
- Profileless nodes (state B) are never counted for anything attributable.

## Budget and pausing

| Limit | Default | Notes |
|---|---|---|
| Duty cycle | 5 % (slider 1–25 %) | After a job that took *t* ms, the node waits *t*·(100−d)/d ms. That keeps busy time ≤ d %, which at 5 % is ≈ 10 ms per 200 ms. Jobs are sized to one slice (`PERIOD_MS · d`). |
| Threads | 1 module Worker | Created lazily and terminated in state C. |
| Idle only | `requestIdleCallback` | A job is dispatched only when the page is idle, with ≥ 4 ms left in the deadline. The work itself runs in the worker. Safari has no `requestIdleCallback`, so it falls back to a short timer. |
| Battery | pause when not charging (`charging_only`) or below 20 % | Battery API is Chromium-only. Where it is missing, the node cannot tell and does not pause. |
| Data saver | pause when `navigator.connection.saveData` | |
| Hidden tab | after 5 min hidden, heartbeat only | Browsers also throttle hidden-tab timers. |
| User active | pause for 20 s after input on **this page** | Pointer, key, wheel and touch events. Activity in other apps cannot be seen without the Idle Detection API, which asks for permission, so it is not used. |

## What gets verified

The work source is a signed feed in the FinField format:

- `head.json` holds `{feed, root, length, fork, sig}`;
- `MANIFEST.json` lists the shards;
- each JSONL shard holds records.

Per round:

1. Check the head signature with secp256k1 over
   `canonical.encode({ns: "knit-feed:v1", feed, root, length, fork})`, as
   `FeedHead.verify` does.
2. For every record, compute SHA-256 of its canonical bytes. That digest is
   both the record's CIDv1 multihash and its Merkle leaf, so a single hash
   does both checks. Large integers are kept exact; a fractional number fails
   the record, as it would in `canonical.py`. Older engines without JSON
   source-text access cannot read integers above 2^53 exactly. There the node
   stops after the head signature (`scope: "head"`) instead of reporting a
   false failure.
3. Fold the Merkle root (`crypto.merkle_root`) chunk by chunk and compare root
   and length with the head.
4. In state A, publish a signed attestation. In A or B, forward the verified
   head once. Without a working relay, results stay local.

The default feed is the ops feed: about 1.7k records, 256 KB, signed every 30
min. The node re-reads its head every 30 min and only re-downloads the records
when the root changes. Feeds longer than 20,000 records, such as the 35 MB main
feed, get a head-signature check only.

The node never calls the relay's `fetch`. That endpoint drains a mailbox and
would steal frames meant for another node.

## Relay

The light node uses the pulse mailbox relay protocol, sending to
`POST <relay>/send` with `{mailbox, rid, frame, from?}`. The receivers are:

- the flat-file PHP relay at `https://5mart.ml/api/relay/`;
- `scripts/relay_server.py`;
- the local mock described below.

Profiles, heartbeats and attestations go to mailbox `kw.lightnode` with
`from = node_id`. The PHP relay records `from` in its node registry, so the
node shows up in `status.php` and on the monitor. Forwarded heads go to
`kw.feed.heads` without `from`. Whether the relay works is learned from the
first send; after a failure the node keeps results local and retries after
30 min.

The MOLGANG relay (`/molgang/api/relay/*`) cannot take these records: it
accepts only onboarded secp256k1 node keys.

## Running it locally

```sh
node tests/js/serve_lightnode_demo.mjs 8799    # web/ + fixture feed + mock relay
open 'http://127.0.0.1:8799/lightnode.html?relay=http://127.0.0.1:8799/api/relay/&feed=http://127.0.0.1:8799/feed/'
curl -s http://127.0.0.1:8799/_frames           # what the node published
```

Against a local pulse relay:

```sh
pip install fastapi uvicorn
uvicorn scripts.relay_server:app --port 8765
python -m http.server 8000 -d web
```

Then open
`http://127.0.0.1:8000/lightnode.html?relay=http://127.0.0.1:8765/api/relay/`.
Use `&relay=` (empty) to keep everything local. Serve the page over
`http://127.0.0.1`, not `file://`, because module workers do not load from
`file://`.

The two-tab check runs in headless Chrome:
`lightnode.html?selftest=1&relay=…` loads the page twice as same-origin frames.
They share Web Locks and BroadcastChannel the way two tabs do. The check
asserts exactly one leader, that the viewer sees the leader's status, and that
closing the leader hands over to the viewer with the same node identity.

Tests:
- `node --test tests/js/lightnode.test.mjs`;
- `python -m pytest tests/test_lightnode_vectors.py`, which also runs the JS
  suite when `node` is present.
