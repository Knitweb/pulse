# Pre-launch checklist: owner decisions before a real public testnet

This kit (`testnet/`) prepares config templates and documentation. **Nothing in it deploys
anything.** Turning it into a running public testnet needs the owner decisions below, in this
order, and then a **separate, explicit owner go-ahead naming the actual host/domain** — this
checklist existing is not that go-ahead.

Each item names the owner decision, why it cannot be made in this repository, and where the
template already has a placeholder for it.

## 1. Before any node starts

1. **Host(s) and domain.** Where the testnet's daemons actually run, and whether they sit behind
   a name (`testnet.<domain>`) or bare IPs. Not in this kit: every address in
   `genesis.example.toml`, `bootstrap_peers.example.json` and `testnet/deploy/*.example` is an
   RFC 2606/5737 placeholder on purpose.
2. **The network id** (`pulse wallet new --network`, `[wallet].network` in
   `genesis.example.toml`). Must be distinct from any other Knitweb web this owner already runs.
3. **The initial witness (validator) set**: how many witnesses, whose keys, run by whom. This is
   also the initial mint authority for witnessed issuance (#410) — see
   `docs/PLS_ECONOMICS.md` §5. `genesis.example.toml` ships 3 placeholder keys nobody holds the
   private half of; a real set needs real operators lined up before `--checkpoints` is turned on
   anywhere.
4. **Witness quorum.** Follows from (3); the default is `floor(2n/3)+1`, but the owner can set a
   stricter one (`--witness-quorum`). Larger `n` raises the number of witnesses that must be
   corrupt before two checkpoints can conflict (`docs/FINALITY.md` "Safety").
5. **Checkpoint genesis time** (`--checkpoint-genesis-ms`) and **epoch length**
   (`--epoch-ms`). Fixed once, hard-coded identically into every node before the first one
   starts — there is no coordination step after the fact.
6. **Attester bond parameters**: the static floor (`--attester-bond`, `--bond-epochs`), and
   whether to turn on the dynamic bond from day one or later (KIP-0004,
   `docs/kip/KIP-0004-dynamic-attester-bond.md`, #474 — the "R4 bond"). If dynamic, the owner also
   picks its constants (`c_num`, `c_den`, `floor`, `cap`, `lock_min`, `lock_max`, ...,
   `--bond-param`). `genesis.example.toml` leaves this off (commented out).
7. **Activation-epoch policy** (KIP-0002, low-s signature activation,
   `docs/kip/KIP-0002-low-s-signature-activation.md`, #473, merged). `--activation
   protocol_v2=E` / `--released-ms` are real flags: at epoch `E`, low-s becomes required at
   ingest and witnessed issuance becomes mandatory, together. `E` needs `--checkpoints` and must
   be at least one week of epochs after `--released-ms` (`core.activation.MIN_MARGIN_MS`); the
   daemon refuses to start otherwise, and warns loudly as `E` approaches. The owner picks `E` and
   `released_ms` for this testnet; `genesis.example.toml` ships this unset (commented example).
8. **The bootstrap-peers list for real** (`bootstrap_peers.example.json`'s real counterpart):
   which hosts are the first `--witness-peer` / `--checkpoint-peer` targets a joining node dials,
   and who operates them. Needs (1) and (3) decided first.

## 2. Before the bootstrap allowance opens (`docs/PLS_ECONOMICS.md` §12, #472)

Only relevant once the owner actually wants to seed PLS into a web that starts at zero supply.
`genesis.example.toml` ships this **closed** (`allowance_cap = 0`); opening it needs:

9. **The cap**: the most all allowances together may credit, sized from what the web needs to pay
   its first fees, bonds and escrow — not a round number picked in the abstract.
10. **The sunset epoch**: the finalised epoch after which nothing more is credited, sized from how
    long the window should stay open, read against actual demand and use — not a calendar date.
11. **The authorities**: the owner's root `did:key`, and no other unless the owner explicitly adds
    one. Signed off-repo, with the root key, per §12's runbook — this checklist does not repeat
    the key-handling steps (see `testnet/README.md`).

**Do not put a key, a DID, an amount or a recipient in this repository, an issue, or a pull
request** when carrying out (9)–(11) — `docs/PLS_ECONOMICS.md` §12 is explicit about this, and it
applies to this checklist too.

## 3. Before any explorer goes public

12. **Which explorer.** Whether it is the one developed alongside this kit (check open PRs before
    assuming one exists), a third-party block explorer pointed at the node API
    (`spec/openapi/pulse-node-v1.yaml`, #461), or something else. Not decided by this kit.
13. **CORS and rate-limit posture of whatever the explorer serves.** The existing relay already
    answers `OPTIONS` with `Access-Control-Allow-Origin: *` and rate-limits sends per source IP
    (120/min default) and per mailbox/overall byte budgets (`docs/API.md`,
    `spec/openapi/pulse-node-v1.yaml`). An explorer's own API does not automatically inherit
    either of those — if it serves a public HTTP API, the owner decides its own CORS origin list
    and rate limits before it is reachable from the open internet, rather than assuming the
    relay's defaults apply.
14. **What the explorer is allowed to show.** Whether it surfaces witness identities, IPs, or
    anything the owner would rather keep operational (vs. purely protocol state: balances,
    checkpoints, attestations).

## 4. The go-ahead

Even with every item above decided, running a node, bringing up DNS, or publishing an explorer is
a **separate** action this checklist does not authorize — it needs the owner naming the actual
host/domain and saying "deploy this now." This kit makes that step mechanical; it does not take
it for the owner.
