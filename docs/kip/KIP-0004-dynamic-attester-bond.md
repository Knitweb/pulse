---
kip: 4
title: Dynamic attester bond and lock duration
status: Accepted
type: Standards
created: 2026-12-18
author: Claude (an agent), for the owner
decider: owner
vectors: none
---

# KIP-0004: Dynamic attester bond and lock duration

## Summary

The bond an attester must hold, and how long it must hold it, follow demand and use instead of
being two constants. Each finalised epoch a node folds a few statistics of the work it witnessed
into **terms**: the *required bond* and the *lock epochs*. The terms are a pure function of those
statistics, use integers only, move by at most a fixed share per epoch, and stay between a hard
floor and a hard cap. A bond keeps the terms it was made under (`Lock.terms_epoch`), so a rise of
the requirement never un-bonds a live attester. The dynamic bond is **off** unless the web
configures an activation epoch. With it off, nothing changes. The constants are placeholders
chosen so that `tools/pls_sim.py` is stable. This KIP makes no statement about prices or value.

## Motivation

`docs/PLS_ECONOMICS.md` (R4b) sizes an attester bond: it must exceed `gain / p`, where `gain` is
what a false attestation earns and `p` the chance that it is proven. Today the web fixes the bond
(`--attester-bond`, default 1) and its duration (`--bond-epochs`, default 100) for ever. The
simulation shows what that means: at a reward of 5000 and `p = 9.085%` (#452, `s = 2`, `k = 3`,
one false unit of 64), a bond of 1 is worth `1.8e-5` of the expected gain of lying. A constant
that is big enough for large rewards would lock more than the attesters of a small web can hold.
The right size follows the size of the rewards at stake, and the right duration follows how long a
false attestation takes to be proven.

The owner delegated both (see Owner decisions): the activation point, the size and the duration
are chosen by the system, by demand and use.

## Specification

The reference is `src/knitweb/token/bond_policy.py`: integers only, no float, no random number, no
clock. Amounts are PLS-wei, rates are basis points (bps) or parts per million (ppm), averages are
fixed point with `SCALE = 2^16`.

**Epoch statistics.** For every finalised epoch `e` a node has `EpochStats(e)`:

| field | meaning |
|---|---|
| `job_escrow` | escrow of jobs whose reward was witnessed (credited by a quorum) in `e` |
| `query_fees` | query-fee transfers settled in `e` (#453) |
| `reward_at_risk` | the largest single reward released on one attestation in `e` |
| `latency_p95` | 95th percentile (nearest rank) of the epochs between an issuance and its witnessed credit, or none |

**Demand is settled PLS, not requests.** Only settled job escrow and settled query-fee transfers
count. A plain Knit does not, and neither does a request, so cheap spam does not move the terms.
The daemon counts a job once per issuance, when the witness view mints its credit.

**Folding.** Epochs are folded in order, one at a time. An epoch with no statistics is a quiet one
(nothing settled, no latency). For each epoch:

1. `demand` = EMA of `job_escrow + query_fees` (observable only).
2. `risk` = EMA of `reward_at_risk`, `latency` = EMA of `latency_p95`. An epoch without a latency sample leaves the latency, and so the lock epochs, where they are.
3. `target_bond = ceil(c * risk / p_detect)` with `c = c_num / c_den`.
4. `target_lock = ceil(2 * latency)` epochs.
5. **The rate limit comes first:** the new value is the old one moved towards its target by at most
   `max(1, old * max_step_bps / 10000)`.
6. **Then the hard bounds:** `required_bond = clamp(floor, cap, ...)`, `lock_epochs = clamp(lock_min, lock_max, ...)`.

The EMA with window `w` uses `alpha = 2 / (w + 1)` in fixed point. The first sample seeds it.

**The detection probability** is exact, in ppm and rounded down: `p_detect = 1 - C(n - bad, s)^k /
C(n, s)^k` for `n = ref_units`, `bad = ref_bad`, `s = sample_size`, `k = attesters`. This is the
#452 formula. `ref_bad = 1` is the conservative choice: the smallest lie has the lowest detection,
and it is sized as if it gained the whole reward at risk.

**A bond keeps its terms.** A new attester bond (`pls-lock`, purpose `attester-bond`) may carry an
optional signed field `terms_epoch`. It is absent from the record when none (so every existing
lock keeps its CID, and no v1 to v3 vector changes). A lock that carries it counts iff its amount
is at least `required_at(terms_epoch)`, whatever the requirement is now.

A witness at finalised epoch `F` accepts a new attester bond iff:

- before the activation (`F < activation_epoch`): it carries no `terms_epoch`; the static
  `--attester-bond` rule applies;
- from the activation: it carries `terms_epoch = T` with `T` folded here, `T <= F`,
  `F - T <= terms_tolerance`, `amount >= required_at(T)`, and `until >= T + lock_epochs(T)`.

A bond without `terms_epoch` that was made before the activation is **grandfathered** and counts
by the static rule for `lock_max` epochs after the activation, no longer. A bond made for a very
long time would otherwise keep a bond of 1 alive for ever.

**In the daemon.** `--dynamic-bond-epoch N` turns it on from finalised epoch `N` (it needs
`--checkpoints`). A daemon with `--lock-bond M` then locks `required_bond` plus 20% (at most `M`,
which is the operator's ceiling) until `T + lock_epochs + 2 * BOND_MARGIN`, under the latest folded
epoch `T >= 1`, and renews as before. Workers stop counting a bond `BOND_MARGIN` epochs before it
ends and the renewal is locked an epoch before that, so a bond counts for `lock_epochs` and the next
one overlaps it. `--bond-epochs` is not used then. Before the activation the daemon locks a static
bond that ends when the grandfathering ends. `node-status` (a read-only wire request) answers the
finalised epoch and the terms in force, with `terms_cid`.

A daemon that is **not** a witness folds no statistics, because it witnesses no settlement. It
therefore asks its witness peers (`node-status`) and acts only on the newest terms that a witness
quorum reports identically (same `terms_cid`). A witness uses its own terms. A bond counts by its
amount once it is proven (a witness quorum debited it): the check against the terms of
`terms_epoch` is made by the witnesses when they debit the lock, and a node whose own terms are
behind never un-bonds it.

**Constants** (`BondParams`; set with `--bond-param NAME=VALUE`, repeatable). Every web daemon must
use the same values. They are placeholders.

| name | default | meaning |
|---|---|---|
| `c_num`, `c_den` | 2, 1 | `c`: the bond is `c` times the expected gain of lying |
| `demand_window`, `risk_window`, `latency_window` | 8, 8, 8 | EMA windows in epochs |
| `floor` | 1,000 | smallest required bond (PLS-wei); above zero, so something is always burnable |
| `cap` | 100,000,000 | largest required bond |
| `max_step_bps` | 1,000 | most the bond and the duration move per epoch (10%), at least one unit |
| `lock_min`, `lock_max` | 4, 100 | bounds of the lock epochs: how long a bond counts. Short terms mean a renewal every few epochs, so the floor is not 2 |
| `sample_size`, `attesters` | 2, 3 | `s` and `k` of the detection probability |
| `ref_units`, `ref_bad` | 64, 1 | `n` and the false units of the reference lie |
| `terms_tolerance` | 2 | most epochs old a `terms_epoch` may be at a witness |
| activation | none | `--dynamic-bond-epoch`; none keeps the static rule |

`--attester-bond` must not exceed `floor`: it is the rule for bonds made without terms, and a bond
below the floor of the dynamic terms would otherwise count.

**Not committed yet (OPEN).** The statistics are **not** committed in a finalised checkpoint: the
epoch `state` is a payload-free marker. Nothing makes two nodes agree on the terms except that every
witness folds the same witnessed settlements. The fold in `bond_policy.py` is the deterministic
reference, and `terms_cid` in `node-status` lets operators compare nodes. A witness puts a settlement into the
epoch it has finalised when the claim arrives, so a claim that lands on an epoch boundary can be
folded one epoch apart at two witnesses, and their terms differ by a few percent for a while; the 20%
headroom of a daemon's bond is there for that, and a witness quorum still decides. A node that missed
settlements (credits fetched by catch-up are not counted) can hold different terms: it then
refuses a bond that others accept, or the reverse, until it folds the same. A witness quorum still
decides whether a bond is debited, so a divergent minority cannot bond or un-bond anyone. The
latency statistic is a proxy (issuance time to witnessed credit, in epochs): the factor 2 and
`lock_min` cover the leg that it does not measure, from the credit to a proof. **`lock_epochs` is how
long a bond counts. It does not lengthen the evidence window**: after the last attestation that a
worker counts, the bond is still locked `BOND_MARGIN + 1` epochs, as with a static bond, and an
attester that stops renewing is exposed for only that long. A longer window needs workers to stop
counting a bond `lock_epochs` before it ends, which needs `lock_epochs` in the lock or its proof.
Committing the
terms or the statistics in the checkpoint `state` needs a KIP of its own, with vectors.

## Test vectors

None. The behaviour is pinned by `tests/property/test_bond_policy.py` (exact detection probability
against a brute-force count, no float, determinism across nodes and arrival orders, bounds, rate
limit, clamp order, grandfathering, persistence), `tests/interop/test_daemon_dynamic_bond.py` (four
daemons), and the bond rows of `tools/pls_sim.py`. These are Python tests, not cross-client
vectors. A lock without `terms_epoch` is byte-identical to the one before this KIP, so no released
vector changes and none is added. Vectors and a JavaScript verifier are needed before this can be
Final.

## Backwards compatibility

Off by default. With no `--dynamic-bond-epoch`, no record, signature, CID or wire behaviour changes.
`terms_epoch` is optional, absent when none, and accepted by `Lock.from_wire` only as an addition to
the old field set. `node-status` is a new request and reply kind in `spec/openapi/pulse-node-v1.yaml`.
A daemon that does not know it answers with the usual `error` reply. Daemons of one web must set the
same activation epoch and constants; a web that mixes dynamic and static daemons disagrees about
which bonds count.

## Security considerations

- **The bond may lag a shock.** The rate limit means the requirement needs
  `ln(10) / ln(1.1) = 24` epochs to follow a ten-fold rise of the reward at risk (10 epochs at
  25%). In that window the deterrence (bond divided by expected gain of lying) dips to about
  `0.22`, below 1, and returns to `c = 2` afterwards. This is measured in `tools/pls_sim.py` and
  in `docs/PLS_ECONOMICS.md` section 8.2. The rate limit is also what stops an attacker from
  moving the requirement faster than that. The cap and the floor hold at every epoch.
- **Inflated volume.** Plain transfers and escrow without metered work do not move the terms: they
  are not demand, and the requirement follows the metered reward. Self-dealt jobs with real metered
  units do raise it, at most by `(1 + max_step_bps / 10000)` per epoch, and they cost the attacker
  its compute and the attester fees. The effect is to price honest attesters out for a while:
  bonds already made keep their terms, and new bonds must meet the higher requirement. The cap
  bounds it, and it falls back at the same rate.
- **Static bond of 1.** A bond of 1 that was made before the activation counts for `lock_max`
  epochs after it, and not for ever.
- **A bond that the witnesses refuse has taken its nonce.** The daemon therefore checks its terms
  one epoch ahead before it signs, and locks nothing when they would be refused. A witness that sees
  a lock more than `terms_tolerance` epochs after its `terms_epoch`, or that has not folded it yet,
  refuses it, and then lags that sender's nonces even though a quorum debited the lock. The
  tolerance is a trade between this and how stale terms may be.
- **`node-status` is unsigned.** A non-witness daemon acts only on terms that a quorum of its
  configured witness peers reports identically. An attacker who controls its connections to
  those peers can still feed it terms that the witnesses refuse. Signing the reply needs a KIP.
- **Terms not committed.** See OPEN above.

## Owner decisions

- 2026-12-18, message to the coordinating session, quoted as stated: "kies zelf een activatiepunt
  en groote en looptijd dynamisch afhankelijk vraag en gebruik". The activation point, the size and
  the duration are therefore chosen by the system, from demand and use, and not fixed by the owner.
  This KIP records that delegation; the numbers in it are an agent's placeholders.
- Open, not decided: the numbers (`c`, the windows, `floor`, `cap`, `max_step_bps`, `lock_min`,
  `lock_max`, the reference lie), the activation epoch of a real web, and the commitment of the
  statistics in a checkpoint.

## References

#410, #412, #425, #426, #436, #439, #442, #452, #457, `docs/PLS_ECONOMICS.md` sections 8.2 and 10,
`docs/FINALITY.md`, `src/knitweb/token/bond_policy.py`, `src/knitweb/ledger/lock.py`.

## History

- 2026-12-18: Accepted, by the owner's delegation quoted above. Placeholders for the constants.
