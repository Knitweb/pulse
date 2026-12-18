# PLS economics: specification and simulation

PLS is the activity unit of the Knitweb: spiders earn it for verified useful work. This document
specifies how PLS comes into existence, how it moves and how it leaves circulation, as the code
on `main` implements it (commit `8af2f14`, after #386, #387, #389, #391 and #393). It then
measures the rules with a deterministic simulation (`tools/pls_sim.py`) and lists the gaps
that matter when the PLS web grows. It is an engineering specification: it makes no
statements about prices or value.

Part of #400. Tracked in #401.

## 1. Owner decisions

These decisions are fixed. The table shows where the code stands on each.

| Decision | In the code | Status |
|---|---|---|
| Jobs of the same owner may earn PLS, but only for useful data | `Treasury.reward_verified_work` does not look at owners. "Useful" is the verdict `"useful"` of a work attestation, and an attester can only produce it when `pouw.job.verify` reproduces the result (`token/mint.py`). Since #409, `pulse node` also bases the mint on the data a job produced: the bytes of its verified output, not the escrow. | Implemented, with *useful* meaning *reproducible* (gap G2) |
| Payout only after independent attestation by nodes of other owners | `Treasury.release` pays out once `attestations_required` (k) distinct known owners, each different from the consumer's and the worker's owner, have attested (#387). Attestations travel over p2p (#389); `pulse node --attestations-required` sets k (#391). Since #411, owners can be bound to persons (`--personhood-scope`) and attesters drawn per reward (`--attester-committee`), both opt-in (§4.1). | Implemented |
| No cap per owner | There is no per-owner limit anywhere. `max_supply` and `epoch_cap` are per treasury, and the daemon sets neither. | Implemented |
| A key that is exposed loses its PLS | No exposure record and no burn path exist in pulse or in any other Knitweb repository at the time of writing. | Not implemented (§6) |
| Query fees (2026-12-18): the freshness tier is the primary unit. A final answer with a finality proof is charged; provisional and cached answers are free or near-free; older reads are free. Bytes served are only a cap. Records scanned are not charged | `token/query_fees.py`: `QueryPricing` defaults to a fee for the `final` tier only, `min(tier fee, bytes × byte_cap)`, and `record_fee = 0`. The magnitudes are settings, not prices (§11) | Implemented in the library, opt-in; not in `pulse node` yet |
| Mint authority only from configured trusted authorities | vank has this for its own mint: `VANK_TRUSTED_AUTHORITIES`, fail-closed (`Knitweb/vank` `docs/MINT_TRUST.md`). For PLS, every daemon's treasury mints for its own wallet. Since #410 (R2), with `--witness-peer`, a released reward is credited only once a quorum of the web's configured witnesses has checked its release claim: the k attestations, the owners and the metered rule. The witness set is then the mint authority (§5). | Implemented, opt-in (`--witness-peer`, #410) |

## 2. Units and accounts

- **Amounts** are integers in PLS-wei. No floats touch balances or canonical bytes.
- **Accounts.** An account is a `Braid` of `Fiber`s, one per state. A `Fiber` holds the balances, the nonce and the CID of the previous fiber.
- **Transfers.** Value moves only by a `Knit`: a dual-signed transfer between two accounts. A `Knit` has no fee field.
- **Coinbase.** A reward is credited by a coinbase `Fiber` whose `knit` field is the issuance CID. The braid's spent-knit guard therefore rejects a second credit for the same issuance.

## 3. Supply sources

### 3.1 Reward for verified work (the source in normal running)

`Treasury.reward_verified_work(consumer, worker, escrow, job, proof, timestamp)` runs these steps:

1. **Verify.** It re-executes the job with `pouw.job.verify`. This recompiles the whole asset; it does not sample. If the proof fails, nothing settles and nothing is minted.
2. **Anti-replay.** A proof digest is rewarded at most once.
3. **Settle.** It moves `escrow` from the consumer to the worker. This is a normal transfer: total supply does not change.
4. **Mint into escrow.** It mints the reward into escrow:

   ```
   base   = min(escrow, metered_units * unit_price)  # when unit_price is set (#409)
          = escrow                                  # otherwise
   reward = min(base * rate_num // rate_den,  base,
                max_supply - total_minted,       # when max_supply is set
                epoch_cap - minted_this_epoch)   # when a Pulse with a cap is attached
   ```

   `metered_units(proof)` is the size in bytes of the job's output. `pouw.job.verify` accepts a proof only when re-execution reproduces that output byte for byte, so every attester recomputes the units from the job and a worker cannot claim more. With a unit price, a larger escrow no longer raises the mint: the base is capped by the work done. That includes same-owner jobs, whose escrow returns to the same owner. They still earn, with no cap per owner, but only for the data they produce.

   The job poster chooses the asset, and so the output size: padding an asset raises the base byte for byte. A metered mint therefore does not make self-dealing unprofitable by itself. It turns a free, geometric loop into one that pays per verified byte: the total mint is at most `rate * unit_price * 1.25 * bytes compiled`. Whether that bites depends on `unit_price` against the real compute cost of a byte (§8.2, cost of collusion). A byte of a SynapticCompile job costs very little to produce.

   With a `PeerStanding`, the reward is multiplied by the worker's weight, at most +25%. It is then clamped again (`EmissionPolicy.clamp`) to the base, to `max_supply` and to the epoch cap, so the mint never exceeds the escrow, or the metered work, at any rate. Before #413 the escrow bound was missing here: at rate 1/1, an escrow of 1,000 minted 1,250.

**Daemon defaults.** `pulse node` (`app/cli.py::run_node`) builds `Treasury(EmissionPolicy(unit_price=mint_unit_price), attestations_required=k)`:

- rate 1/2;
- `mint_unit_price` 1 PLS-wei per byte of verified output (`--mint-unit-price`, `PULSE_MINT_UNIT_PRICE`; `DEFAULT_MINT_UNIT_PRICE` in `app/cli.py`). This is the smallest non-zero price: a job mints at most half its output size in PLS-wei. A PLS web that wants a larger work subsidy raises it, keeping `rate * unit_price * (1 + standing bonus)` below the compute cost of one byte (§8.2, cost of collusion);
- no `max_supply`;
- no `epoch_cap`;
- no `Pulse`;
- no standing.

`complete_job` always mints to the daemon's own wallet, and its consumer is an `AccountNode` in the same process.

### 3.2 Genesis balances

`AccountNode(genesis_balances=...)` and `pulse wallet new --genesis` exist for development and tests only. Neither the code nor the repository allocates any balance to anyone.

Because the reward is a fraction of the escrow, a PLS web that starts with zero supply can never mint: every escrow, and so every reward, is zero (gap G9). A `DebitWitness` takes its initial view of balances from its own `genesis` argument. The bootstrap allowance below is the one way to leave zero supply without a genesis balance.

**The bootstrap allowance (G9, `token/bootstrap.py`).** It is a mechanism, off by default, with no amount in the repository.

- **Who mints.** Only a configured trusted authority: a list of `did:key`, from `--allowance-authority`, else `PULSE_ALLOWANCE_AUTHORITIES`, else `VANK_TRUSTED_AUTHORITIES` (the same list and the same fail-closed rule as vank's mint, `Knitweb/vank` `docs/MINT_TRUST.md`). An empty list is closed. In production the list is the owner's root DID. An authority signs a record `{kind: "bootstrap-issuance", authority, to, amount, nonce, network, timestamp}`. A witness checks the authority, the signature, the web id, the cap and the sunset epoch, and credits it in its view. The recipient credits its own braid at a witness quorum, once per record (the braid's spent-knit guard), as for a reward.
- **Capped.** `--allowance-cap` is the most the web's witnesses credit in total, over all authorities and records. A cap of 0 is closed. The check is `bootstrap_minted + amount <= cap` in each witness's view, and `bootstrap_minted` is saved with the view and carried by fast-sync snapshots.
- **Sunset.** `--allowance-sunset-epoch`: from that finalised epoch on, no witness credits a record. A web with a cap but no sunset epoch does not start. Because the epoch is the last finalised checkpoint, the end does not depend on any clock.
- **Ordered.** Each authority numbers its records 0, 1, 2 and so on. A witness credits only the next number, so every witness applies the cap to the same records in the same order. A record that skips a number is refused until the earlier ones arrive. A resent record is credited once.
- **Publicly accounted.** The supply line is its own: `bootstrap_minted`, apart from `minted` (rewards) and `funded`. A snapshot item carries it only when it is not 0, so a web without an allowance keeps the same bytes.
- **Not a founder balance.** The code gives no founder, owner or operator anything. Whoever holds a trusted authority key can sign records, up to the cap and before the sunset epoch, in the open and for any recipient. The key, the amounts, the recipients and the number of records are decided and signed outside this repository (§12).
- **Reconciliation with "no privileged genesis allocation".** The project rule is that founders get no special launch balance. A capped, sunset, publicly accounted issuance by a configured authority is not a launch balance: it is the same trust model as the rest of the web (a configured set signs), it is bounded and it ends. The owner decides who receives records. A web that wants none leaves the list empty.

### 3.3 PAR

`token/par.py` mints a second symbol, PAR, under the same rules against observation bounties. It has its own supply and its own policy cap. It is out of scope here.

### 3.4 Locked and burned PLS (#410, #412)

`ledger/lock.py` adds a lock: PLS that is in no one's balance and that no key can move.

- **Lock.** The owner signs a `pls-lock` record `{owner, amount, purpose, until, from_nonce, network, timestamp}` (`lock_funds`). It consumes the owner's next sender nonce, and the owner's braid debits the amount at once. Each witness of the PLS web debits it in its view (`LockBook.lock`) and signs the usual `knit-debit` record, with the lock's CID in the `knit` field. A lock and a Knit signed for one nonce are therefore a double debit, which the existing evidence already covers.
- **Release, by rule only.** A witness releases a lock once a checkpoint at or after epoch `until` is finalised, and only if the owner's key has no slashing evidence and is not exposed (`LockBook.release`). It credits the amount back in its view and signs a `lock-release` record. The owner's braid credits it at a quorum of those, once per lock (`confirm_release`).
- **Burn on a slash.** `LockBook.on_slash` is a `FinalityGadget` `on_slash` hook: it burns every lock of the offending key. A witness that missed the hook still burns at release, because release checks `gadget.evidence`.
- **Burn on exposure.** See §6.
- **Supply.** `LockBook.supply()` reports the view's supply: genesis, minted, bootstrap_minted, funded, circulating, locked and burned. Every operation keeps `genesis + minted + bootstrap_minted + funded = circulating + locked + burned`. In a daemon nothing else funds a view, so `funded` is 0 and `genesis + minted + bootstrap_minted = circulating + locked + burned`; `bootstrap_minted` is 0 unless the web has an allowance (§3.2). This is checked after every step of random runs across issuance, transfers, locks, releases, slashes and exposures (`tests/property/test_bonded_attesters.py`, #439) and, with allowances mixed in, in `tests/property/test_bootstrap_allowance.py`. Burned PLS is never credited again.
- **In `pulse node` (#439).** A witness daemon serves locks and releases, a daemon locks and renews its own bond with `--lock-bond`, and exposure records are served. It is described in `docs/FINALITY.md`, "Locks and attester bonds in the daemon".

The lock books live at every witness, and a release needs a quorum of them. A lock is therefore held by the web's witness set, not by the owner or by any one witness.

## 4. Escrow lifecycle

There are two escrows, and they behave differently.

- **The consumer's job escrow** settles to the worker as soon as the worker's own node has verified the proof. The daemon path has no hold and no dispute window. The marketplace (`pouw/marketplace.py`) puts a `DisputeWindowLedger` in front of it, but that ledger records decisions only (§5).
- **The minted reward** is held until it is attested:

| State | What happens | Code |
|---|---|---|
| escrowed | `Issuance{worker, amount, escrow, job_digest, timestamp}` is added to `total_minted` and `total_pending` | `reward_verified_work` |
| attested | A node of another owner re-executes the job (`attest_useful_work`) and signs `pls-work-attestation{issuance, job, job_digest, verdict: "useful", attester}`. The node sends it with its signed `node-profile` and `node-delegation`, from which `p2p/owner.py` resolves the owner `did:key`. Each attester key counts once per issuance. | #387, #389 |
| released | Once k distinct owners have attested, a coinbase `Fiber` credits the worker and `total_pending` falls | `Treasury.release` |
| expired | `expire_pending(now, max_age)` drops the reward and frees cap headroom. **The daemon never calls it**, so unattested rewards stay escrowed for good. | `token/mint.py` |
| persisted | The escrow, the rewarded digests and `total_minted` are written to `<wallet>.escrow` and restored at start | #393 |

**Received transfers.** A `Knit` from a remote sender is credited as pending. It becomes spendable once a quorum of the receiver's configured witnesses has attested the sender's debit. The default quorum is `⌊2n/3⌋+1` (#386, #391).

A `DebitWitness` attests a debit only if the sender's balance covers it *in the witness's own view*: its genesis, plus what `fund()` added, plus the transfers it attested. Nothing in pulse calls `fund()`. So a released reward cannot be spent to a remote receiver. A probe on `8af2f14` confirms this: a worker paid escrow 100 plus mint 50 tried to send 120, and the witness refused with `overdraft: balance 0 < debit 120` (gap G6).

**Since #410 (R2)** the witness view also holds the consumer's settlement and every issuance the witness credited (`DebitWitness.credit_issuance`). A daemon whose wallet key is in `--witness` acts as a witness. A daemon with `--witness-peer` sends its release claims and its received Knits to the witness daemons. The probe now passes: escrow 100 plus the mint, then a send above the escrow, is attested by every witness and confirmed by the receiver. The attester fee of R4a becomes final at the attester the same way (`docs/FINALITY.md`, "Witnessed issuance").

### 4.1 Who may attest: persons and drawn committees (#411)

By default an owner is the `did:key` that signed a node's delegation, and the worker asks whomever it likes to attest. A `did:key` costs nothing, so one person can be any number of owners and attest their own jobs (G3). `pulse node` has two opt-in settings against this.

**Owner = person** (`--personhood-scope`, `--personhood-verifier`, `--anchor`; `p2p.owner.resolve_person`). An owner becomes `person:<scope_nullifier>`, read from a co-signed `personhood-anchor` (`knitweb.personhood`). The anchor travels with the profile and delegation in every work attestation, and in `complete_job`'s consumer owner. It counts only if all of these hold:

- the verifier and holder signatures are valid and distinct;
- the anchor is for the one configured scope. A person has one nullifier per scope, so a free scope would give them one owner per scope;
- its verifier is a configured trusted RP. With no trusted verifier, no one resolves (fail-closed);
- it is valid now (Unix seconds);
- its `holder_pairwise` is the delegation's owner key. So a person cannot lend their anchor to another owner, and a person who runs several nodes is one owner.

In this mode the consumer, the worker and the attesters all resolve this way, so independence is judged between persons. Other nodes without an anchor keep running and keep their jobs; only the payouts that need their owner wait. A daemon whose own `--delegation` and `--anchor` do not resolve stops at start, as an expired delegation already does.

**Drawn committee** (`--attester-committee m`; `Treasury(committee_size=m)`). When `complete_job` escrows a reward, `Treasury.draw_committee` draws m owners from the owners the daemon knows at that moment, without the consumer's and the worker's owner. It uses `pouw.committee.select_committee`, seeded with `committee_seed(issuance CID)`. The committee is kept with the escrow entry and survives a restart. `release` then counts only attestations from its members, still k of them.

Same-owner jobs still earn, there is no cap per owner, and the payout still needs k other owners. Only who may attest changes.

**Limits.**

- **The seed can be ground.** The worker chooses the timestamp and the asset, so it can try issuances until the draw suits it: with k=1, until a partner is drawn. `committee_seed(issuance_cid, checkpoint)` accepts a checkpoint finalised after the issuance, which cannot be ground. `pulse node --checkpoints` runs the gadget since #419, but the daemon still draws at escrow time, from the issuance CID. Drawing at the first checkpoint finalised after the escrow is a follow-up.
- **The pool is what the worker's node knows.** That is the persons it learned from earlier attestations and its consumers. A node that has met fewer than k persons cannot have its rewards released in committee mode. Others can check a committee only once R2 publishes the pool and the seed.
- **The worker's node enforces it.** A modified node skips both rules until issuance is checked outside it (R2, #410). The measured effect holds for nodes that run unmodified code.
- **Revocation is not checked.** A revoked anchor keeps resolving until it expires. `personhood.revocation` has the check, but no status commitment is configured for PLS yet.

## 5. Who mints, who attests, what they earn and risk

**Who mints.** The treasury inside the worker's own daemon. There is no raw mint method, and the gates (verification, anti-replay, attestation) run on the worker's node.

Nothing outside that node checks a coinbase:

- `Braid.weave` and `Braid.validate` check the links, the sequence, the nonce and the spent knits;
- they do not check balance transitions;
- they do not check that a coinbase carries the attestations that released it.

A modified node can therefore credit itself; only the witness view stands between that credit and a remote receiver (gaps G5 and G6).

Since #410 that view checks issuance. A witness credits a released reward only from a worker-signed release claim. It checks the claim without re-executing anything:

- the k work attestations of other owners, each signing the metered units;
- the owner records;
- `amount <= rate * min(escrow, units * unit_price)`;
- the consumer's settlement Knit.

It credits each issuance once, and each job digest once across the web. A self-credited coinbase therefore stays local: no witness knows it, so no remote receiver can confirm it.

**Attesters on the release path** (`Treasury.release`, #389):

- **Earn:** nothing.
- **Cost:** one full recompilation of the job per attestation.
- **Risk:** nothing. There is no bond. A node that colludes can also sign the record without re-executing: `release` checks the signature and the fields, not the work. *Since #412 (R4b)*, an attester is registered for slashing only with a bond in a lock (`LockBook.register_attester`). `false-work` evidence burns that bond. *Since #439*, under witnessed issuance only attestations by bonded keys count toward k: an attester without a bond has nothing to burn.
- **Who they are:** the worker chooses them. Any foreign-owner attestation counts, and an owner is any `did:key` that signed a delegation. `pouw.committee.select_committee` (which accepts a personhood filter, `require_subject`) and the k-of-n verdicts in `pouw/quorum.py` are used by the marketplace, not by the release path.

**Marketplace verifiers** (`pouw/marketplace.py`). `VerifierRewardLedger` credits 2% of the spider's mint to the committee. This is accounting only: nothing transfers it. It is also not deducted from the spider's mint, so paying it out would be extra issuance that `total_minted` does not count.

**Slashing.**

- `pouw/dispute.py` and `pouw/collateral.py` size and record slashing of worker collateral. `collateral_slashed` is a counter, though: no PLS moves, and the daemon path has no collateral at all.
- The finality work planned in #403 (part of #400) adds slashable evidence for double and surround attestations, reusing `fabric/equivocation.py`. It is not merged at the time of writing.
- The hook covers witness equivocation. A false `useful` attestation is a separate offence. It is objectively provable, because re-executing a deterministic job disagrees with it (`false-work`, #426). Since #412 (R4b) it burns the attester's bond (§3.4).

## 6. Burn on exposure (owner decision, implemented in the witness view)

**The rule.** When a wallet's private key is shown to be exposed, the wallet loses its PLS and stops being eligible to earn or to receive PLS. This makes a leaked, sold or delegated key worthless, which deters custodial key holding, key rental and identity farming.

**The design is not settled.** Open points:

- **Drain race.** Whoever sees the exposure certificate holds the key and can drain the balance. The burn must therefore freeze the balance atomically, or the rule must accept "exposed means drained".
- **Griefing.** A leaked key lets anyone end a wallet's earnings permanently. This calls for a recovery path, such as a pre-registered successor key.
- **Incoming transfers.** They can be rejected at the sender, which is safer, or accepted and burned.
- **Record.** A CID-stable exposure record whose check is `d·G == pubkey`.
- **Quantum edge.** Once secp256k1 is breakable, every public key yields its private key, and the rule would burn every wallet. It needs a trigger for migrating to post-quantum keys, or a carve-out.

**In the simulation**, an exposed wallet's balance is burned, its escrowed rewards are forfeited, and the owner continues with a new key.

**Implemented (#412).**

- The record is `exposure_record(priv)`: `{kind: "key-exposure", pub, priv, reporter}`. Its check is `d·G == pub` (`verify_exposure`).
- `LockBook.expose(record)` burns every lock of the key and freezes the key in the witness's view. A frozen key gets no debit attested any more, so the drain race ends at each witness that has seen the record. What the view holds for the key counts as burned.
- `pulse node` serves exposure records (`key-exposure`, `report_exposure`, #439). A daemon bars the key's bond, and a witness daemon burns its locks and freezes it.

These points are still open, and are owner decisions:

- the window before the witnesses have seen the record;
- a successor key against griefing;
- whether to refuse incoming transfers to a frozen key (today they are accepted and count as burned);
- the quantum carve-out;

**Limit of the rule.** It only bites keys that hold value. Attester keys held nothing before R4b; since #412 a registered attester holds a bond, which an exposure burns.

## 7. Sinks and fees

| Flow | Effect on circulating supply | Status |
|---|---|---|
| `expire_pending` | none: it cancels mint that was never paid out | in code, not called by the daemon |
| collateral slashing (`pouw/dispute.py`) | none: it is a counter, and no PLS moves | accounting only |
| crowdfunding fee (`campaign.settlement_fee`) | none: an opt-in transfer to the campaign's `fee_payee` | implemented, per campaign |
| verifier kickback (`VerifierRewardLedger`) | none today: it is never transferred | accounting only |
| burn on exposure | burns the exposed balance and its locks | in the witness view (`LockBook.expose`, #412); served by `pulse node` (`key-exposure`, #439) |
| burn on a slash | burns the offender's locks for every slashable offence, such as an attester bond for `false-work` | in the witness view (`LockBook.on_slash`, #412); in the daemon's gadget (#439) |
| query fees (§11) | none: a transfer from the requester's escrow to the server, the origin and the attesters. A burn share, default 0, would lower it | library, opt-in (`token/query_fees.py`, #453) |
| transfer or attestation fees | n/a | do not exist |

Circulating supply therefore only grows. Spam is limited only by p2p rate limits (`ServeBudget`, reputation, policing), not by a price.

## 8. Simulation

`tools/pls_sim.py` is a deterministic agent-based model: stdlib only, integer PLS-wei, one seeded `random.Random`. Run `python3 tools/pls_sim.py` for the tables below, or add `--json` for the raw runs. `tests/property/test_pls_sim.py` checks:

- that the same seed gives the same bytes;
- that every payout has at least k foreign owners;
- that nothing is paid out without attestations;
- that a burn lowers supply by exactly the burned balance;
- that `circulating = initial + released - burned` in every epoch;
- that the model's reward rule equals `EmissionPolicy.reward` on a grid;
- that the standing path matches `Treasury` (1,000 minted for an escrow of 1,000 at rate 1/1 and full standing);
- that a ten-round self-dealing loop ends at exactly the balance the real `Treasury` produces, 57,654 PLS-wei from 1,000.

### 8.1 What the model mirrors and what it assumes

**Mirrored from the code:**

- the reward rule and the daemon defaults. Rows marked `metered` follow `pulse node` since #409. The other rows use the escrow base that `EmissionPolicy()` still applies without a `unit_price`. The model's work unit is abstract, and its `unit_price` equals the market price per unit;
- the escrow, release and expiry steps;
- release counts distinct owners other than the parties' owners;
- the worker chooses its attesters (`selection="solicited"`), which is the default of `pulse node`. `selection="committee"` with `personhood` models #411 (§4.1): m owners drawn once per reward, the parties excluded, one seat per person. `committee_size` (m) defaults to k;
- an honest attestation recompiles the whole job.

**Assumed:**

- **Agents.** 20 consumers start with 1,000,000 PLS-wei each; the code has no bootstrap (§3.2). There are 30 workers and 20 attesters. Each consumer posts 2 jobs per epoch of 1 to 10 units at 1,000 PLS-wei per unit. Compute is valued at 800 PLS-wei per unit. Workers sell half their balance back to consumers each epoch, and a worker runs its own useful job in 20% of epochs. An unpaid honest attester re-executes a requested job with probability 30% ("altruism"). Rewards expire after 4 epochs, which the model applies although the daemon does not.
- **The `useful` label.** Consumer jobs and workers' own jobs are useful; attack jobs are not. The protocol cannot see this label.
- **The attack mix.** A self-dealer is one person with two wallets and five sybil owner DIDs. A colluding pair is two persons who attest each other's jobs. Each attacking person starts with 200,000 PLS-wei (1% of the initial supply) and spends 40 compute units per epoch on 4 jobs. Each job escrows the paying wallet's whole balance.
- **Proposed variants**, which pulse does not have:
  - `mint_base="metered"`: the mint is based on `min(escrow, units * price)`;
  - `personhood`: the owner is the person, and a committee gives one seat per person;
  - `selection="committee"`: k attesters are drawn per epoch;
  - `attester_fee_bps`: a fee paid at release from the mint;
  - `reexec_bps`: sampled re-execution as a share of the job; `sample_blocks` (#448): `s` blocks per attester, with `blocks_per_unit` blocks per work unit.
- **Limits.** The agents are scripted, not strategic: under a metered mint the attackers keep going although they lose compute. The model has no latency and no partitions, and it uses one parameter set. Read the numbers as mechanism comparisons, not forecasts.

### 8.2 Results

The tables below are the output of `python3 tools/pls_sim.py` (seed 400, 52 epochs).

#### Scenarios

| scenario | supply after the run | non-useful share of released mint | useful mint vs. honest run | honest rewards released | self-dealer released | pair released | burned (PLS-wei) |
|---|---|---|---|---|---|---|---|
| honest | 1.32x | 0.0% | 100.0% | 100.0% | - | - | 0 |
| honest+exposure | 1.06x | 0.0% | 100.4% | 99.8% | - | - | 5269476 |
| attack | 1.4e+22x | 100.0% | 101.1% | 99.5% | 100.0% | 100.0% | 0 |
| attack k=3 | 4.6e+21x | 100.0% | 81.2% | 83.4% | 100.0% | 93.3% | 0 |
| attack personhood | 9.3e+21x | 100.0% | 100.4% | 99.4% | 99.0% | 100.0% | 0 |
| attack personhood k=3 | 1.3e+13x | 100.0% | 79.9% | 83.9% | 89.4% | 92.8% | 0 |
| attack epoch_cap | 1.25x | 91.0% | 7.4% | 100.0% | 100.0% | 100.0% | 0 |
| attack metered | 1.46x | 32.7% | 101.1% | 99.5% | 100.0% | 100.0% | 0 |
| attack metered+committee+fee+personhood | 1.46x | 33.1% | 99.2% | 100.0% | 100.0% | 100.0% | 0 |

`attack epoch_cap` caps the mint at 100,000 PLS-wei per epoch. `honest+exposure` exposes each key with probability 0.5% per epoch. The last row uses k=3, a committee of m=3, a 25% attester fee and 5% re-execution.

#### Supply over time (circulating PLS-wei)

| epoch | honest | attack | attack metered |
|---|---|---|---|
| 1 | 20074500 | 2.186e+07 | 20718500 |
| 13 | 21582000 | 5.158e+11 | 22958000 |
| 26 | 23202000 | 4.236e+17 | 25367000 |
| 39 | 24828000 | 3.480e+23 | 27793500 |
| 52 | 26354000 | 2.858e+29 | 30145500 |

#### k and the personhood gate (attack mix)

| k | personhood | non-useful share | honest released | self-dealer released | pair released |
|---|---|---|---|---|---|
| 1 | off | 100.0% | 99.5% | 100.0% | 100.0% |
| 1 | on | 100.0% | 99.4% | 99.0% | 100.0% |
| 2 | off | 100.0% | 95.2% | 100.0% | 98.1% |
| 2 | on | 100.0% | 95.8% | 96.2% | 99.0% |
| 3 | off | 100.0% | 83.4% | 100.0% | 93.3% |
| 3 | on | 100.0% | 83.9% | 89.4% | 92.8% |
| 5 | off | 100.0% | 41.2% | 100.0% | 61.8% |
| 5 | on | 100.0% | 38.5% | 56.7% | 65.9% |

#### Drawn committees and personhood (attack mix, metered mint)

| k | attesters | owners | non-useful share | honest released | self-dealer released | pair released |
|---|---|---|---|---|---|---|
| 1 | asked by the worker | did:key | 32.7% | 99.5% | 100.0% | 100.0% |
| 1 | committee of m=1 | person | 35.5% | 72.3% | 75.5% | 78.4% |
| 1 | committee of m=3 | person | 32.9% | 98.7% | 97.1% | 99.0% |
| 3 | asked by the worker | did:key | 36.6% | 83.4% | 100.0% | 93.3% |
| 3 | committee of m=3 | person | 38.5% | 38.9% | 39.4% | 47.4% |
| 3 | committee of m=5 | person | 34.7% | 87.8% | 89.9% | 92.5% |
| 5 | asked by the worker | did:key | 49.9% | 41.2% | 100.0% | 61.8% |
| 5 | committee of m=5 | person | 48.0% | 17.8% | 25.0% | 31.5% |
| 5 | committee of m=7 | person | 36.8% | 72.1% | 76.4% | 85.3% |

The first row of each k is `pulse node` with `--attestations-required k` (#409). The other rows add `--personhood-scope` and `--attester-committee m` (#411). Attesters are not paid here (no fee), so an honest attester attests a job with probability `altruism_bps` per epoch, and a reward expires after 4 epochs.

#### Cost of collusion

| attack | persons | k | mint base | rate | compute spent | mint gained | mint / compute cost | profit after compute | supply after the run |
|---|---|---|---|---|---|---|---|---|---|
| self-dealer with 5 sybil owners | 1 | 1 | escrow | 1/2 | 1.664e+06 | 9.527e+28 | 5.7e+22x | 9.527e+28 | 4.7e+21x |
| self-dealer with 5 sybil owners | 1 | 1 | metered | 1/2 | 1.664e+06 | 1.040e+06 | 0.62x | -6.240e+05 | 1.36x |
| colluding pair | 2 | 1 | escrow | 1/2 | 3.328e+06 | 1.905e+29 | 5.7e+22x | 1.905e+29 | 9.3e+21x |
| colluding pair | 2 | 1 | metered | 1/2 | 3.328e+06 | 2.080e+06 | 0.62x | -1.248e+06 | 1.41x |
| colluding ring of 4 | 4 | 3 | escrow | 1/2 | 6.656e+06 | 3.811e+29 | 5.7e+22x | 3.811e+29 | 1.8e+22x |
| colluding ring of 4 | 4 | 3 | metered | 1/2 | 6.656e+06 | 4.160e+06 | 0.62x | -2.496e+06 | 1.47x |
| self-dealer with 5 sybil owners | 1 | 1 | metered | 1/1 | 1.664e+06 | 2.080e+06 | 1.25x | 4.160e+05 | 1.74x |

Amounts are in PLS-wei, and compute is valued at 800 PLS-wei per unit. An honest worker earns 1000 per unit from the escrow plus 500 from the mint, which is 1.88 times its compute cost.

**Break-even.** Under a metered mint, self-dealing pays only if the mint per unit exceeds the compute it costs: `rate * unit_price * (1 + standing bonus) > compute_cost`. At the defaults (rate 1/2, price 1,000, cost 800) the mint per unit is 0.62x the compute cost, and the attack loses. In the last row the rate is 1/1, which also doubles the honest mint. The mint per unit is then 1.25x the compute cost: the attack is profitable again, but it grows linearly with the compute spent instead of exponentially.

#### Attester participation (honest economy)

| re-execution | attester fee (share of mint) | altruism | honest released | fees paid |
|---|---|---|---|---|
| 100.0% | 0.0% | 30.0% | 100.0% | 0 |
| 100.0% | 0.0% | 0.0% | 0.0% | 0 |
| 100.0% | 2.0% | 0.0% | 0.0% | 0 |
| 100.0% | 10.0% | 0.0% | 0.0% | 0 |
| 5.0% | 2.0% | 0.0% | 0.0% | 0 |
| 5.0% | 10.0% | 0.0% | 100.0% | 630250 |

#### Sampled re-execution (#448): detection of false units in a 64-unit job

Chance that a false `units` claim is caught, predicted `1 - (C(n - bad, s) / C(n, s)) ** k` (measured over 4000 draws with the protocol's draw, `pouw.challenge.sample_indices`). One false unit is the smallest lie; 7 false units inflate the job by about 10%.

| units re-executed per attester s | compute per attester | 1 false unit, k = 1 | 1 false unit, k = 3 | 7 false units, k = 1 | 7 false units, k = 3 |
|---|---|---|---|---|---|
| 1 | 1.6% | 1.6% (1.4%) | 4.6% (5.0%) | 10.9% (11.2%) | 29.4% (29.4%) |
| 2 | 3.1% | 3.1% (3.2%) | 9.1% (9.1%) | 20.8% (21.5%) | 50.4% (50.9%) |
| 4 | 6.2% | 6.2% (6.6%) | 17.6% (18.1%) | 37.8% (37.9%) | 76.0% (76.6%) |
| 8 | 12.5% | 12.5% (12.0%) | 33.0% (32.5%) | 62.7% (62.2%) | 94.8% (94.8%) |
| 16 | 25.0% | 25.0% (24.8%) | 57.8% (57.8%) | 88.1% (88.2%) | 99.8% (99.8%) |
| 64 | 100.0% | 100.0% (100.0%) | 100.0% (100.0%) | 100.0% (100.0%) | 100.0% (100.0%) |

#### Sampled re-execution (#448): honest rewards released at a 10% attester fee

Honest economy, k = 1, no altruism. A job of u work units has 16·u blocks (16–160); an attester re-executes s of them, all of a smaller job, and attests when the fee covers that compute.

| blocks re-executed per attester s | honest released | fees paid |
|---|---|---|
| all | 0.0% | 0 |
| 16 | 0.0% | 0 |
| 8 | 30.4% | 302050 |
| 4 | 68.9% | 552700 |
| 2 | 90.5% | 621550 |
| 1 | 100.0% | 630250 |

The two tables pull in opposite directions. A sample small enough for a 10% fee to pay for it (s = 1 or 2) catches one false unit rarely, so the bond (§8.2, the "proven" columns) has to carry the deterrence: at s = 2, k = 3 and 7 false units, 50.4% of such lies are proven, so the bond must be about twice the gain (the 50% column). The proof is exact once found: a third party with the beacon seed re-executes one unit.

#### Attester fees captured by sybil owners (metered mint, committee, k=1, fee 10%, 5% re-execution)

| personhood | fees to the self-dealer's attesters |
|---|---|
| off | 19.4% |
| on | 3.9% |

#### Witness quorum (n = 7 witnesses per receiver)

| quorum q | corrupt witnesses for a double spend: same set / half overlap / disjoint | corrupt witnesses for credit that does not exist | confirms with 10% of witnesses offline |
|---|---|---|---|
| 1 | 0 / 0 / 0 | 1 | 100.0% |
| 4 | 1 / 0 / 0 | 4 | 99.7% |
| 5 | 3 / 0 / 0 | 5 | 97.4% |
| 7 | 7 / 4 / 0 | 7 | 47.8% |

This table is exact, not simulated. Two receivers each trust n witnesses with quorum q and share `overlap` of them. An honest witness attests one transfer per sender nonce. A double spend then needs `max(0, 2q - 2n + overlap)` corrupt witnesses. Credit for funds that do not exist needs q corrupt witnesses in the receiver's set.

#### One witness set per PLS web (R2, n = 7, q = 5)

| | before R2: a set per receiver | after R2: one set per PLS web |
|---|---|---|
| released PLS final at a remote receiver | no (no witness sees the mint) | yes, after 5 witness credits |
| corrupt witnesses for a double spend between two receivers | 0 / 0 (half overlap / disjoint) | 3 |
| corrupt witnesses to issue one piece of work twice | 0 (each node mints alone) | 3 |
| corrupt witnesses for credit that does not exist | 5 | 5 |

Exact as well. `tests/property/test_witnessed_issuance.py` measures the double spend on the real `DebitWitness` and `count_confirmations`: it tries every split of the honest witnesses between the two Knits. The result is 0 corrupt witnesses with a set per receiver and 3 with one set; 2 never suffice.

#### Standing bonus versus the escrow bound

| rate | escrow | mint at par | mint at full standing (+25%) |
|---|---|---|---|
| 1/2 | 1000 | 500 | 625 |
| 4/5 | 1000 | 800 | 1000 |
| 1/1 | 1000 | 1000 | 1000 |

#### Attester bond (R4b): smallest bond at which a false `useful` attestation does not pay (10-unit job, escrow 10000, mint 5000, k = 1)

| gain per false attestation | before R4b: bond lost | bond needed, 100.0% of false attestations proven | bond needed, 50.0% of false attestations proven | bond needed, 5.0% of false attestations proven |
|---|---|---|---|---|
| the 10% attester fee (500) | 0 | 500 | 1000 | 10000 |
| the whole mint, to an accomplice (5000) | 0 | 5000 | 10000 | 100000 |

This table is exact. The bond burns at the first proof, so an attester whose false attestations are proven with chance p expects 1/p of them before it loses the bond. The bond must exceed `gain / p`. Before R4b nothing was at stake, so every false attestation was free.

#### Query fees (#453): self-generated query volume (200 final answers per epoch at 1000 PLS-wei, split 10% to attesters)

| run | query fees moved | minted from queries | burned from query fees | net new supply vs. no queries |
|---|---|---|---|---|
| self-generated query volume | 1981000 | 0 | 0 | 0 |
| the same, with a 10% burn share (open owner decision) | 993000 | 0 | 99300 | -99300 |
| counterfactual: serving queries counted as R1 metered work | 10400000 | 5200000 | 0 | 5200000 |

The honest economy runs as in the first row of the scenarios. One more person only buys final answers from itself: its two wallets are client and server, and its sybils are the attesters. Each run is compared with the same run without queries. The last row models the rule that §11 forbids, as #406 found for escrow-based mint: then self-generated query volume mints half its fees.

#### Dynamic attester bond (KIP-0004): following a demand shock

The honest economy settles 20 jobs of 10 units per epoch (reward at risk 5000, required bond about 110072) for 80 epochs. Then the jobs get 10x bigger (up), or 10x smaller (down). *Follow* is the number of epochs from the shock until the requirement is within 10% of its new level. *Deterrence* is bond / (reward at risk / p_detect): 1 and above means lying on every attestation loses in expectation. *Epochs below 1* counts the epochs after the shock in which a bond made under the then current terms did not deter.

| scenario | max step per epoch | follow (epochs) | deterrence before | lowest deterrence after | epochs below 1 | deterrence at the end | static bond of 1 at the end |
|---|---|---|---|---|---|---|---|
| demand shock up, 10x | 10% | 24 | 2.00 | 0.22 | 16 | 2.00 | 1.8e-06 |
| demand shock up, 10x | 25% | 10 | 2.00 | 0.25 | 7 | 2.00 | 1.8e-06 |
| demand collapse, 10x down | 10% | 21 | 2.00 | 2.00 | 0 | 2.00 | 1.8e-04 |
| demand collapse, 10x down | 25% | 18 | 2.00 | 2.00 | 0 | 2.00 | 1.8e-04 |

#### Dynamic attester bond (KIP-0004): volume inflated by self-dealing

One owner tries to raise the requirement (to price honest attesters out, or to profit from a high bond). Baseline requirement 110072. Per epoch it can push at most 400 units of its own work through (a per-epoch input cap: the daemon's rate limit). Compute costs 800 PLS-wei a unit, the metered mint pays 500 and an attester fee of 10% of the mint goes to others, so each unit costs the attacker 350. Escrow of a self-dealt job returns to its owner and costs nothing, so *demand* can be inflated for free, but the requirement follows the metered reward, not the escrow.

| attack | epochs sustained | peak requirement vs baseline | epochs from the start to the peak | bound `(1 + x)^t` at the peak | attacker's net cost (PLS-wei) | epochs from the peak to fall back within 10% |
|---|---|---|---|---|---|---|
| plain transfers between its wallets | 20 | 1.00x | - | - | 0 | - |
| self-dealt jobs, escrow 1,000,000x the work | 20 | 1.00x | - | - | 7000 | - |
| self-dealt jobs, 400 metered units an epoch | 5 | 3.80x | 14 | 3.80x | 700000 | 14 |
| self-dealt jobs, 400 metered units an epoch | 10 | 5.56x | 18 | 5.56x | 1400000 | 16 |
| self-dealt jobs, 400 metered units an epoch | 20 | 10.83x | 25 | 10.83x | 2800000 | 22 |
| self-dealt jobs, 400 metered units an epoch | 40 | 40.00x | 40 | 45.26x | 5600000 | 35 |

#### Dynamic attester bond (KIP-0004): a cheating attester

An attester signs a false `useful` attestation on every job it is asked about and keeps the reward share it gains (the whole reward at risk, to an accomplice). Sampled re-execution (n = 64 units, s = 2, k = 3, one false unit) proves it with probability 9.09% per attestation, so it expects 11.0 lies before the first proof, and its bond burns at that proof.

| bond | bond (PLS-wei) | expected gain G/p | bond / expected gain | expected net |
|---|---|---|---|---|
| static default `--attester-bond 1` | 1 | 55036 | 1.82e-05 | +55035 |
| dynamic, c = 2, at the baseline | 110072 | 55036 | 2.00e+00 | -55036 |

## 9. Gaps

Ordered by impact on a large PLS web.

- **G1: the mint scales with escrow, not with work, and an owner's own escrow is free.** Same-owner jobs are eligible (owner decision). The escrow returns to the same owner, and a job's escrow is whatever its consumer sets. So the mint per job is bounded by the owner's balance, not by the compute spent.
  - Measured with the real code: two wallets of one owner and one sybil attester turn 1,000 PLS-wei into 57,654 in ten jobs.
  - In the simulation, one self-dealer with 1% of the supply multiplies the circulating supply by 1.4e22 in 52 epochs. 100% of the released mint is then for work without outside demand.
  - Metering the mint (R1, done for `pulse node` in #409) removes the exponential growth. With the same real loop, one-source assets and a unit price of 1 per byte, each job mints half its output size: 1,000 PLS-wei grow to 1,320 in ten jobs, instead of 57,654. The dealer picks the output size, though: a padded asset mints half its bytes again, so the loop is now paid per verified byte, not stopped.
  - Self-dealing still pays whenever `rate * unit_price * (1 + standing bonus) > compute_cost` (§8.2, cost of collusion).
- **G2: attestation checks reproducibility, not usefulness.** A job that nobody needs still reproduces, so honest attesters attest it.
  - Raising k does not change the non-useful share: it stays at 100% for k = 1, 2, 3 and 5.
  - Without personhood, raising k hurts honest workers but not the self-dealer, whose sybils always attest. At k=5, 41.2% of honest rewards are released against 100% of the self-dealer's.
- **G3: owners cost nothing.** An owner is any `did:key` that signed a delegation, and the worker chooses its attesters. Addressed, opt-in, in #411 (R3, §3.3).
  - The personhood gate alone, with attesters still chosen by the worker, cuts the self-dealer's released share at k=5 from 100% to 56.7%, close to honest workers (38.5%).
  - It cuts the sybil share of attester fees from 19.4% to 3.9%.
  - It does not stop a ring of real persons (61.8% versus 65.9% released at k=5), nor the non-useful share.
- **G4: attesters are unpaid and unbonded, and an attestation costs a full recompilation.**
  - With no altruism, no honest reward is released (0.0%).
  - A fee taken from the mint cannot pay for full re-execution. At the modelled cost, one attester needs `compute_cost / (rate * price)` = 160% of the mint per job. A 10% fee still releases 0.0%.
  - With 5% sampled re-execution, a 10% fee releases 100.0%.
  - A false attestation costs nothing.
- **G5: there is no PLS mint authority and no shared view of supply.** Every daemon mints for its own wallet. `total_minted`, `max_supply` and the epoch cap are per treasury. Braids do not check coinbase provenance, and the coinbase does not carry its attestations. This falls short of the owner decision that mint authority comes only from configured trusted authorities. *Addressed, opt-in, in #410 (R2):* with `--witness-peer` a reward is credited only once a witness quorum has checked its release claim, and every witness keeps `minted` for the web. `max_supply` and the epoch cap are still per treasury.
- **G6: released PLS is not final for remote receivers.** Witnesses only know genesis and the transfers they witnessed, and `fund()` has no caller. In fact, nothing in `src/` constructs a `DebitWitness` or calls `attest_debit`; only tests do. A pulse daemon consumes `knit-debit` attestations but never produces them, so remote confirmation depends on witness processes that pulse does not ship. The escrow settlement in `reward_verified_work` is also an unwitnessed local transfer. *Addressed in #410 (R2):* `pulse node` ships the witness role, the release claim carries the settlement Knit, and a receiving daemon asks its witness peers for debit attestations.
- **G7: witness sets are per receiver.** Quorum intersection holds only inside one set. *Addressed in #410 (R2) as a rule:* one set per PLS web, with an id the daemon prints, pinned by the genesis checkpoint under `--checkpoints` and changed only at finalised checkpoints (`docs/FINALITY.md`).
  - With the default q=5 of n=7, a double spend between receivers with the same set needs 3 corrupt witnesses. With half overlap or with disjoint sets it needs 0.
  - `--witness-quorum 1` needs 0 even for the same set.
  - Every successful double spend adds its amount to the supply that receivers see.
- **G8: no sink, no fees, no spam pricing.** Circulating supply only grows; slashing and the verifier kickback are counters. The daemon never expires escrow, so the escrow file grows without bound.
  - Query fees (§11, #453) price fresh, final answers as transfers. They are opt-in and not in `pulse node` yet, and their burn share is 0 unless the owner decides otherwise.
- **G9: no bootstrap.** Issuance is a fraction of escrow, so a PLS web with zero supply never mints. Genesis balances are for development only. *Mechanism addressed, opt-in, in #410:* the bootstrap allowance (§3.2) lets a configured trusted authority issue up to a configured cap until a sunset epoch, as its own supply line. The cap, the sunset epoch, the authority list and every amount are owner decisions that this repository does not make. Nothing is issued until the owner signs records (§12).
- **G10: discrepancies between docstrings and code.**
  - Fixed in #413: the standing bonus was not clamped to the escrow, so at rate 1/1 an escrow of 1,000 minted 1,250.
  - `pouw.job.verify` is documented as sampled re-execution but recompiles everything.
  - The verifier kickback is not deducted from the spider's mint.
- **G11: an epoch cap bounds supply but does not stop capture.** Turned on alone (100,000 PLS-wei per epoch), it holds supply growth at 1.25x. The attack jobs then take 91.0% of the released mint, and useful mint falls to 7.4% of the honest run.

## 10. Recommendations

These are proposed follow-up changes and are not implemented here. Each keeps the owner decisions: same-owner jobs still earn, there is no cap per owner, and payout still needs independent attestation.

1. **R1: base the mint on metered work.** Done for `pulse node` in #409. It mints on `rate * min(escrow, metered_units * unit_price)` for every job; `metered_units` is the size of the verified output. This addresses G1 and G11. Still open:
   - carrying the unit price in the signed Beat, like `epoch_mint_cap`, so it is consensus-visible;
   - a work metric per job class.
   - Measured on the attack mix: supply after 52 epochs falls from 1.4e22x to 1.46x.
   - The attacker's mint per unit of compute cost falls from 5.7e22x to 0.62x, so self-dealing loses 38% of the compute it spends.
   - Useful mint is unchanged (101.1% of the honest run).
   - The non-useful share falls from 100% to 32.7%, which is the scripted attackers' share of compute.
   - **Condition.** A rational attacker stops only while `rate * unit_price * (1 + standing bonus) < compute_cost`. At rate 1/1 the metered self-dealer earns 1.25x its compute cost. Supply then grows linearly with that compute (1.74x in 52 epochs, including the doubled honest mint), not exponentially.
   - So under R1 the subsidy alone must never pay for compute: workers have to cover their costs from outside demand, through the escrow.
2. **R2: make issuance verifiable outside the worker's node, and give each PLS web one witness set.** Publish a release record: the issuance, its k attestations and the owner records. The configured witnesses, as the trusted authorities, `fund()` a coinbase only after checking that record. Use one witness set per PLS web with `q >= ⌊2n/3⌋+1` instead of a set per receiver. This addresses G5, G6 and G7.
   - Pulse also needs to ship the witness role itself. Today a daemon never acts as a witness (G6).
   - Without R2, released PLS cannot reach finality at all, and a double spend between receivers with disjoint sets needs 0 corrupt witnesses.
   - With one set (n=7, q=5) a double spend needs 3, and credit that does not exist needs 5.
   - **Done, opt-in (`--witness-peer`, which needs `--checkpoints` since #439), in #410.** It is described under "Witnessed issuance" in `docs/FINALITY.md`.
     - The witness daemons check a worker-signed release claim. The claim carries the issuance, the settlement Knit, the k attestations with their signed units, and the owner records. The witnesses re-execute nothing.
     - They credit each issuance once, and each job digest once.
     - The reward becomes spendable at a quorum of `issuance-credit` records.
     - Measured on the real witnesses (n=7, q=5): a double spend needs 3 corrupt witnesses instead of 0, and so does issuing one piece of work twice.
     - The lock and the bond are done in #436, and served by `pulse node` in #439. Witnessed issuance now needs `--checkpoints`, so the genesis checkpoint enforces one set per web whenever it is on.
     - A witness that missed a claim fetches the credit from its peers and checks a witness quorum of credits and debits. A restarted daemon catches up on finalised checkpoints from its peers and votes again (#447).
     - Still open:
       - a units claim that is false while the digest is right is not yet `false-work` evidence;
       - with zero witnessed supply nothing can mint (G9).
3. **R3: bind owners to personhood and let a committee choose attesters.** Done, opt-in, in #411 (§4.1). This addresses G3.
   - Measured with a metered mint at k=5: the worker's choice gives honest workers 41.2% against 100% for the self-dealer. A committee of m=7 persons gives 72.1% against 76.4%. The self-dealer's lead over honest workers is gone, and honest release rises.
   - A committee with m=k is fragile: one member who does not attest blocks the payout. At k=5 it releases 17.8% of honest rewards. Choose m above k.
   - Colluding *distinct* persons keep a smaller lead (85.3% for the pair at k=5, m=7): a committee only dilutes them, because a partner is drawn now and then and then always attests.
   - The model's draw cannot be ground. The code's default seed can (§4.1).
   - On its own it leaves the non-useful share at its level, so it needs R1.
4. **R4: pay and bond attesters.** Add a verification fee, paid at release and sized to k times the cost of sampled re-execution, instead of a full recompilation. Attesters post a bond, forfeited when a `useful` attestation provably fails re-execution. With a bond, burn on exposure also reaches attester keys. This addresses G4.
   - **The fee (R4a) is in `pulse node`, from the R4a PR on.**
     - Use `Treasury(attester_fee_bps=...)` or `--attester-fee-bps` (default 1,000, i.e. 10%).
     - At release, each of the k counted owners is owed `amount * fee_bps // 10_000 // k`, paid to its smallest attesting key.
     - The worker's wallet is credited the whole reward and keeps the rest, rounding included.
     - The daemon pays the fees as PLS Knits to the `pay_to` address each attestation carries (`pay_attester_fees`). Unpaid fees persist with the escrow.
     - Two limits apply:
       - The attester's node holds the fee as pending credit until its witnesses confirm the worker's debit, and today they cannot (G6, R2).
       - At a full recompilation, which is what `attest_useful_work` does, a 10% fee rewards attesters but does not cover their cost. Sampled re-execution is in the library since #448 (below); `pulse node` does not use it yet, because it needs the beacon of #438.
   - **The bond (R4b) is in the library (#412).**
     - The bond is a lock (§3.4) with purpose `attester-bond`, held by the web's witnesses.
     - `FinalityGadget.register_attester(pub, bond=...)` refuses a bond below `min_attester_bond`. `LockBook.register_attester` passes the bond that `pub` holds locked past the last finalised epoch.
     - `false-work` evidence (#426) reaches `on_slash`, and `LockBook.on_slash` burns the bond.
     - An expired bond with no evidence is released.
     - The table in §8.2 sizes the bond.
     - **In `pulse node` since #439.**
       - Under witnessed issuance only bonded attesters count toward k, at the worker and at the witnesses. The proofs travel with the attestations and the claim.
       - Daemons lock (`--lock-bond`), renew and release bonds; witness daemons serve locks, releases and exposures and persist their lock books.
       - The gadget re-executes `false-work` evidence and registers the bonded attester, so the bond burns.
       - Any slashable offence burns the offender's locks, not only `false-work`. That is the coordinator's decision within the owner's approval of R4.
       - Witnessed issuance needs `--checkpoints`.
     - Still open:
       - the bond size and duration. The owner delegated them (2026-12-18): they follow demand and use, as in §10.1 (KIP-0004). The static defaults (`--attester-bond 1`, `--bond-epochs 100`) stay until a web sets `--dynamic-bond-epoch`. What stays open there: the placeholder constants, the activation epoch of a real web, and the commitment of the statistics in a checkpoint;
       - the attester's units claim, which is slashable since #448 only for sampled attestations (they sign a units root); `attest_useful_work` signs no root;
       - attester bootstrap: an attester needs PLS before it can bond, and a bond before it earns fees.
   - **Sampled re-execution (#448) is in the library, opt-in.**
     - The worker commits to its units in a Merkle-sum tree (`pouw.units.UnitTree`). Its total is `units`, so the root binds the metered work. For a synaptic-compile job a unit is 256 bytes of the bundle, and the total is `metered_units`: the mint does not change.
     - `attest_sampled_work` re-executes `s` units, drawn from a beacon seed, the job, the attester's key and the root, and signs the root and the sample. Each attester draws its own sample.
     - A false `units` claim is `false-work` evidence over one unit in the attester's own sample (`fabric.equivocation.prove_false_units`, docs/FINALITY.md). An honest attester is never reportable.
     - The seed comes from `seed(epoch) -> bytes | None` (`pouw.units.Beacon`). The commit-reveal beacon of #438 can supply it; checkpoint CIDs cannot, because they are predictable. Without a seed an attester re-executes the whole job, and a sampled attestation counts nowhere (`counted_attestations(beacon=...)`).
     - A sampled attestation counts only with the web's sample size (`Treasury.unit_sample_size`), so an attester cannot pick a smaller sample.
     - Limits:
       - Synaptic compile interns terms over the whole bundle, so its attester still compiles once; the sample saves what it hashes and receives. Job classes with independent units save compute in proportion to `s / n`.
       - The attestation names its epoch. The detection numbers hold only for an epoch whose seed was unknown when the root and the attesters were fixed. Under solicited selection a worker that knows the seed could ask only attesters whose samples miss its false units. Fixing the epoch (the first beacon epoch after the escrow, with a freshness window) comes with wiring #438.
       - Neither `pulse node` nor the witnesses' claim check passes a beacon yet.
     - Measured in §8 ("Sampled re-execution"): at a 10% fee, re-executing 2 of 16–160 blocks releases 90.5% of honest rewards, and catches 7 false units of 64 with 20.8% per attester (50.4% with k = 3).
   - Measured with no altruism: honest rewards released go from 0.0% to 100.0% with 5% re-execution and a 10% fee at k=1.
   - Full re-execution cannot be funded from the mint.
   - **Sizing rule.** A paid attester covers its cost when `fee_bps >= k * reexec_bps * compute_cost / (rate * price)`. For k=3, 5% re-execution and 800/500 this gives 24%, hence the 25% below.
   - R1, R3 and R4 together at k=3 with a 25% fee release 100.0% of honest rewards, with useful mint at 99.2% of the honest run.
5. **R5: clamp the standing bonus to the escrow.** Done in #413. This fixes the first item of G10: at rate 1/1, an escrow of 1,000 now mints 1,000 instead of 1,250. There is no change at the default rate of 1/2.

**Not measured, still open:**

- transfer and attestation fees, and spam pricing (G8);
- the numbers of the bootstrap allowance (G9): its cap, its sunset epoch and its first records. The rule is in the code (§3.2); the values are owner decisions, and no run of the model here sizes them;
- the design of burn on exposure (§6). In the simulation, exposing each key with probability 0.5% per epoch burns 5,269,476 PLS-wei, which brings supply growth from 1.32x down to 1.06x.

### 10.1 Dynamic attester bond and lock duration (KIP-0004)

The owner delegated the activation point, the size and the duration of the attester bond
(2026-12-18, quoted in `docs/kip/KIP-0004-dynamic-attester-bond.md`): they follow demand and use.
Specification: KIP-0004. Code: `src/knitweb/token/bond_policy.py`, with the check in
`src/knitweb/ledger/lock.py` and the daemon in `src/knitweb/p2p/node.py`. Opt-in: nothing changes
without `--dynamic-bond-epoch` (`docs/FINALITY.md`).

- **Rule.** Each finalised epoch a node folds the PLS settled (job escrow, and query-fee transfers
  when the daemon serves them), the largest single reward released on one attestation (*reward at
  risk*) and the p95 latency from issuance to witnessed credit into two numbers: the required bond
  `clamp(floor, cap, c * EMA(reward at risk) / p_detect)` and the lock epochs
  `clamp(lock_min, lock_max, 2 * EMA(latency))`. Integers only. The rate limit (10% per epoch, at
  least one unit) is applied first, then the floor and the cap.
- **Why that size.** §8.2 shows that a bond must exceed `gain / p`. With `p_detect(n=64, bad=1, s=2,
  k=3) = 9.085%` (#452) and `c = 2`, the bond is twice the expected gain of lying on every
  attestation. A bond of 1 is worth `1.8e-5` of it.
- **Demand is settled PLS.** A plain Knit and a request are not demand, so volume that is only
  moved between wallets does not move the terms. Self-dealt jobs with real metered work do, at most
  10% per epoch and at the cost of the work (the table "volume inflated by self-dealing" above).
- **Grandfathering.** A bond keeps the terms it was made under (`Lock.terms_epoch`, signed, absent
  when none, so no existing CID changes). Bonds made without terms before the activation count by
  the static rule for `lock_max` epochs after it.
- **Lag.** A ten-fold rise of the reward at risk needs 24 epochs at 10% per epoch (10 at 25%) to be
  followed. In that window the deterrence is below 1 (lowest 0.22 at 10%). A collapse never leaves
  a bond too small. The numbers are the first table of §8.2 "Dynamic attester bond".
- **Open.** The statistics are not committed in a finalised checkpoint (the epoch `state` is a
  payload-free marker), so nodes agree on the terms only because they fold the same witnessed
  settlements, and a claim on an epoch boundary can be folded one epoch apart at two witnesses. `node-status` returns `terms_cid` so that operators can compare. Credits fetched by
  catch-up are not counted. The constants are placeholders chosen so that the simulation is stable.
  The latency is a proxy, covered by the factor 2 and `lock_min`.

## 11. Query fees (#453)

A query such as "give me the latest data" can carry a PLS fee, next to storage. Code:
`src/knitweb/token/query_fees.py`. Tests: `tests/property/test_query_fees.py`, and the query rows of
`tests/property/test_pls_sim.py`. Measurement: `tools/query_fee_bench.py`. Opt-in: nothing in
`pulse node` uses it yet.

**The hard rule: a query fee is a transfer, never a mint.**

- A fee moves PLS from the requester's escrow to the server, and from there to the origin and the attesters.
- Nothing on this path creates an issuance, a coinbase or a work attestation.
- A query receipt is not a `pls-work-attestation`, so `counted_attestations` skips it, and serving queries never counts as R1 metered work.
- Otherwise an owner could buy its own queries and mint from the volume, the problem #406 found for escrow-based mint.
- Self-generated query volume, where one owner is client, server, origin and attester, therefore moves PLS between its own wallets and creates none:
  - the test runs 20 checkpoints of it and finds the sum of the balances unchanged after every step, and `total_minted` at 0;
  - the simulation finds 0 net new supply (§8.2, "Query fees").

**Why a fee needs a proof.** A node must not be able to serve stale data and still be paid.

- The charged tier is `final`: a fresh answer that carries a light-client finality proof at the epoch the client asked for (`docs/LIGHT_CLIENT.md`, #453).
- A client signs a `final` receipt only after the proof verifies. A stale proof is refused, so a stale answer is never paid as final.

**Pricing: owner decision of 2026-12-18.** `QueryPricing`, configurable, with these defaults:

| unit | rule | default |
|---|---|---|
| freshness tier | the primary unit. `final` (fresh, with a finality proof) is charged | `final` 1,000 PLS-wei |
| provisional, cached | free or near-free | 0 |
| older reads | free | 0 |
| bytes served | a ceiling only: an answer's fee is `min(tier fee, bytes × byte_cap)`. Bytes never raise a fee | `byte_cap` 1 PLS-wei per byte |
| records scanned | not charged | `record_fee` 0 |

The structure above is the owner's decision. The magnitudes, such as 1,000 PLS-wei, are settings
for tests and the simulation. This section makes no statement about prices or value.

**Receipts, sampling and settlement: received → sampled → final.**

- **Receipt.** For each (client, server) pair the client signs a cumulative `query-receipt`, author field `client`. It carries:
  - `network`, `client`, `server` and `epoch`;
  - `nonce`, which rises by one per receipt;
  - `units`, the answers covered so far;
  - `amount`, the PLS-wei owed so far;
  - `queries`, a running SHA-256 over the query CIDs answered.

  One receipt can cover a batch of answers.
- **Received.** The server checks that each receipt continues the last one exactly, against the answers it served and its advertised pricing. Units, amount and the queries hash must follow, and the epoch must not go back. This costs no signature check.
- **Sampled.** The server verifies the signature of a secret sample of receipts, `HMAC(seed, envelope id)`, 5% by default. It also verifies whenever the client's unchecked amount would pass a credit limit, by default 100 final answers. A failed signature refuses the client.
- **Final.** Once per checkpoint the server verifies the latest receipt in full and settles it as **one Knit** from the client's escrow, for the amount not settled before.
  - Free answers settle nothing.
  - A second settlement in the same epoch does nothing.
  - An unfunded escrow settles nothing, and the receipt stays due.
  - If the latest receipt fails its check, the last checked one is settled, and the server's loss is bounded by the credit limit.

**Split** (`FeeSplit`, in basis points of the settled amount):

- the origin or curator of the data: default 0;
- the attesters: `attester_fee(amount, bps, k)` each, the R4a rule, default 1,000 as in R4a;
- an optional **burn share: default 0, an open owner decision**. There is no burn sink for query fees yet, so `distribute_local` refuses a non-zero burn share;
- the server keeps the rest, rounding included.

**Metering cost** (`python3 tools/query_fee_bench.py`, Apple M2, Python 3.12, medians, signature checks cold).

The cheap query is a lookup of the latest head of one of 1,000 feeds, plus its 305-byte canonical answer and the query's CID. It costs 6.9 µs.

| answers per receipt | client: sign a receipt | server: continuity check | server: signature check | server per answer, 5% sampled | client per answer | server per answer vs. the cheap query |
|---|---|---|---|---|---|---|
| 1 | 958 µs | 15 µs | 206 µs | 25.6 µs | 958 µs | 3.70x |
| 10 | 980 µs | 29 µs | 204 µs | 3.9 µs | 98 µs | 0.56x |
| 100 | 1,176 µs | 160 µs | 205 µs | 1.7 µs | 11.8 µs | 0.25x |

- **Settlement.** It costs about 1.8 ms per client per checkpoint: a full receipt check and one Knit with both signatures.
- **Signing.** `core.crypto` derives the key object on every signature, about 390 µs of the client's cost. A client that keeps its key object signs a receipt in about 200 µs.
- **The charged tier costs more anyway.** A `final` answer also costs the client a proof check, about 0.7 to 3.3 ms in Python (`docs/LIGHT_CLIENT.md`). Next to that check, metering adds little.
- **Batches.** On the server, metering an answer costs less than the cheap query itself once a receipt covers about 10 answers, for example one receipt per page of results. The client's share then falls to about 100 µs per answer.

**Open, owner decisions:**

- the magnitudes: the final-tier fee, any near-free fee for provisional or cached answers, and the byte cap;
- the burn share and its sink;
- the origin and attester shares;
- who the attesters of an answer are: the witnesses whose votes are in its finality proof, or the cooperative verifiers of the record.

**Not done:** wiring into `pulse node`, so that the server advertises its pricing, receipts travel over the wire and the client's daemon co-signs the settlement Knit, and persistence of the receipt book.

## 12. Owner runbook: bootstrap allowance

This is how the owner starts a web with zero supply. Nothing here is done by the repository: it holds no key, no amount and no recipient. All of it is the owner's act, signed off-repo with the root key. The mechanism is §3.2. The root key's handling is in the root-DID manual of the owner; the vank side of the same list is `docs/MINT_TRUST.md` in `Knitweb/vank`.

**1. Decide, per web.** These are owner decisions, taken before any witness is started:

- the **cap**: the most that all allowances together can credit;
- the **sunset epoch**: the finalised epoch from which no allowance is credited;
- the **authorities**: the `did:key` of the root DID, and no other unless the owner adds one.

Set the cap from what the web needs to pay first fees, bonds and escrow, and the sunset epoch from how long the owner wants the window open, and read both against how the web is used: demand and use, not a calendar date. The values can be chosen later per web; a web that does not configure them has no allowance.

**2. Key type.** The list is the same one vank reads. vank accepts Ed25519 `did:key` (`did:key:z6Mk...`) only. A record here is signed with the same kind of key, so the root key works for both. A secp256k1 `did:key` (`did:key:zQ3s...`, the key type of the value path) is also accepted here, but only through `PULSE_ALLOWANCE_AUTHORITIES` or `--allowance-authority`, because vank rejects it in `VANK_TRUSTED_AUTHORITIES`. The owner confirms which type the root DID is before the list is written. An Ed25519 key signs only these authority records, never a transfer.

**3. Configure every witness identically.** Each witness of the web gets the same three values, and the witness role and `--checkpoints`:

```
pulse node ... --witness <key> ... --checkpoints \
  --allowance-cap <cap> --allowance-sunset-epoch <epoch> --allowance-authority <did:key>
```

or `PULSE_ALLOWANCE_CAP`, `PULSE_ALLOWANCE_SUNSET_EPOCH` and `PULSE_ALLOWANCE_AUTHORITIES` (else `VANK_TRUSTED_AUTHORITIES`). A witness with a different cap or list may refuse a record the others credit; the record then reaches a quorum only if enough witnesses agree, so a mismatch fails safe. The daemon prints `bootstrap allowance: open, ... cap ..., ends at epoch ...` or `closed, <reason>` at start. With an empty list it is closed. A daemon that is not a witness refuses to start with a cap.

**4. Sign.** On the machine that holds the root key, once per record, with the recipient's public key and the next number of that authority (0 for the first):

```
pulse allowance sign --key <root-key file> --to <recipient public key> \
  --amount <PLS-wei> --nonce <next number> --out record.json
```

The key file is an Ed25519 PEM (PKCS#8) or OpenSSH key as `vank grant sign --key` reads it, encrypted, and the passphrase is asked. `--insecure-unencrypted` is for test keys only. A secp256k1 key is read as a hex file. The record is public and carries no secret; its amount is final once any witness has credited it.

**5. Check before sending.** `pulse allowance show --record record.json` prints the record and its CID, whether the signature holds, and whether its authority is in the configured list. Check that the recipient, the amount and the number are the intended ones, and that the sum of all records stays at or below the cap.

**6. Redeem.** The recipient, or the owner for them, credits the wallet through the web's witnesses:

```
pulse allowance redeem --wallet <wallet> --record record.json \
  --witness <key> ... --witness-peer <host:port> ...
```

It is credited when a quorum of the witnesses has credited the record, and once per record. A witness that missed a record is caught up by sending the same signed record again, as long as the sunset epoch has not been finalised at that witness. Records must reach the witnesses in number order. **Redeem every record well before the sunset epoch.** Each witness checks the sunset against its own last finalised epoch, so a record redeemed close to it can be credited by some witnesses and refused by others. A witness that refused it keeps refusing it after the sunset, so its view then differs from the others.

**7. Verify.** At each witness, `LockBook.supply()` shows `bootstrap_minted`. It is the same at every witness that received every record before the sunset epoch; compare the witnesses to find one that did not. And `genesis + minted + bootstrap_minted + funded = circulating + locked + burned` must hold. The sum of the amounts in the signed records is the number to compare with `bootstrap_minted`. After the sunset epoch is finalised, or when the cap is reached, nothing more is credited; removing the authority from the list closes the allowance earlier. The state is saved with the witness view and is part of fast-sync snapshots (`docs/FAST_SYNC.md`).

**What the owner must not do.** Do not put a key, a DID, an amount or a recipient in the repository, an issue or a pull request. Do not run a witness without `--checkpoints`. Do not treat the allowance as a founder balance: the owner and the founders receive nothing from this code, and any allocation is a record the owner signs in the open and that counts toward the same cap as any other.
