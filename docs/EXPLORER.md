# Local devnet explorer

A static page, `web/explorer.html`, that reads an event log from the local devnet and
chaos harness (`tools/devnet/`, `docs/DEVNET.md`) and shows what it did: checkpoints
finalised and who voted for them, cooperative-verification sampling decisions, slashable
evidence, peer joins and leaves, and state snapshots held. It is a diagnostic tool for the
local devnet -- part of the "Public testnet with an explorer" item of the protocol maturity
epic (#400) -- not a network dashboard.

**This reads a local file only. It is not connected to any network, local or remote, and
it fetches nothing from the internet.** A *public* testnet with its own explorer, reachable
over the internet, is a separate, owner-approved future step; nothing here starts or implies
one. See the epic for that item's status.

## What it is built from

- `tools/devnet/events.py` -- `EventRecorder` polls a running `Devnet` over its existing
  control port and appends one JSON line per state change to a file: `checkpoint_finalized`,
  `vote`, `slash`, `peer_left`/`peer_joined`, `coop_decision`, `coop_stats` and
  `snapshot_held`. It is purely additive: it does not change `tools/devnet/harness.py`,
  `node.py`, `invariants.py` or any invariant check.
- `tools/devnet/explorer_plugin.py` -- an optional status-provider plugin (the extension
  point `docs/DEVNET.md` "Adding a check" already documents) that adds per-checkpoint vote
  detail and per-record cooperative-verification state
  (`docs/COOPERATIVE_VERIFICATION.md` "States": received, sampled, final, rejected) to a
  node's `status`. Without it, the recorder still emits checkpoint, peer and snapshot
  events from the core `status` every devnet already has; it only loses the vote and
  per-record detail.
- `python -m tools.devnet record` -- an additive subcommand next to `up`/`down`/`status`.
  Attaches to the current (or `--dir`) devnet and polls it for `--seconds` (default 10),
  writing to `--events` (default `<devnet dir>/events.jsonl`).
- `web/explorer.html` / `explorer.js` / `explorer.css` -- the page itself. Same constraint
  as `web/lightnode.html`: no server, no build step, works opened directly as a `file://`
  document or served as a plain static file.

## Recording a real local devnet run

```bash
python -m tools.devnet up --config tools/devnet/devnet.toml   # or your own config, --nodes N
# ... run a scenario against it, e.g. via the Python API (docs/DEVNET.md), or just let it idle ...
python -m tools.devnet record --seconds 30                    # writes <dir>/events.jsonl
python -m tools.devnet down
```

To see checkpoints, votes and cooperative-verification decisions, the devnet config needs
`checkpoints = true` and/or `coop = true`, and `tools.devnet.explorer_plugin` listed under
`plugins` for the per-checkpoint and per-record detail:

```toml
checkpoints = true
coop = true
coop_epoch_s = 1
snapshot_every = 3
plugins = ["tools.devnet.explorer_plugin"]
```

Then open `web/explorer.html` and either pick `<dir>/events.jsonl` with the file input, or
copy it next to the page and open `explorer.html?src=events.jsonl`.

## The sample file

`web/sample_devnet_events.jsonl` is committed so `explorer.html?src=sample_devnet_events.jsonl`
works with zero setup. It was written by `tools/devnet/export_demo_events.py`, which runs a
small devnet (3 nodes, checkpoints, cooperative verification, snapshots every 3 epochs) for
about ten seconds: it weaves a run of fabric records, sends a run of witness-attested
transfers, crashes and restarts one node, and waits for a checkpoint to finalise and a
snapshot to be held. Regenerate it with:

```bash
python -m tools.devnet.export_demo_events       # writes web/sample_devnet_events.jsonl
```

`tests/devnet/test_explorer_events.py` checks that the committed file still parses and that
a fresh run of the script reproduces the same *set* of event types (not byte-identical --
timing and exact counts vary between runs).

## Opening the page

- **File picker (works anywhere, including `file://`).** Open `web/explorer.html` directly
  in a browser and choose an events file.
- **`?src=`, a relative path only.** `explorer.html?src=sample_devnet_events.jsonl` loads
  that file next to the page with `fetch`. The page resolves `src` against its own URL and
  refuses anything with a scheme, a `//host/...` form, or a different origin -- it will
  never fetch a remote or absolute URL. Opening the page as a bare `file://` document can
  still make the browser refuse this `fetch` (Chrome's `file://` sandboxing); use the file
  picker instead, or serve the folder locally with `python -m http.server` from `web/` and
  open the page over `http://127.0.0.1:...`.

## Limits

- One devnet's worth of events at a time; no merging of several runs.
- The per-record coop detail needs `tools.devnet.explorer_plugin` in the devnet's `plugins`;
  a devnet without it still shows checkpoints, peers and snapshots.
- A short scenario, like the committed sample, mostly shows records in the `received` state
  (`docs/COOPERATIVE_VERIFICATION.md`): cooperative verification's beacon and batch exchange
  need a few epochs to move a record to `sampled` or `final`. The page renders every state
  the verifier can report; a longer-running real devnet shows the fuller mix.
- Nothing here is deployed. It is a page in this repository, read locally, exactly like
  `web/lightnode.html` and `web/data.html`.
