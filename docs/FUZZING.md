# Continuous fuzzing of decoders and verifiers

Part of the protocol-maturity roadmap (#400). Every parser or verifier that takes bytes
from a peer is exercised with generated and mutated input on every pull request, and with a
much larger randomised run every night.

## What is fuzzed

| Target | Code | Properties |
| --- | --- | --- |
| canonical CBOR, CIDs | `core/canonical.py` | decode raises only `CanonicalError`; decode accepts canonical bytes only (accepted input re-encodes to itself); `decode(encode(x)) == x`; CID is that of the canonical bytes; hostile lengths and nesting are rejected within the time cap |
| signatures, public keys, addresses | `core/crypto.py` | `verify` never raises and never accepts an unsigned triple; a mutated key, message or signature never verifies; signing yields low-s and `canonical_signature` folds both spellings to it; one spelling per key, signature and address (#384); `decode_address` raises only `ValueError` |
| p2p frames and envelopes | `p2p/wire.py`, `p2p/inventory.py` | `read_frame_bytes` and `read_frame` raise only `WireError`; an accepted frame is exactly the frame `write_frame_bytes` would write; inventory and reconcile envelopes raise only `WireError` / `InventoryError` |
| wire record parsers | `p2p/wire.py` | feed head, multiproof, knit, attestation, equivocation report and vote-slashing parsers raise only `WireError` and re-dump to an equal object |
| attestations | `fabric/attest.py` | `verify_record` / `check_record` never raise; edited attestation bytes verify only if the signed content is unchanged |
| checkpoint votes, vote-slashing, double debit | `fabric/equivocation.py`, `fabric/checkpoint.py` | the record readers never raise; `verify_vote_slashing` accepts only the signed content of genuine evidence; a signed but malformed vote is refused with `CheckpointError` |
| state snapshots (#460) | `fabric/state_snapshot.py`, `fabric/finality_proof.py` | `verify_offer`, `verify_link`, `check_manifest` and `verify_chunk` never raise and refuse any junk shape; `Snapshot.from_record` raises only `SnapshotError`; an edited offer is accepted only if it names the same state, an edited chunk only if it is the original (`tests/fuzz/test_fuzz_snapshot.py`) |
| QASM angles and gates | `quantum/simulator.py` | `_angle` never raises and is always a finite float; `simulate_counts` raises only `ValueError`, refuses a bad or excessive `shots` before doing any work, and is deterministic |
| reconcile messages | `p2p/reconcile.py` | the responder raises only `WireError` / `ReconcileError`, replies with at most `FANOUT` well-formed frames, and two honest peers converge on their exact difference; `split_range` stays encodable |

Every property is a `check_*` function in `tests/fuzz/fuzzsupport.py`. It takes plain bytes,
text or Python values, so another engine (a coverage-guided one such as Atheris) can call the
same functions.

## Running it

```
python -m pytest tests/fuzz                        # bounded, deterministic: the `ci` profile
KNITWEB_FUZZ_PROFILE=nightly python -m pytest tests/fuzz   # randomised, 10000 examples a property
KNITWEB_FUZZ_PROFILE=nightly KNITWEB_FUZZ_EXAMPLES=500 python -m pytest tests/fuzz
```

* `ci` (default) is derandomised: the same commit always runs the same examples, so a red run
  is a finding and not a flake. It runs in the `test` job (`pytest -m fuzz`, about 25 s).
* `nightly` is randomised and keeps Hypothesis's example database in `.hypothesis/examples`
  (cached between runs by `.github/workflows/fuzz-nightly.yml`), so a failing input is replayed
  first on the next run. The nightly job is not a required check.
* There is no wall-clock deadline (a slow runner must not fail a correct case). The no-hang
  property is an explicit cap per call, `KNITWEB_FUZZ_TIME_CAP` seconds (default 5), checked by
  `fuzzsupport.time_cap`, on inputs whose size the strategies bound.

## The regression corpus

`tests/fuzz/corpus/<target>/<name>.hex` holds every input that ever broke a decoder or a
verifier. `tests/fuzz/test_corpus.py` replays each of them on every run, through the same
property that found it (`fuzzsupport.CHECKS` maps the directory name to the check).

When a run finds a failure:

1. Take the input from the failing example (Hypothesis prints it; the nightly job uploads
   `.hypothesis/examples`).
2. Fix the code minimally, and add the input as `corpus/<target>/<short-name>.hex`: the hex of
   the bytes (whitespace ignored), preceded by `#` comment lines saying what it once broke.
   `canonical`, `wire-frame`, `wire-stream`, `wire-record`, `reconcile` and `vote-slashing`
   seeds are the raw bytes under test; `address`, `angle` and `qasm` seeds are the UTF-8 text;
   `encode` and `verify-record` seeds are a text with a lone surrogate (`surrogatepass`).
3. Add a one-line assertion to `tests/fuzz/test_regressions.py` when the expected behaviour is
   worth stating in words.

## Not covered

* ECDSA signature malleability: `(r, s)` and `(r, n - s)` both verify. `crypto.sign` and
  `Signer.sign` now produce the low-s form, `crypto.canonical_signature` folds either spelling
  to it, and the suite checks both (`check_signature_twin`). `verify` still accepts the high
  form: refusing it would invalidate the signatures already made (about half of those from the
  earlier signer, one of the four stored in the repository, see `tools/signature_s_share.py`),
  so that is a protocol decision. A byte-level mutation cannot reach the twin; the suite builds
  it from the scalars.
* Resource caps: `simulate_counts` refuses more than `MAX_SHOTS` shots (a parameter, default
  one million) but takes the QASM text length as given.
* Engine: only Hypothesis is used. Atheris has a CPython 3.12 Linux wheel, but the properties
  do not need coverage guidance yet; the `check_*` functions take plain bytes or text, so an
  Atheris harness can call them later.
