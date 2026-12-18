#!/usr/bin/env python3
"""Run every p2p-strength demo scenario (part of #400) and print what each one measured.

    python -m demos.p2p_strength.run_all                 # full scale, writes the committed
                                                           #   transcripts in transcripts/
    python -m demos.p2p_strength.run_all --scale ci       # small N, few epochs (for CI)
    python -m demos.p2p_strength.run_all --out /tmp/x     # write transcripts elsewhere instead
                                                           #   of overwriting the committed ones
    python -m demos.p2p_strength.run_all --only finality_partition,pay_per_query

See ``README.md`` for what each scenario shows. Every number printed by a scenario is measured
in that run (timing, a reasonable order of ports, and similar incidentals aside); nothing here
is pasted from an earlier run. This only drives the existing devnet harness (``tools/devnet``)
and knitweb library code as a local, multi-process/multi-asyncio-task simulation: no network
exposure, no deployment, nothing public beyond the repository itself.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from . import common
from . import scenario_coop_verification as coop
from . import scenario_fast_sync_rejoin as fast_sync
from . import scenario_finality_partition as finality
from . import scenario_light_client_proof as light_client
from . import scenario_pay_per_query as pay_per_query

SCENARIOS = {
    "finality_partition": finality.run,
    "coop_verification": coop.run,
    "fast_sync_rejoin": fast_sync.run,
    "light_client_proof": light_client.run,
    "pay_per_query": pay_per_query.run,
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full",
                    help="full: the numbers in the committed transcripts; ci: small N, "
                         "few epochs, fast enough for a CI job")
    ap.add_argument("--out", default=None,
                    help="write transcripts and summaries here instead of transcripts/ "
                         "(use this in CI so a run never overwrites the committed ones)")
    ap.add_argument("--only", default=None,
                    help="comma-separated subset of scenario names to run")
    args = ap.parse_args(argv)
    out_dir = Path(args.out) if args.out else None
    names = args.only.split(",") if args.only else list(SCENARIOS)
    unknown = set(names) - set(SCENARIOS)
    if unknown:
        ap.error(f"unknown scenario(s) {sorted(unknown)}; choose from {sorted(SCENARIOS)}")

    print(f"p2p strength demo suite: {len(names)} scenario(s), scale={args.scale}")
    print("local devnet harness only; no network exposure, no deployment, nothing public")
    print()
    results, failures = {}, []
    for name in names:
        print(f"=== {name} ===")
        started = time.monotonic()
        try:
            summary = common.run_and_record(name, SCENARIOS[name], args.scale, out_dir)
        except Exception as exc:  # report, then keep going so one scenario never hides the rest
            print(f"FAILED: {type(exc).__name__}: {exc}")
            failures.append(name)
            continue
        finally:
            print(f"({name}: {time.monotonic() - started:.1f} s)")
            print()
        results[name] = summary

    print("=== summary ===")
    for name in names:
        if name in results:
            print(f"  {name}: ok")
        else:
            print(f"  {name}: FAILED")
    if failures:
        print(f"\n{len(failures)} of {len(names)} scenario(s) failed: {failures}")
        return 1
    print(f"\nall {len(names)} scenario(s) ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
