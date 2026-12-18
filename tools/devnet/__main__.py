"""``python -m tools.devnet up|down|status`` (run from the repository root)."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .config import DevnetConfig
from .harness import POINTER, Devnet, DevnetError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.devnet",
                                     description="local pulse devnet (docs/DEVNET.md)")
    parser.add_argument("command", choices=("up", "down", "status", "record"))
    parser.add_argument("--config", help="devnet TOML (default tools/devnet/devnet.toml)")
    parser.add_argument("--dir", help="devnet data dir (default: new temp dir for up, "
                                      "the last devnet for down/status/record)")
    parser.add_argument("--nodes", type=int, help="override the number of nodes")
    parser.add_argument("--json", action="store_true", help="print status as JSON")
    parser.add_argument("--events", help="record: output JSONL path "
                                         "(default <dir>/events.jsonl, docs/EXPLORER.md)")
    parser.add_argument("--seconds", type=float, default=10.0,
                        help="record: how long to poll (default 10)")
    parser.add_argument("--interval", type=float, default=0.3,
                        help="record: poll interval in seconds (default 0.3)")
    args = parser.parse_args(argv)
    try:
        if args.command == "up":
            devnet = Devnet(DevnetConfig.load(args.config, nodes=args.nodes), args.dir)
            devnet.up()
            POINTER.write_text(str(devnet.base))
            print(f"devnet up: {devnet.base}")
        else:
            devnet = Devnet.attach(args.dir)
            if args.command == "down":
                devnet.down()
                print(f"devnet down: {devnet.base}")
                return 0
            if args.command == "record":
                from .events import EventRecorder

                path = args.events or str(Path(devnet.base) / "events.jsonl")
                recorder = EventRecorder(
                    devnet, path, pub_names={devnet.pub(n): n for n in devnet.names})
                recorder.meta(checkpoints=devnet.config.checkpoints, coop=devnet.config.coop,
                             epoch_ms=devnet.config.epoch_ms,
                             snapshot_every=devnet.config.snapshot_every)
                deadline = time.monotonic() + args.seconds
                while True:
                    recorder.poll()
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(args.interval)
                recorder.close()
                print(f"devnet events: {path}")
                return 0
    except (DevnetError, OSError, ValueError) as exc:
        raise SystemExit(f"devnet: {exc}") from None
    status = devnet.status()
    if args.json:
        print(json.dumps(status, indent=1))
        return 0
    for name, node in status["nodes"].items():
        if not node["alive"]:
            print(f"{name:4} down")
            continue
        print(f"{name:4} pid {node['pid']:<7} account :{node['account']:<5} "
              f"fabric :{node['fabric']:<5} cids {node.get('cids', '?'):<4} "
              f"root {node.get('state_root', '?')} balance {node.get('balance', '?')} "
              f"pending {node.get('pending', '?')} escrowed {node.get('escrowed', '?')}")
    proxy = status["proxy"] or {}
    print(f"proxy rules {proxy.get('rules')} counters {proxy.get('counters')}")
    for relay in status["relays"]:
        print(f"relay {relay['url']} {'up' if relay['alive'] else 'down'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
