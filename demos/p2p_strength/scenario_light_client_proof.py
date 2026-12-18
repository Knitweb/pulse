"""Scenario 4 (demos/p2p_strength, part of #400): a light client verifies a claim it never
synced.

A real devnet node runs a real finality gadget whose checkpoints commit to a real
``StateTree`` (``knitweb.fabric.finality_proof``, #453/#455) over one demo record, instead of
the bare marker ``pulse node`` uses by default (opt-in, ``proof_items`` on the devnet config;
see ``docs/LIGHT_CLIENT.md``, "Limits": the daemon does not wire this up itself yet). A
separate Node.js process -- ``light_client_verify.mjs``, using the project's own
``web/lightnode.js`` browser code, not the Python implementation -- asks that node's control
port directly for a finality proof of the record, and verifies the proof completely on its
own: the quorum link, the witness-set id it is pinned to, and the Merkle path, with real
secp256k1 signatures from the devnet's own witness keys. It also asks for the same proof over
a tampered item and shows ``web/lightnode.js`` refuse it.
"""

from __future__ import annotations

import json
import subprocess

from . import common  # noqa: F401
from knitweb.fabric.finality_proof import set_id
from tools.devnet import Devnet, DevnetConfig

NODES = {"full": 4, "ci": 4}
NETWORK = 1  # MAINNET; every devnet wallet and gadget uses it (knitweb.ledger.knit.MAINNET)
ITEM = {"kind": "demo-record", "note": "p2p strength demo: a light client's claim"}
MJS = common.HERE / "light_client_verify.mjs"


def run(scale: str = "full") -> dict:
    nodes = NODES.get(scale, 4)
    print("-- scenario 4: a light client verifies a claim it never synced --")
    cfg = DevnetConfig(nodes=nodes, relays=0, checkpoints=True, epoch_ms=350, autosave_s=0.5,
                       proof_items=(ITEM,))
    print(f"starting a {nodes}-node devnet; every checkpoint commits to a real state tree "
          f"holding one demo record")
    with Devnet(cfg) as d:
        names = d.names
        d.wait_until(lambda: all(d.node(n)["checkpoints"]["finalised"] >= 2 for n in names),
                     timeout=60, what="finality on every node")
        epoch = min(d.node(n)["checkpoints"]["finalised"] for n in names)
        server = names[0]
        port = d.state["nodes"][server]["ports"]["control"]
        witnesses = sorted(d.pub(n) for n in names)
        quorum = cfg.quorum
        trusted_set = set_id(NETWORK, witnesses, quorum)
        print(f"epoch {epoch} is finalised on every node; asking node {server}'s control port "
              f"(127.0.0.1:{port}) for a finality proof of the demo record")
        print(f"the client pins the witness-set id {trusted_set[:24]}... "
              f"({len(witnesses)} witnesses, quorum {quorum}) out of band, as the docs require")

        proc = subprocess.run(
            ["node", str(MJS), str(port), str(epoch), json.dumps(ITEM), trusted_set,
             str(NETWORK)],
            capture_output=True, text=True, timeout=30)
        for line in proc.stdout.splitlines():
            if not line.startswith("SUMMARY_JSON:"):
                print(line)
        if proc.returncode != 0:
            print(proc.stderr)
            raise RuntimeError(f"light_client_verify.mjs failed with {proc.returncode}")
        summary_line = next(line for line in proc.stdout.splitlines()
                            if line.startswith("SUMMARY_JSON:"))
        result = json.loads(summary_line[len("SUMMARY_JSON:"):])
        assert result["ok"] and result["epoch"] == epoch
        assert result["tampered_reason"] != "ok"

    return {
        "nodes": nodes, "witnesses": len(witnesses), "quorum": quorum, "epoch": epoch,
        "proof_bytes": result["proof_bytes"], "ask_ms": result["ask_ms"],
        "verify_ms": result["verify_ms"], "votes_checked": result["votes"],
        "tampered_item_refused_as": result["tampered_reason"],
    }


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", choices=["full", "ci"], default="full")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    summary = common.run_and_record("light_client_proof", run, args.scale, args.out)
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
