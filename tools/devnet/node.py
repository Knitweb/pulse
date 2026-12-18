"""One devnet node process: the ``pulse node`` daemon plus its fabric and a control port.

* **Daemon** - :func:`knitweb.app.cli.run_node`, the code path of ``pulse node``, with
  the same :class:`~knitweb.app.cli.NodeConfig` (witnesses, quorum, delegation,
  relays) and the same wallet and escrow files, so a crash and restart exercise the
  real persistence.
* **Fabric** - the daemon does not gossip records yet, so each node also runs a
  :class:`~knitweb.fabric.node.FabricNode` under the wallet key, with every other node
  as a peer *through the chaos proxy*, and the Erlay reconcile loop on. Its CID set is
  what the convergence invariant compares. It is in memory only: a restarted node
  re-learns it from its peers.
  With ``coop`` on, the fabric has a :class:`~knitweb.fabric.coop.CoopVerifier` over the
  wallet keys of all devnet nodes: it checks the signatures of its share of records only,
  and exchanges beacon shares, batches and evidence with its peers every ``coop_epoch_s``.
  The first ``coop_committee`` keys (sorted) make the beacon (#440).
* **Control** - JSON lines on 127.0.0.1 for the harness: ``status``, ``weave``,
  ``pay``, ``job`` and ``skew``. Devnet only; it is not part of the node API.
  The modules listed under ``plugins`` in the config are imported first and can add
  status sections (:mod:`tools.devnet.providers`).

Clock skew uses the one clock seam on this path, ``BaseNode._id_proof_now`` (the
coarse clock of piggybacked identity proofs), on both the daemon and the fabric. The
freshness window it is compared against is not touched here.

Run: ``python -m tools.devnet.node --spec <data dir>/spec.json`` (the harness does).
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import signal
import time

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import canonical, crypto
from knitweb.fabric.coop import CoopVerifier
from knitweb.fabric.node import FabricNode
from knitweb.ledger.node import AccountNode
from knitweb.p2p.owner import delegation_record, did_key, profile_record
from knitweb.p2p.transport import PeerAddress, TcpTransport
from knitweb.p2p.wire import knit_to_record, read_frame_bytes
from knitweb.pouw.job import SynapticCompileJob, WorkProof
from knitweb.token.mint import NATIVE

from tools.devnet.providers import STATUS_PROVIDERS

FAR_MS = 2**53  # delegation expiry of devnet owners


class DevnetNode:
    def __init__(self, spec: dict) -> None:
        self.spec = spec
        self.skew_s = int(spec.get("skew_s", 0))
        self.p2p = None  # the daemon's AsyncioP2PNode, set by run_node's on_start
        wallet = store.load_node(spec["wallet"])
        deadline = int(spec.get("dial_timeout_s", 2))
        coop = (CoopVerifier(wallet.priv, spec["coop_keys"],
                             committee=spec.get("coop_committee") or None)
                if spec.get("coop") else None)
        self.fabric = FabricNode(priv=wallet.priv, coop=coop, transport=TcpTransport(
            port=spec["ports"]["fabric"], connect_timeout_s=deadline, request_timeout_s=deadline,
        ))
        for name, ports in sorted(spec["peers"].items()):
            self.fabric.add_peer(name, PeerAddress("127.0.0.1", ports["fabric"]))

    # -- clock seam ------------------------------------------------------------

    def _now(self) -> int:
        return int(time.time()) + self.skew_s

    def _install_clock(self, node) -> None:
        node._id_proof_now = self._now  # instance override of the BaseNode seam

    # -- lifecycle ---------------------------------------------------------------

    async def run(self) -> None:
        spec = self.spec
        config = NodeConfig(
            witnesses=tuple(spec["witnesses"]),
            witness_quorum=spec.get("witness_quorum") or None,
            attestations_required=spec["attestations_required"],
            delegation=spec["delegation"],
            relays=tuple(spec["relays"]),
            **self._checkpoint_config(),
        )
        ready, stop = asyncio.Event(), asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)

        def on_start(p2p) -> None:
            self.p2p = p2p
            self._install_clock(p2p)

        # Opt-in (``proof_items``, unset by default): every epoch's checkpoint commits to a
        # real StateTree instead of the bare marker, so a light client can ask this node for a
        # finality proof of one of those items (docs/LIGHT_CLIENT.md, "proof" control op below).
        checkpoint_state = self._state_tree_cid if spec.get("proof_items") is not None else None
        daemon = asyncio.create_task(cli.run_node(
            spec["wallet"], ("127.0.0.1", spec["ports"]["account"]), ready=ready, stop=stop,
            autosave_poll_s=spec["autosave_s"], config=config, on_start=on_start,
            witness_genesis=spec.get("witness_genesis") or None,
            checkpoint_state=checkpoint_state,
        ))
        await asyncio.wait({daemon, asyncio.ensure_future(ready.wait())},
                           return_when=asyncio.FIRST_COMPLETED)
        if daemon.done():
            daemon.result()  # raise the start error
        self._install_clock(self.fabric)
        await self.fabric.start()
        self.fabric.start_reconcile(interval=spec["reconcile_s"])
        if spec.get("anti_entropy"):
            self.fabric.start_anti_entropy(interval=spec["reconcile_s"])
        if self.fabric.coop is not None:
            self.fabric.start_coop(interval=spec["coop_epoch_s"])
        control = await asyncio.start_server(self._control, "127.0.0.1",
                                             spec["ports"]["control"])
        print(f"devnet node {spec['name']} ready (pid {os.getpid()})", flush=True)
        try:
            await stop.wait()
        finally:
            control.close()
            await self.fabric.stop()
            await daemon

    def _checkpoint_config(self) -> dict:
        """With ``checkpoints``: the finality gadget, voting with the peers through the proxy."""
        spec = self.spec
        if not spec.get("checkpoints"):
            return {}
        return {"checkpoints": True, "epoch_ms": spec["epoch_ms"],
                "snapshot_every": spec.get("snapshot_every", 0),
                "checkpoint_genesis_ms": spec["genesis_ms"],
                "checkpoint_peers": tuple(f"127.0.0.1:{ports['account']}"
                                          for _, ports in sorted(spec["peers"].items()))}

    # -- control -----------------------------------------------------------------

    async def _control(self, reader, writer) -> None:
        try:
            while line := await reader.readline():
                request = json.loads(line)
                try:
                    reply = {"ok": True, **await self._handle(request)}
                except Exception as exc:  # report, never crash the node
                    reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                writer.write((json.dumps(reply) + "\n").encode())
                await writer.drain()
        except (OSError, ValueError):
            pass
        finally:
            writer.close()

    async def _handle(self, request: dict) -> dict:
        op = request.get("op")
        if op == "status":
            return self.status()
        if op == "weave":
            return {"cid": await self.fabric.weave(request["record"])}
        if op == "pay":
            peer = PeerAddress("127.0.0.1", int(request["port"]))
            knit = await self.p2p.send_knit(peer, request["to"], "PLS", int(request["amount"]),
                                            int(request.get("timestamp", time.time())))
            return {"knit": knit_to_record(knit), "id": knit.id}
        if op == "job":
            return self._job(request)
        if op == "skew":
            self.skew_s = int(request["seconds"])
            return {"skew_s": self.skew_s}
        if op == "proof":
            return self._export_proof(int(request["epoch"]), request["item"])
        raise ValueError(f"unknown op {op!r}")

    # -- light-client finality proofs (``proof_items``, docs/LIGHT_CLIENT.md) ----------------

    def _state_tree(self, epoch: int):
        """The ``StateTree`` every witness computes for ``epoch``: a pure function of the
        fixed ``proof_items`` in the spec (same on every node) and the epoch number alone, so
        no gossip is needed for witnesses to agree on a checkpoint's state."""
        from knitweb.fabric.finality_proof import StateTree

        items = list(self.spec.get("proof_items") or []) + [{"kind": "demo-epoch", "epoch": epoch}]
        return StateTree(items)

    def _state_tree_cid(self, epoch: int) -> str:
        return self._state_tree(epoch).cid

    def _export_proof(self, epoch: int, item: dict) -> dict:
        """A finality proof of ``item`` under this node's own finalised checkpoint of ``epoch``
        (``knitweb.fabric.finality_proof.export_proof``, the real library export)."""
        from knitweb.fabric.finality_proof import ProofError, export_proof

        gadget = self.p2p.gadget
        if gadget is None:
            raise ValueError("this node has no finality gadget (checkpoints are off)")
        cp = next((c for c in gadget.checkpoints.values()
                  if c.epoch == epoch and c.cid in gadget.finalised), None)
        if cp is None:
            raise ValueError(f"epoch {epoch} is not a finalised checkpoint on this node yet")
        try:
            proof = export_proof(gadget, cp, self._state_tree(epoch), item)
        except ProofError as exc:
            raise ValueError(str(exc)) from exc
        return {"proof": proof}

    def _job(self, request: dict) -> dict:
        """Record a finished job in the daemon's treasury (``cli.complete_job``)."""
        job = SynapticCompileJob(asset=request["asset"], originator_pub=request["originator_pub"])
        proof = WorkProof(bytecode=bytes.fromhex(request["bytecode"]),
                          signature=request["signature"], digest=request["digest"])
        escrow = int(request["escrow"])
        consumer = AccountNode(genesis_balances={NATIVE: escrow}, network=self.p2p.account.network)
        owner_priv, _ = crypto.generate_keypair()
        delegation = delegation_record(owner_priv, consumer.pub, not_before=0, expires=FAR_MS)
        profile = profile_record(consumer.priv, delegation, created_at=1)
        issuance = cli.complete_job(self.p2p, consumer, job, proof, escrow=escrow,
                                    timestamp=int(request.get("timestamp", time.time())),
                                    consumer_owner=(profile, delegation))
        return {"cid": issuance.cid, "amount": issuance.amount, "record": issuance.to_record(),
                "settlement": consumer.braid.head.knit}

    def status(self) -> dict:
        p2p, fabric = self.p2p, self.fabric
        account = p2p.account
        fibers = account.braid.fibers
        changes = {}  # knit or issuance CID -> PLS delta of the fiber it caused
        for before, after in zip(fibers, fibers[1:]):
            changes[after.knit] = after.balance("PLS") - before.balance("PLS")
        bad_frames = []
        for cid, frame in fabric._frames.items():
            if canonical.cid(read_frame_bytes(frame).get("record")) != cid:
                bad_frames.append(cid)
        treasury = p2p.treasury
        relay = None
        try:
            relay = p2p.dialer.transport_for(PeerAddress(transport="relay")).local_address().uri()
        except Exception:
            pass
        out = {
            "name": self.spec["name"],
            "pid": os.getpid(),
            "pub": account.pub,
            "did": did_key(account.pub),
            "skew_s": self.skew_s,
            "relay": relay,
            "account": {
                "balance": account.balance("PLS"),
                "nonce": account.nonce,
                "pending": {k: knit.amount for k, knit in account.pending.items()},
                "changes": changes,
            },
            "escrow": {
                "total_minted": treasury.total_minted,
                "total_pending": treasury.total_pending,
                "escrowed": {cid: i.amount for cid, i in treasury.pending_rewards.items()},
            },
            "fabric": {
                "cids": sorted(fabric._frames),   # served records (parked ones are not)
                "state_root": fabric.state_root,
                "bad_frames": bad_frames,
                "metrics": fabric.metrics.snapshot(),
                "parked": len(fabric._parked),
            },
            # ECDSA verifications of this process (each node is one process): cache misses.
            "ecdsa": crypto.verify_cache_info()["misses"],
            # ECDH multiplications (peer sessions, #443), the other public-key cost.
            "ecdh": crypto.ecdh_info()["count"],
            "coop": dict(fabric.coop.stats) if fabric.coop is not None else None,
            "checkpoints": _checkpoints(p2p.gadget),
            "snapshots": _snapshots(p2p),
        }
        for name, provider in STATUS_PROVIDERS.items():
            out[name] = provider(self)
        return out


def _checkpoints(gadget) -> dict | None:
    """Finality of this node's gadget, and per witness key the highest checkpoint epoch that
    a link with its vote justified (``voted``)."""
    if gadget is None:
        return None
    voted: dict[str, int] = {}
    for (_, target), votes in gadget.link_votes.items():
        if target in gadget.justified:
            epoch = gadget.checkpoints[target].epoch
            for pub in votes:
                voted[pub] = max(voted.get(pub, 0), epoch)
    return {"finalised": gadget.last_finalised.epoch, "justified": gadget.last_justified.epoch,
            "voted": voted, "evidence": sorted(gadget.evidence)}


def _snapshots(p2p) -> dict | None:
    """The state snapshots of this node (``snapshot_every``): epochs it holds and may offer."""
    keeper = p2p.snapshots
    if keeper is None:
        return None
    return {"held": sorted(keeper.snapshots),
            "offered": [snap.epoch for snap, _ in keeper.offers(p2p.gadget)]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.devnet.node")
    parser.add_argument("--spec", required=True)
    args = parser.parse_args(argv)
    with open(args.spec, encoding="utf-8") as fh:
        spec = json.load(fh)
    for module in spec.get("plugins", []):  # they register in tools.devnet.providers
        importlib.import_module(module)
    asyncio.run(DevnetNode(spec).run())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
