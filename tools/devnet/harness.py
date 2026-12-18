"""The devnet harness: start, observe, fault and stop a local multi-process devnet.

One :class:`Devnet` owns:

* ``nodes`` daemons (:mod:`tools.devnet.node`), each in its own process and data dir;
* one chaos proxy (:mod:`tools.devnet.proxy`) with a listener per directed node pair
  and service, which every node dials its peers through;
* ``relays`` local mailbox relays (:mod:`tools.devnet.relay`) every daemon listens on.

The harness itself plays the clients of the devnet: payer wallets, the witness set
(one witness key per node, held here because the daemon does not attest debits yet),
work attesters (each node's wallet key and owner delegation) and an adversary that
pushes forged records. It talks to nodes on their direct ports, never through the
proxy, so a fault never hides what the harness observes. What it sent and what the
nodes acknowledged is kept in :class:`Ledger`; :mod:`tools.devnet.invariants` checks
node state against it.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "src" / "knitweb").is_dir():  # pragma: no cover - layout guard
    raise RuntimeError("tools.devnet must run from a pulse checkout")
if str(ROOT / "src") not in sys.path:  # this checkout's knitweb, not an installed one
    sys.path.insert(0, str(ROOT / "src"))

from knitweb import store  # noqa: E402
from knitweb.app import cli  # noqa: E402
from knitweb.core import crypto  # noqa: E402
from knitweb.ledger.finality import DebitWitness  # noqa: E402
from knitweb.ledger.node import AccountNode  # noqa: E402
from knitweb.p2p import AsyncioP2PNode, PeerAddress  # noqa: E402
from knitweb.p2p.owner import delegation_record, profile_record  # noqa: E402
from knitweb.p2p.relay import RelayPool  # noqa: E402
from knitweb.p2p.transport import parse_peer_uri  # noqa: E402
from knitweb.p2p.wire import knit_from_record  # noqa: E402

from .config import DevnetConfig  # noqa: E402

SERVICES = ("account", "fabric")
FAR_MS = 2**53
POINTER = Path(tempfile.gettempdir()) / "pulse-devnet-current"


class DevnetError(RuntimeError):
    pass


def free_ports(n: int) -> list[int]:
    """``n`` distinct ports the OS just handed out (bound together, then released)."""
    socks = []
    try:
        for _ in range(n):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def control(port: int, request: dict, timeout: float = 10.0) -> dict:
    """One JSON-lines request to a node or proxy control port."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    if not data:
        raise DevnetError(f"no reply from control port {port}")
    return json.loads(data)


@dataclass
class Ledger:
    """What the harness did and what the devnet acknowledged, for the invariants."""

    woven: dict[str, str] = field(default_factory=dict)          # cid -> authoring node
    knits: dict[str, dict] = field(default_factory=dict)         # knit id -> record + payee
    attestations: dict[str, set] = field(default_factory=dict)   # knit id -> witness pubs sent
    issuances: dict[str, dict] = field(default_factory=dict)     # issuance cid -> {node, amount}
    settlements: set = field(default_factory=set)                # escrow settlement knit ids
    forged: dict[str, set] = field(default_factory=lambda: {"cids": set(), "knits": set()})
    history: dict[str, dict] = field(default_factory=dict)       # node -> last seen counters


class Devnet:
    """A local devnet. Use as a context manager, or ``up()`` / ``down()``."""

    def __init__(self, config: DevnetConfig | None = None, base_dir: str | Path | None = None):
        self.config = config or DevnetConfig()
        self.base = Path(base_dir) if base_dir else None
        self.state: dict = {}
        self.ledger = Ledger()
        self.witnesses: list[DebitWitness] = []
        self.payers: list[AccountNode] = []
        self._procs: dict[str, subprocess.Popen] = {}

    # -- lifecycle ---------------------------------------------------------------

    def __enter__(self) -> "Devnet":
        self.up()
        return self

    def __exit__(self, *exc) -> None:
        self.down()

    @property
    def names(self) -> list[str]:
        return self.config.names

    def up(self, timeout: float = 30.0) -> None:
        cfg = self.config
        self.base = self.base or Path(tempfile.mkdtemp(prefix="pulse-devnet-"))
        self.base.mkdir(parents=True, exist_ok=True)
        names = self.names
        links = [(s, d, svc) for s in names for d in names if s != d for svc in SERVICES]
        ports = iter(free_ports(3 * len(names) + len(links) + 1 + cfg.relays))
        node_ports = {n: {"account": next(ports), "fabric": next(ports), "control": next(ports)}
                      for n in names}
        link_ports = {link: next(ports) for link in links}
        proxy_control = next(ports)
        relay_ports = [next(ports) for _ in range(cfg.relays)]

        # Keys: payers and witnesses live in the harness (dev only), one witness and
        # one owner per node. The witnesses see the payers' genesis.
        self.payers = [AccountNode(genesis_balances={"PLS": cfg.genesis}) for _ in range(2)]
        genesis = {p.pub: {"PLS": cfg.genesis} for p in self.payers}
        self.witnesses = [DebitWitness(crypto.generate_keypair()[0], genesis=genesis)
                          for _ in names]
        nodes = {}
        for name in names:
            data = self.base / name
            data.mkdir(exist_ok=True)
            wallet = str(data / "wallet.cbor")
            account = cli.cmd_wallet_new(wallet)
            owner_priv, _ = crypto.generate_keypair()
            delegation = delegation_record(owner_priv, account.pub, not_before=0,
                                           expires=FAR_MS)
            (data / "delegation.json").write_text(json.dumps(delegation))
            nodes[name] = {"dir": str(data), "wallet": wallet, "pub": account.pub,
                           "ports": node_ports[name]}
        self.state = {
            "base": str(self.base),
            "config": cfg.to_dict(),
            "nodes": nodes,
            "relays": [{"port": p, "url": f"http://127.0.0.1:{p}"} for p in relay_ports],
            "proxy": {"control": proxy_control,
                      "links": [{"src": s, "dst": d, "svc": svc, "port": link_ports[(s, d, svc)],
                                 "target": node_ports[d][svc]} for (s, d, svc) in links]},
            "witnesses": [w.priv for w in self.witnesses],
            "payers": [[p.priv, p.pub] for p in self.payers],
            "pids": {},
            "genesis_ms": time.time_ns() // 1_000_000,   # checkpoint genesis, shared
        }
        for name in names:
            self._write_spec(name)
        proxy_spec = self.base / "proxy.json"
        proxy_spec.write_text(json.dumps(self.state["proxy"] | {"control_port": proxy_control}))
        for i, relay in enumerate(self.state["relays"]):
            self._spawn(f"relay{i + 1}", ["tools.devnet.relay", "--port", str(relay["port"])])
        self._spawn("proxy", ["tools.devnet.proxy", "--spec", str(proxy_spec)])
        for name in names:
            self._spawn(name, ["tools.devnet.node", "--spec", str(self.base / name / "spec.json")])
        self._save_state()
        try:
            self.wait_ready(timeout)
        except Exception:
            self.down()
            raise

    def _write_spec(self, name: str) -> None:
        node = self.state["nodes"][name]
        cfg = self.config
        peers = {}
        for link in self.state["proxy"]["links"]:
            if link["src"] == name:
                peers.setdefault(link["dst"], {})[link["svc"]] = link["port"]
        spec = {
            "name": name,
            "wallet": node["wallet"],
            "ports": node["ports"],
            "peers": peers,
            # With checkpoints the node wallet keys are the witnesses: they vote, so the
            # harness-held witness keys (and ``pay``/``attest``) are not used in that mode.
            "witnesses": (sorted(n["pub"] for n in self.state["nodes"].values())
                          if cfg.checkpoints else
                          [crypto.public_from_private(w) for w in self.state["witnesses"]]),
            "checkpoints": cfg.checkpoints,
            "epoch_ms": cfg.epoch_ms,
            "snapshot_every": cfg.snapshot_every,
            # With snapshots the witness views start from the payers' genesis, so the nodes
            # can attest the same debits and cut the same state (docs/FAST_SYNC.md).
            "witness_genesis": ({pub: cfg.genesis for _, pub in self.state["payers"]}
                                if cfg.snapshot_every else {}),
            "genesis_ms": self.state.get("genesis_ms", 0),
            "witness_quorum": cfg.witness_quorum,
            "attestations_required": cfg.attestations_required,
            "delegation": str(Path(node["dir"]) / "delegation.json"),
            "relays": [r["url"] for r in self.state["relays"]],
            "autosave_s": cfg.autosave_s,
            "reconcile_s": cfg.reconcile_s,
            "anti_entropy": cfg.anti_entropy,
            "coop": cfg.coop,
            "coop_epoch_s": cfg.coop_epoch_s,
            "coop_keys": sorted(n["pub"] for n in self.state["nodes"].values()),
            "coop_committee": sorted(n["pub"] for n in self.state["nodes"].values())[
                :cfg.coop_committee],
            "proof_items": list(cfg.proof_items) if cfg.proof_items is not None else None,
            "dial_timeout_s": cfg.dial_timeout_s,
            "skew_s": node.get("skew_s", 0),
            "plugins": list(cfg.plugins),
        }
        Path(node["dir"], "spec.json").write_text(json.dumps(spec, indent=1))

    def _spawn(self, name: str, args: list[str]) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PULSE_")}
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT)])
        env["PYTHONUNBUFFERED"] = "1"
        log = open(self.base / f"{name}.log", "ab")
        proc = subprocess.Popen([sys.executable, "-m", *args], cwd=ROOT, env=env, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True)
        log.close()
        self._procs[name] = proc
        self.state["pids"][name] = proc.pid

    def _save_state(self) -> None:
        path = self.base / "state.json"
        path.write_text(json.dumps(self.state, indent=1))
        path.chmod(0o600)  # holds dev-only private keys

    def wait_ready(self, timeout: float = 30.0, names: list[str] | None = None) -> None:
        deadline = time.monotonic() + timeout
        relays = {f"relay{i + 1}": r["port"] for i, r in enumerate(self.state["relays"])}
        pending = set(names or [*self.names, "proxy", *relays])
        while pending:
            for name in list(pending):
                proc = self._procs.get(name)
                if proc is not None and proc.poll() is not None:
                    raise DevnetError(f"{name} exited with {proc.returncode}; see "
                                      f"{self.base / (name + '.log')}")
                try:
                    if name == "proxy":
                        control(self.state["proxy"]["control"], {"op": "status"}, timeout=1)
                    elif name in relays:
                        if not _listening(relays[name]):
                            continue
                    else:
                        self.node(name)
                    pending.discard(name)
                except (OSError, DevnetError, ValueError):
                    pass
            if pending and time.monotonic() > deadline:
                raise DevnetError(f"not ready after {timeout}s: {sorted(pending)}")
            if pending:
                time.sleep(0.1)

    @classmethod
    def attach(cls, base_dir: str | Path | None = None) -> "Devnet":
        """The devnet whose state lives in ``base_dir`` (default: the last one ``up``)."""
        if base_dir is None:
            if not POINTER.exists():
                raise DevnetError("no devnet is up (no --dir and no current devnet)")
            base_dir = POINTER.read_text().strip()
        state = json.loads((Path(base_dir) / "state.json").read_text())
        net = cls(DevnetConfig(**state["config"]), base_dir)
        net.state = state
        # Payers and witnesses restart from genesis: an attached harness does not know
        # what an earlier one spent, so use it to observe and fault, not to pay again.
        genesis = net.config.genesis
        net.payers = [AccountNode(priv, pub, genesis_balances={"PLS": genesis})
                      for priv, pub in state["payers"]]
        net.witnesses = [DebitWitness(w, genesis={p.pub: {"PLS": genesis} for p in net.payers})
                         for w in state["witnesses"]]
        return net

    def down(self) -> None:
        """Stop every process of the devnet (SIGTERM, then SIGKILL)."""
        pids = dict(self.state.get("pids", {}))
        for pid in pids.values():
            _signal(pid, signal.SIGTERM)
        deadline = time.monotonic() + 5
        for name, pid in pids.items():
            while _alive(pid, self._procs.get(name)) and time.monotonic() < deadline:
                time.sleep(0.05)
            if _alive(pid, self._procs.get(name)):
                _signal(pid, signal.SIGKILL)
        for proc in self._procs.values():
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self.state["pids"] = {}
        if self.base and (self.base / "state.json").exists():
            self._save_state()
        if POINTER.exists() and self.base and POINTER.read_text().strip() == str(self.base):
            POINTER.unlink()

    # -- observation -------------------------------------------------------------

    def node(self, name: str) -> dict:
        reply = control(self.state["nodes"][name]["ports"]["control"], {"op": "status"})
        if not reply.get("ok"):
            raise DevnetError(f"{name}: {reply.get('error')}")
        return reply

    def alive(self, name: str) -> bool:
        pid = self.state["pids"].get(name)
        return pid is not None and _alive(pid, self._procs.get(name))

    def live_names(self) -> list[str]:
        return [n for n in self.names if self.alive(n)]

    def snapshot(self) -> dict[str, dict]:
        """The status of every live node."""
        return {name: self.node(name) for name in self.live_names()}

    def status(self) -> dict:
        nodes = {}
        for name in self.names:
            entry = {"pid": self.state["pids"].get(name), "alive": self.alive(name),
                     **{k: v for k, v in self.state["nodes"][name]["ports"].items()}}
            if entry["alive"]:
                try:
                    st = self.node(name)
                    entry.update(cids=len(st["fabric"]["cids"]),
                                 state_root=st["fabric"]["state_root"][:16],
                                 balance=st["account"]["balance"],
                                 pending=sum(st["account"]["pending"].values()),
                                 escrowed=st["escrow"]["total_pending"], skew_s=st["skew_s"])
                except (OSError, DevnetError) as exc:
                    entry["error"] = str(exc)
            nodes[name] = entry
        proxy = None
        if self.alive("proxy"):
            try:
                proxy = control(self.state["proxy"]["control"], {"op": "status"})
            except OSError as exc:
                proxy = {"error": str(exc)}
        relays = [{"url": r["url"], "alive": self.alive(f"relay{i + 1}")}
                  for i, r in enumerate(self.state["relays"])]
        return {"base": self.state["base"], "nodes": nodes, "proxy": proxy, "relays": relays}

    def wait_until(self, predicate, timeout: float = 20.0, what: str = "condition"):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                last = predicate()
            except (OSError, DevnetError):
                last = None
            if last:
                return last
            time.sleep(0.2)
        raise DevnetError(f"timed out after {timeout}s waiting for {what}")

    def cid_sets(self, names: list[str] | None = None) -> dict[str, frozenset]:
        return {n: frozenset(self.node(n)["fabric"]["cids"]) for n in names or self.live_names()}

    def converged(self, names: list[str] | None = None) -> bool:
        sets = set(self.cid_sets(names).values())
        return len(sets) == 1

    def settle(self, names: list[str] | None = None, timeout: float = 30.0) -> None:
        """Wait until the fabric CID sets of ``names`` (default: live nodes) are identical."""
        self.wait_until(lambda: self.converged(names), timeout, f"convergence of {names or 'all'}")

    def saved(self) -> None:
        """Wait out one daemon autosave period, so acknowledged state is on disk."""
        time.sleep(self.config.autosave_s + 0.5)

    # -- chaos -------------------------------------------------------------------

    def _proxy(self, **rules) -> dict:
        reply = control(self.state["proxy"]["control"], {"op": "rules", **rules})
        if not reply.get("ok"):
            raise DevnetError(reply.get("error"))
        return reply

    def partition(self, *groups: list[str], mode: str = "refuse") -> None:
        """Split the nodes into ``groups``; unlisted nodes form one more group.

        ``mode="refuse"`` closes cross-group dials at once; ``"blackhole"`` holds them
        silently until :meth:`heal`, like a link that stops answering.
        """
        listed = {n for g in groups for n in g}
        rest = [n for n in self.names if n not in listed]
        self._proxy(groups=[list(g) for g in groups] + ([rest] if rest else []), mode=mode)

    def heal(self) -> None:
        self._proxy(groups=None)

    def degrade(self, latency_ms: int = 0, jitter_ms: int = 0, drop: float = 0.0,
                drop_reply: float = 0.0, seed: int | None = None) -> None:
        """Latency and message loss on every proxied link (all zero: a clean link)."""
        rules = dict(latency_ms=latency_ms, jitter_ms=jitter_ms, drop=drop, drop_reply=drop_reply)
        if seed is not None:
            rules["seed"] = seed
        self._proxy(**rules)

    def crash(self, name: str) -> None:
        """SIGKILL a node or relay: no final save, no clean shutdown."""
        pid = self.state["pids"].get(name)
        if pid is None:
            raise DevnetError(f"{name} is not running")
        _signal(pid, signal.SIGKILL)
        proc = self._procs.get(name)
        if proc is not None:
            proc.wait(timeout=5)
        self.state["pids"].pop(name, None)
        self._save_state()

    def restart(self, name: str, timeout: float = 30.0) -> None:
        """Start a crashed node (same ports, same data dir) or relay again."""
        if self.alive(name):
            raise DevnetError(f"{name} is still running")
        if name.startswith("relay"):
            port = self.state["relays"][int(name[5:]) - 1]["port"]
            self._spawn(name, ["tools.devnet.relay", "--port", str(port)])
            self._save_state()
            self.wait_ready(timeout, names=[name])
            return
        self._write_spec(name)
        self._spawn(name, ["tools.devnet.node", "--spec",
                           str(Path(self.state["nodes"][name]["dir"]) / "spec.json")])
        self._save_state()
        self.wait_ready(timeout, names=[name])

    def skew(self, name: str, seconds: int) -> None:
        """Shift ``name``'s proof clock by ``seconds`` (kept across a restart)."""
        self.state["nodes"][name]["skew_s"] = seconds
        self._save_state()
        self._control(name, op="skew", seconds=seconds)

    # -- actions -----------------------------------------------------------------

    def _control(self, name: str, **request) -> dict:
        reply = control(self.state["nodes"][name]["ports"]["control"], request)
        if not reply.get("ok"):
            raise DevnetError(f"{name} {request.get('op')}: {reply.get('error')}")
        return reply

    def weave(self, name: str, record: dict) -> str:
        cid = self._control(name, op="weave", record=record)["cid"]
        self.ledger.woven[cid] = name
        return cid

    def address(self, name: str, svc: str = "account", via: str | None = None) -> PeerAddress:
        """``name``'s direct address, or the proxied one as seen from node ``via``."""
        if via is None:
            return PeerAddress("127.0.0.1", self.state["nodes"][name]["ports"][svc])
        for link in self.state["proxy"]["links"]:
            if (link["src"], link["dst"], link["svc"]) == (via, name, svc):
                return PeerAddress("127.0.0.1", link["port"])
        raise DevnetError(f"no link {via} -> {name}")

    def pub(self, name: str) -> str:
        return self.state["nodes"][name]["pub"]

    def _track(self, knit, to: str) -> str:
        from knitweb.p2p.wire import knit_to_record
        self.ledger.knits[knit.id] = {**knit_to_record(knit), "payee": to}
        return knit.id

    def pay(self, to: str, amount: int, *, payer: int = 0, relay: bool = False,
            timestamp: int = 1) -> str:
        """A harness payer sends ``amount`` PLS to node ``to``; returns the knit id.

        ``relay=True`` dials the daemon's ``relay://`` address through the local relays
        (with failover between them) instead of its TCP port.
        """
        account = self.payers[payer]

        async def go():
            if not relay:
                client = AsyncioP2PNode(account=account)
                return await client.send_knit(self.address(to), self.pub(to), "PLS", amount,
                                              timestamp)
            pool = RelayPool.from_urls([r["url"] for r in self.state["relays"]], fanout=1)
            try:
                client = AsyncioP2PNode(account=account, transport=pool)
                return await client.send_knit(parse_peer_uri(self.node(to)["relay"]),
                                              self.pub(to), "PLS", amount, timestamp)
            finally:
                await pool.close()

        return self._track(asyncio.run(go()), to)

    def double_spend(self, a: str, b: str, amount: int, *, payer: int = 1) -> tuple[str, str]:
        """One payer signs two knits for the same nonce, to node ``a`` and to node ``b``."""
        import copy

        account = self.payers[payer]
        twin = copy.deepcopy(account)  # same key, same nonce, same balance

        async def go():
            first = await AsyncioP2PNode(account=account).send_knit(
                self.address(a), self.pub(a), "PLS", amount, 1)
            second = await AsyncioP2PNode(account=twin).send_knit(
                self.address(b), self.pub(b), "PLS", amount, 2)
            return first, second

        first, second = asyncio.run(go())
        return self._track(first, a), self._track(second, b)

    def node_pay(self, src: str, to: str, amount: int, timestamp: int = 1) -> str:
        """Node ``src``'s daemon pays node ``to`` through the proxy; returns the knit id."""
        reply = self._control(src, op="pay", to=self.pub(to), amount=amount, timestamp=timestamp,
                              port=self.address(to, via=src).port)
        return self._track(knit_from_record(reply["knit"]), to)

    def attest(self, knit_id: str, witnesses: list[int] | None = None) -> list[str]:
        """Witnesses (default: all) attest the debit of ``knit_id`` and push it to its payee.

        A witness that refuses (it already attested another knit for that sender nonce,
        or the sender's balance in its view is too low) is skipped. Returns the acks.
        """
        entry = self.ledger.knits[knit_id]
        knit = knit_from_record({k: v for k, v in entry.items() if k != "payee"})
        sent = self.ledger.attestations.setdefault(knit_id, set())

        async def go():
            acks = []
            client = AsyncioP2PNode()
            for i in witnesses if witnesses is not None else range(len(self.witnesses)):
                w = self.witnesses[i]
                try:
                    att = w.attest_debit(knit)
                except ValueError:
                    continue
                sent.add(w.pub)
                try:
                    acks.append(await client.send_attestation(self.address(entry["payee"]), att))
                except Exception as exc:  # a refused or failed delivery is an outcome too
                    acks.append(f"error: {exc}")
            return acks

        return asyncio.run(go())

    def job(self, name: str, escrow: int = 10) -> dict:
        """Node ``name`` finishes a PoUW job for a consumer; its reward is escrowed there."""
        from knitweb.pouw.job import SynapticCompileJob, execute

        priv, pub = crypto.generate_keypair()
        job = SynapticCompileJob(
            asset={"origintrail_id": len(self.ledger.issuances) + 1, "originator": "devnet",
                   "linked_sources": [{"type": "IFRS_File", "url": "https://x.example/1"}]},
            originator_pub=pub,
        )
        proof = execute(job, priv)
        reply = self._control(name, op="job", asset=job.asset, originator_pub=pub,
                              bytecode=proof.bytecode.hex(), signature=proof.signature,
                              digest=proof.digest, escrow=escrow, timestamp=1)
        self.ledger.issuances[reply["cid"]] = {"node": name, "amount": reply["amount"]}
        self.ledger.settlements.add(reply["settlement"])
        return {"cid": reply["cid"], "amount": reply["amount"], "job": job, "proof": proof,
                "record": reply["record"], "node": name}

    def attest_work(self, issued: dict, attester: str, *, via_proxy: bool = True) -> str:
        """Node ``attester``'s key re-executes a job and pushes its work attestation."""
        from knitweb.token.mint import attest_useful_work

        node = self.state["nodes"][attester]
        account = store.load_node(node["wallet"])
        delegation = json.loads(Path(node["dir"], "delegation.json").read_text())
        issuance = _issuance(issued["record"])
        att = attest_useful_work(issued["job"], issued["proof"], issuance, account.priv)
        hub = issued["node"]
        target = self.address(hub, via=attester) if via_proxy else self.address(hub)

        async def go():
            client = AsyncioP2PNode(account=account)
            client.profile = profile_record(account.priv, delegation, created_at=1)
            client.delegation = delegation
            return await client.send_attestation(target, att)

        return asyncio.run(go())

    # -- adversary ---------------------------------------------------------------

    def inject_forgeries(self, name: str) -> dict:
        """Push forged records to ``name``; returns how the node answered each.

        * a fabric record whose signature is not over its bytes (tampered after signing);
        * an ``inv-announce`` of a CID followed by ``inv-data`` carrying another record;
        * a knit proposal and a knit finalize with a broken signature;
        * a witness attestation from a key outside the witness set and one with a bad sig.
        """
        from knitweb.core import canonical
        from knitweb.fabric.node import FabricNode
        from knitweb.ledger.finality import debit_record, DebitAttestation
        from knitweb.p2p.wire import attestation_to_record, knit_to_record

        fabric_addr = self.address(name, "fabric")
        account_addr = self.address(name)
        out = {}

        async def go():
            adversary = FabricNode()
            honest = {"kind": "devnet-forgery", "n": time.time_ns()}
            env = adversary._signed_record_msg(honest)
            tampered = dict(honest, n=honest["n"] + 1)  # the signature covers the old bytes
            self.ledger.forged["cids"].add(canonical.cid(tampered))
            out["bad-sig-record"] = await adversary._send(
                fabric_addr, {**env, "record": tampered})
            # Announce one CID, then serve a different (validly signed) record for it.
            ghost = canonical.cid({"kind": "devnet-ghost", "n": honest["n"]})
            self.ledger.forged["cids"].add(ghost)
            out["announce"] = await adversary._send(fabric_addr, {"kind": "inv-announce",
                                                                 "cids": [ghost]})
            other = {"kind": "devnet-substitute", "n": honest["n"]}
            out["substitute"] = await adversary._send(
                fabric_addr, {"kind": "inv-data",
                              "records": [adversary._signed_record_msg(other)]})
            out["substitute-cid"] = canonical.cid(other)

            payer = AccountNode(genesis_balances={"PLS": 100})
            knit = payer.propose(self.pub(name), "PLS", 7, 1)
            forged = knit_to_record(knit)
            forged["amount"] = 70  # signed for 7
            client = AsyncioP2PNode(account=payer)
            out["bad-sig-proposal"] = await client._roundtrip(
                account_addr, {"kind": "knit-proposal", "knit": forged})
            finalize = knit_to_record(knit)
            finalize["to_sig"] = finalize["from_sig"]  # not the payee's signature
            out["bad-sig-finalize"] = await client._roundtrip(
                account_addr, {"kind": "knit-finalize", "knit": finalize})
            self.ledger.forged["knits"].add(knit.id)

            # Attestations for a real pending knit, if the node holds one.
            pending = self.node(name)["account"]["pending"]
            if pending:
                knit_id = sorted(pending)[0]
                entry = self.ledger.knits.get(knit_id)
                if entry is not None:
                    real = knit_from_record({k: v for k, v in entry.items() if k != "payee"})
                    outsider = DebitWitness(crypto.generate_keypair()[0],
                                            genesis={real.from_pub: {"PLS": 10**9}})
                    att = outsider.attest_debit(real)
                    out["outsider-attestation"] = await client._roundtrip(
                        account_addr, {"kind": "attestation",
                                       "attestation": attestation_to_record(att)})
                    w = self.witnesses[0]
                    record = debit_record(real, w.address)
                    bad = DebitAttestation(record, w.pub, att.sig)  # another key's signature
                    out["bad-sig-attestation"] = await client._roundtrip(
                        account_addr, {"kind": "attestation",
                                       "attestation": attestation_to_record(bad)})
            await adversary.stop()

        asyncio.run(go())
        return out


def _issuance(record: dict):
    from knitweb.token.mint import Issuance

    return Issuance(worker=record["worker"], amount=record["amount"], escrow=record["escrow"],
                    job_digest=record["job_digest"], timestamp=record["timestamp"])


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def _signal(pid: int, sig: int) -> None:
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass


def _alive(pid: int, proc: subprocess.Popen | None = None) -> bool:
    if proc is not None:
        return proc.poll() is None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
