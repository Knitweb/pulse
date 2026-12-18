"""The devnet chaos proxy: one TCP listener per directed link ``src -> dst`` and service.

Every node dials its peers through this process instead of directly, so faults are
injected in user space, never with OS firewall rules:

* **partition** - nodes are split into groups. A connection between two groups is
  closed at once (``mode = "refuse"``, like a refused dial) or accepted and held
  without forwarding until the partition heals (``mode = "blackhole"``, like a silent
  link). Connections in flight across groups are cut when the partition starts;
* **latency** - every chunk is delayed by ``latency_ms`` plus up to ``jitter_ms``;
* **drop** - a stream proxy has no packets, so a "dropped packet" is a lost message:
  with probability ``drop`` the request is never forwarded, with probability
  ``drop_reply`` it is forwarded but the reply is discarded. The p2p wire is one
  request per connection, so both map onto exactly one protocol message.

The listen port of a link is fixed for the life of the devnet, so a node that is
restarted keeps being reachable at the same addresses.

Control: JSON lines on ``control_port`` - ``{"op": "rules", ...}`` (partial update),
``{"op": "heal"}``, ``{"op": "status"}``.

Run: ``python -m tools.devnet.proxy --spec proxy.json``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import signal
from dataclasses import dataclass, field

RULE_KEYS = ("groups", "mode", "latency_ms", "jitter_ms", "drop", "drop_reply", "seed")


@dataclass(frozen=True)
class Link:
    src: str
    dst: str
    svc: str
    port: int
    target: int


@dataclass
class Rules:
    groups: list[list[str]] | None = None
    mode: str = "refuse"
    latency_ms: int = 0
    jitter_ms: int = 0
    drop: float = 0.0
    drop_reply: float = 0.0
    group_of: dict[str, int] = field(default_factory=dict)

    def update(self, values: dict) -> None:
        for key in RULE_KEYS:
            if key in values and key != "seed":
                setattr(self, key, values[key])
        if self.mode not in ("refuse", "blackhole"):
            raise ValueError(f"unknown partition mode {self.mode!r}")
        self.group_of = {
            name: i for i, group in enumerate(self.groups or []) for name in group
        }

    def blocked(self, link: Link) -> bool:
        a, b = self.group_of.get(link.src), self.group_of.get(link.dst)
        return a is not None and b is not None and a != b

    def view(self) -> dict:
        return {k: getattr(self, k) for k in RULE_KEYS if k != "seed"}


class ChaosProxy:
    def __init__(self, links: list[Link], seed: int | None = None) -> None:
        self.links = links
        self.rules = Rules()
        self.rng = random.Random(seed)
        self.counters = {"forwarded": 0, "blocked": 0, "dropped": 0, "replies_dropped": 0,
                         "cut": 0, "refused": 0}
        self._active: set[tuple[Link, asyncio.StreamWriter, asyncio.StreamWriter]] = set()
        self._changed = asyncio.Event()  # set (and replaced) whenever the rules change
        self._servers: list[asyncio.base_events.Server] = []

    async def start(self, control_port: int) -> None:
        for link in self.links:
            server = await asyncio.start_server(
                lambda r, w, link=link: self._serve(link, r, w), "127.0.0.1", link.port)
            self._servers.append(server)
        self._servers.append(
            await asyncio.start_server(self._control, "127.0.0.1", control_port))

    async def close(self) -> None:
        for server in self._servers:
            server.close()
        for _, a, b in list(self._active):
            a.close()
            b.close()

    def apply(self, values: dict) -> None:
        if "seed" in values:
            self.rng.seed(values["seed"])
        self.rules.update(values)
        self._changed.set()
        self._changed = asyncio.Event()
        for conn in list(self._active):  # a new partition cuts traffic already in flight
            if self.rules.blocked(conn[0]):
                self._active.discard(conn)
                conn[1].close()
                conn[2].close()
                self.counters["cut"] += 1

    async def _delay(self) -> None:
        ms = self.rules.latency_ms + (self.rng.uniform(0, self.rules.jitter_ms)
                                      if self.rules.jitter_ms else 0)
        if ms > 0:
            await asyncio.sleep(ms / 1000)

    async def _serve(self, link: Link, reader, writer) -> None:
        if self.rules.blocked(link):
            self.counters["blocked"] += 1
            if self.rules.mode == "blackhole":
                while self.rules.blocked(link):  # hold it silently until the partition heals
                    await self._changed.wait()
            writer.close()
            return
        if self.rules.drop and self.rng.random() < self.rules.drop:
            self.counters["dropped"] += 1
            writer.close()
            return
        lose_reply = bool(self.rules.drop_reply) and self.rng.random() < self.rules.drop_reply
        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", link.target)
        except OSError:
            self.counters["refused"] += 1  # the target node is down
            writer.close()
            return
        conn = (link, writer, up_writer)
        self._active.add(conn)

        async def pipe(src, dst, *, reply: bool) -> None:
            try:
                while data := await src.read(65536):
                    await self._delay()
                    if conn not in self._active:
                        return
                    if reply and lose_reply:
                        self.counters["replies_dropped"] += 1
                        return
                    dst.write(data)
                    await dst.drain()
            except (OSError, asyncio.IncompleteReadError):
                return

        tasks = [asyncio.ensure_future(pipe(reader, up_writer, reply=False)),
                 asyncio.ensure_future(pipe(up_reader, writer, reply=True))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()
        if conn in self._active:
            self._active.discard(conn)
            self.counters["forwarded"] += 1
        writer.close()
        up_writer.close()

    async def _control(self, reader, writer) -> None:
        try:
            while line := await reader.readline():
                request = json.loads(line)
                op = request.get("op")
                if op == "rules":
                    self.apply({k: v for k, v in request.items() if k in RULE_KEYS})
                elif op == "heal":
                    self.apply({"groups": None})
                elif op != "status":
                    reply = {"ok": False, "error": f"unknown op {op!r}"}
                    writer.write((json.dumps(reply) + "\n").encode())
                    continue
                reply = {"ok": True, "rules": self.rules.view(), "counters": self.counters}
                writer.write((json.dumps(reply) + "\n").encode())
                await writer.drain()
        except (OSError, ValueError):
            pass
        finally:
            writer.close()


async def run(spec: dict) -> None:
    links = [Link(**link) for link in spec["links"]]
    proxy = ChaosProxy(links, seed=spec.get("seed"))
    await proxy.start(spec["control_port"])
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"devnet proxy: {len(links)} links, control on 127.0.0.1:{spec['control_port']}",
          flush=True)
    await stop.wait()
    await proxy.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.devnet.proxy")
    parser.add_argument("--spec", required=True)
    args = parser.parse_args(argv)
    with open(args.spec, encoding="utf-8") as fh:
        asyncio.run(run(json.load(fh)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
