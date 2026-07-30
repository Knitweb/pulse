"""A minimal, zero-new-dependency browser view of the RTS skirmish.

Same simulation as ``examples/rts_skirmish_demo.py`` and ``knitweb.rts.cli``
-- two independent :class:`~knitweb.rts.wire_sync.RtsPeer` instances still
talk over a REAL TCP socket -- this module only adds a visual front-end (a
canvas board in the browser, polling a JSON endpoint) so the live proof can
be *watched* instead of read from terminal output.

Uses ``http.server.ThreadingHTTPServer``, the same stdlib pattern
``knitweb.gateway.serve()`` already uses -- no new dependency, loopback-only
by default. The simulation runs its own asyncio event loop on a background
thread; the HTTP handler reads the latest snapshot through a lock.
"""
from __future__ import annotations

import asyncio
import json as _json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .cli import _initial_state, next_local_orders, opening_orders
from .gridmap import GridMap
from .state import GameState
from .wire_sync import RtsPeer

__all__ = ["run"]

_GRID = GridMap(width=12, height=6, obstacles=frozenset({(6, y) for y in range(1, 5)}))

_lock = threading.Lock()
_shared: dict = {
    "tick": 0, "host": None, "join": None, "done": False,
    "grid": {"width": _GRID.width, "height": _GRID.height,
             "obstacles": [list(cell) for cell in sorted(_GRID.obstacles)]},
}


def _snapshot(state: GameState) -> dict:
    return {
        "tick": state.tick,
        "hash": state.content_hash(),
        "units": [
            {"id": u.unit_id, "faction": u.faction, "hp": u.hp, "max_hp": u.max_hp,
             "x": u.position[0], "y": u.position[1]}
            for u in sorted(state.units.values(), key=lambda u: u.unit_id)
        ],
    }


def _publish(*, tick: int, host: GameState, join: GameState, done: bool) -> None:
    with _lock:
        _shared["tick"] = tick
        _shared["host"] = _snapshot(host)
        _shared["join"] = _snapshot(join)
        _shared["done"] = done


async def _simulate(ticks: int, tick_seconds: float) -> None:
    host_peer, join_peer = RtsPeer(), RtsPeer()
    listen_task = asyncio.ensure_future(host_peer.listen("127.0.0.1", 0))
    while host_peer._server is None:
        await asyncio.sleep(0)
    _, port = host_peer._server.sockets[0].getsockname()[:2]
    await join_peer.dial("127.0.0.1", port)
    await listen_task

    host_state, join_state = _initial_state(), _initial_state()
    host_local = opening_orders(host_state, "red-1", "blue-1")
    join_local = opening_orders(join_state, "blue-1", "red-1")
    _publish(tick=0, host=host_state, join=join_state, done=False)

    for tick in range(ticks):
        host_orders, join_orders = await asyncio.gather(
            host_peer.exchange_tick(tick, host_local),
            join_peer.exchange_tick(tick, join_local),
        )
        host_state, join_state = host_state.step(host_orders), join_state.step(join_orders)
        done = not host_state.units or not join_state.units
        _publish(tick=tick + 1, host=host_state, join=join_state, done=done)
        if done:
            break
        host_local = next_local_orders(host_state, "red-1", "blue-1", tick + 1)
        join_local = next_local_orders(join_state, "blue-1", "red-1", tick + 1)
        await asyncio.sleep(tick_seconds)

    await host_peer.close()
    await join_peer.close()


_PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>Knitweb RTS -- live P2P proof</title>
<style>
body{font-family:monospace;background:#111;color:#eee;margin:2rem}
.boards{display:flex;gap:2rem}
canvas{background:#222;border:1px solid #555}
.hash{font-size:0.75rem;word-break:break-all;max-width:24rem}
h2{margin-bottom:0.2rem}
.match{color:#6f6}.mismatch{color:#f66}
</style></head>
<body>
<h1>Knitweb RTS skirmish -- live, two independent processes, one real TCP socket</h1>
<p id="status">tick 0</p>
<div class="boards">
  <div><h2>host process (red)</h2><canvas id="host" width="360" height="180"></canvas>
       <div class="hash" id="host-hash"></div></div>
  <div><h2>join process (blue)</h2><canvas id="join" width="360" height="180"></canvas>
       <div class="hash" id="join-hash"></div></div>
</div>
<p id="verdict"></p>
<script>
const CELL = 30;
function draw(id, snap, grid) {
  const c = document.getElementById(id), ctx = c.getContext("2d");
  ctx.clearRect(0, 0, c.width, c.height);
  ctx.fillStyle = "#444";
  for (const [x, y] of grid.obstacles) ctx.fillRect(x*CELL, y*CELL, CELL, CELL);
  ctx.strokeStyle = "#333";
  for (let x = 0; x <= grid.width; x++) { ctx.beginPath(); ctx.moveTo(x*CELL,0); ctx.lineTo(x*CELL,grid.height*CELL); ctx.stroke(); }
  for (let y = 0; y <= grid.height; y++) { ctx.beginPath(); ctx.moveTo(0,y*CELL); ctx.lineTo(grid.width*CELL,y*CELL); ctx.stroke(); }
  for (const u of snap.units) {
    ctx.fillStyle = u.faction === "red" ? "#f55" : "#59f";
    ctx.beginPath();
    ctx.arc(u.x*CELL + CELL/2, u.y*CELL + CELL/2, CELL/2 - 4, 0, 2*Math.PI);
    ctx.fill();
    ctx.fillStyle = "#fff"; ctx.font = "10px monospace";
    ctx.fillText(u.hp + "/" + u.max_hp, u.x*CELL + 2, u.y*CELL + 12);
  }
  document.getElementById(id + "-hash").textContent = snap.hash;
}
async function tick() {
  const r = await fetch("/state.json"); const s = await r.json();
  document.getElementById("status").textContent =
    "tick " + s.tick + (s.done ? "  -- FINISHED" : "");
  draw("host", s.host, s.grid); draw("join", s.join, s.grid);
  const v = document.getElementById("verdict");
  if (s.host.hash === s.join.hash) {
    v.textContent = "content_hash MATCH: " + s.host.hash;
    v.className = "match";
  } else {
    v.textContent = "content_hash MISMATCH -- peers diverged";
    v.className = "mismatch";
  }
}
setInterval(tick, 300);
tick();
</script>
</body></html>
"""


def run(*, port: int = 8600, host: str = "127.0.0.1", ticks: int = 400,
        tick_seconds: float = 0.4, open_browser: bool = True) -> None:
    """Start the simulation (background thread) and the web view (blocking)."""
    threading.Thread(
        target=lambda: asyncio.run(_simulate(ticks, tick_seconds)), daemon=True,
    ).start()

    class H(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                return self._send(200, _PAGE.encode("utf-8"), "text/html; charset=utf-8")
            if self.path == "/state.json":
                with _lock:
                    body = _json.dumps(_shared).encode("utf-8")
                return self._send(200, body, "application/json")
            return self._send(404, b'{"error":"not found"}', "application/json")

        def log_message(self, *a) -> None:
            pass

    srv = ThreadingHTTPServer((host, port), H)
    url = f"http://{host}:{port}/"
    if host not in ("127.0.0.1", "::1", "localhost"):
        print(f"knitweb.rts.webserver WARNING: bound to non-loopback host {host!r} — "
              f"reachable from the LAN/internet.")
    print(f"knitweb.rts.webserver: {url}")
    if open_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()
    srv.serve_forever()


if __name__ == "__main__":
    run()
