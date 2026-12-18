"""Self-hosted Knitweb relay server: the mailbox contract of the 5mart.ml PHP relay.

Serves the endpoints `RelayTransport` (`src/knitweb/p2p/relay.py`) uses, with the shapes and status
codes of `spec/openapi/pulse-node-v1.yaml`:
  POST /api/relay/send   - deposit a frame; reply {"ok": true}
  POST /api/relay/fetch  - drain a mailbox (bounded long-poll); reply {"messages": [{rid, frame}]}
  GET  /api/relay/health - liveness beat; reply {"ok": true, "host": ..., "head": ...}

Not served here (PHP relay only): `punch` (hole-punch rendezvous) and `status.php`.

Run on your own VPS with a public IP:
    uvicorn scripts.relay_server:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem

Or behind nginx (`deploy/5mart/nginx.conf` proxies /api/relay/ to this port):
    uvicorn scripts.relay_server:app --host 127.0.0.1 --port 8765

Then point the daemon at your server:
    pulse node --relay https://your-server.example.com

The relay is a **dumb pipe**: it never decodes payloads. The only data it
reads is the mailbox name (plain string) and the base64-wrapped opaque frame.
All cryptography, CID verification, and business logic live in the nodes.

Mailbox lifecycle:
  - Mailboxes are ephemeral in-memory queues with a frame budget and a byte budget each, and a byte
    budget for the whole relay. A send over a budget is refused with 429, never silently dropped.
  - A mailbox that has not been fetched for MAILBOX_TTL_S is reaped by a
    background task so a crashed client does not leak memory forever.
  - No persistence: the relay does not survive a restart. Nodes must
    re-register and re-sync after relay restart (same as a NAT rebind).

Limits can be set with environment variables (RELAY_HOST_ID, RELAY_MAX_WAIT_S, RELAY_MAX_QUEUE,
RELAY_MB_MAX_BYTES, RELAY_TOTAL_MAX_BYTES). There is no per-IP send rate limit: behind a proxy
every client has the same source address, so limit the rate at the proxy.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import re
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Tuple

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


# ── Configuration ─────────────────────────────────────────────────────────────
HOST_ID          = os.environ.get("RELAY_HOST_ID", "relay")
MAX_WAIT_S       = _env_int("RELAY_MAX_WAIT_S", 20)               # cap on a fetch's `wait` (client sends 20)
MAILBOX_CAP      = _env_int("RELAY_MAX_QUEUE", 1_000)             # max queued frames per mailbox
MB_MAX_BYTES     = _env_int("RELAY_MB_MAX_BYTES", 32 * 2**20)     # base64 bytes queued per mailbox
TOTAL_MAX_BYTES  = _env_int("RELAY_TOTAL_MAX_BYTES", 512 * 2**20) # base64 bytes queued in all mailboxes
MAILBOX_TTL_S    = 300       # reap mailbox idle for 5 minutes
REAP_INTERVAL_S  = 60        # background reap cadence
MAX_FRAME_BYTES  = 8 * 2**20 # raw frame limit = knitweb.p2p.wire.MAX_FRAME_BYTES (a test keeps them equal)
MAX_FRAME_B64    = (MAX_FRAME_BYTES + 2) // 3 * 4 + 8   # the base64 form of a maximum frame, plus padding
MAX_BODY_B       = MAX_FRAME_B64 + 4096                  # larger request bodies are refused with 413
MAX_FETCH_BODY_B = 4096                                  # a fetch body is a mailbox name and a number
MAILBOX_RE       = re.compile(r"[A-Za-z0-9._:\-]{1,128}")


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    reaper = asyncio.create_task(_reap())
    try:
        yield
    finally:
        reaper.cancel()


app = FastAPI(title="Knitweb Relay", docs_url=None, redoc_url=None, lifespan=_lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["POST", "GET"],
                   allow_headers=["Content-Type"])

# ── In-memory mailbox store ───────────────────────────────────────────────────
class _Mailbox:
    __slots__ = ("messages", "nbytes", "event", "last_fetch")

    def __init__(self) -> None:
        self.messages: List[Tuple[int, str]] = []   # (rid, base64 frame), oldest first
        self.nbytes = 0
        self.event = asyncio.Event()
        self.last_fetch: float = time.monotonic()

    def drain(self) -> List[Dict[str, Any]]:
        out = [{"rid": rid, "frame": frame} for rid, frame in self.messages]
        self.messages.clear()
        self.nbytes = 0
        return out

_mailboxes: Dict[str, _Mailbox] = {}

# ── Metrics (integer-only, mirrors knitweb.p2p.metrics vocabulary) ────────────
_counters: Dict[str, int] = {
    "frames_received":    0,   # POST /send calls accepted
    "frames_delivered":   0,   # frames drained from mailboxes
    "frames_dropped":     0,   # sends refused (bad frame, over a budget)
    "fetches_total":      0,   # POST /fetch calls
    "fetches_timeout":    0,   # fetches that returned empty (long-poll timeout)
    "mailboxes_reaped":   0,   # mailboxes removed by the reaper
}
_started_at: float = time.monotonic()
_head: str = "0" * 16   # rolling head of the host, rolled by every health beat


def _incr(name: str, delta: int = 1) -> None:
    _counters[name] = _counters.get(name, 0) + delta


def _snapshot() -> dict:
    now = time.monotonic()
    return {
        "uptime_s":        int(now - _started_at),
        "mailboxes_live":  len(_mailboxes),
        **_counters,
    }


def _queued_bytes() -> int:
    return sum(mb.nbytes for mb in _mailboxes.values())


# ── Request handling ──────────────────────────────────────────────────────────
class _BodyTooLarge(Exception):
    pass


async def _json_object(request: Request, limit: int) -> dict:
    """The JSON object in the request body. Like the PHP relay, a body that is empty, is not JSON or
    is not an object reads as ``{}``, which the caller then refuses as a bad mailbox. A body over
    ``limit`` is read to the end (so the client gets its answer) and raises :class:`_BodyTooLarge`."""
    raw = bytearray()
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size <= limit:
            raw += chunk
    if size > limit:
        raise _BodyTooLarge
    try:
        body = json.loads(bytes(raw))
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _refuse(status: int, error: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": error}, status_code=status)


def _valid_mailbox(name: Any) -> bool:
    return isinstance(name, str) and MAILBOX_RE.fullmatch(name) is not None


def _valid_frame(frame: Any) -> bool:
    """Strict base64, at most MAX_FRAME_BYTES raw."""
    if not isinstance(frame, str) or not frame or len(frame) > MAX_FRAME_B64:
        return False
    try:
        raw = base64.b64decode(frame, validate=True)
    except ValueError:
        return False
    return len(raw) <= MAX_FRAME_BYTES


# ── Routes ────────────────────────────────────────────────────────────────────
@app.post("/api/relay/send")
async def relay_send(request: Request) -> JSONResponse:
    try:
        body = await _json_object(request, MAX_BODY_B)
    except _BodyTooLarge:
        _incr("frames_dropped")
        return _refuse(413, "payload too large")
    mailbox, frame, rid = body.get("mailbox", ""), body.get("frame", ""), body.get("rid", 0)
    # `from` (the sender's mailbox, for the PHP relay's node registry) is accepted and not recorded.
    if not _valid_mailbox(mailbox):
        _incr("frames_dropped")
        return _refuse(400, "bad mailbox")
    if not _valid_frame(frame):
        _incr("frames_dropped")
        return _refuse(400, "bad frame")
    if isinstance(rid, bool) or not isinstance(rid, int):
        rid = 0

    mb = _mailboxes.get(mailbox)
    queued, queued_bytes = (len(mb.messages), mb.nbytes) if mb is not None else (0, 0)
    if queued >= MAILBOX_CAP or queued_bytes + len(frame) > MB_MAX_BYTES:
        _incr("frames_dropped")
        return _refuse(429, "mailbox full")
    if _queued_bytes() + len(frame) > TOTAL_MAX_BYTES:
        _incr("frames_dropped")
        return _refuse(429, "relay full")

    if mb is None:
        mb = _mailboxes.setdefault(mailbox, _Mailbox())
    mb.messages.append((rid, frame))
    mb.nbytes += len(frame)
    mb.event.set()
    _incr("frames_received")
    return JSONResponse({"ok": True})


@app.post("/api/relay/fetch")
async def relay_fetch(request: Request) -> JSONResponse:
    _incr("fetches_total")
    try:
        body = await _json_object(request, MAX_FETCH_BODY_B)
    except _BodyTooLarge:
        body = {}
    mailbox = body.get("mailbox", "")
    if not _valid_mailbox(mailbox):
        return JSONResponse({"messages": [], "error": "bad mailbox"}, status_code=400)
    wait = body.get("wait", 0)
    if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not math.isfinite(wait):
        wait = 0
    wait = max(0, min(int(wait), MAX_WAIT_S))

    mb = _mailboxes.get(mailbox)
    if mb is None:
        mb = _mailboxes.setdefault(mailbox, _Mailbox())
    mb.last_fetch = time.monotonic()
    messages = mb.drain()

    # Long-poll if nothing is queued yet: wake at once when a frame arrives.
    if not messages and wait > 0:
        mb.event.clear()
        try:
            await asyncio.wait_for(mb.event.wait(), timeout=wait)
            messages = mb.drain()
        except asyncio.TimeoutError:
            _incr("fetches_timeout")

    mb.last_fetch = time.monotonic()
    _incr("frames_delivered", len(messages))
    return JSONResponse({"messages": messages})


@app.get("/api/relay/health")
async def health() -> JSONResponse:
    global _head
    _head = hashlib.sha256(f"{_head}|{int(time.time())}|{HOST_ID}".encode()).hexdigest()[:16]
    return JSONResponse({"ok": True, "host": HOST_ID, "head": _head, "metrics": _snapshot()})


# ── Background reaper ─────────────────────────────────────────────────────────
async def _reap() -> None:
    while True:
        await asyncio.sleep(REAP_INTERVAL_S)
        cutoff = time.monotonic() - MAILBOX_TTL_S
        stale = [k for k, mb in _mailboxes.items() if mb.last_fetch < cutoff]
        for k in stale:
            del _mailboxes[k]
        if stale:
            _incr("mailboxes_reaped", len(stale))
