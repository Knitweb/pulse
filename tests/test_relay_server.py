"""``scripts/relay_server.py`` is a drop-in relay for the daemon (#466, #461, #337).

The script is started as an operator starts it (``python -m uvicorn scripts.relay_server:app``) on a
free local port, and three things are checked against it:

* the daemon's relay client (``RelayTransport``, ``RelayPool``, the real ``HttpPoster``) sends,
  fetches and replicates a feed through it;
* every response it gives is one the spec lists for that operation, with a body that validates
  against the spec's schema, and every status the spec lists for an operation it serves is
  produced (except ``500``, a store error that an in-memory relay has no use for);
* ``deploy/5mart/nginx.conf`` proxies to paths that the script serves.

Everything is local: nothing here reaches a live relay. ``fastapi``, ``uvicorn``, ``jsonschema`` and
``pyyaml`` are in the ``test`` extra. When one is missing the tests skip locally and fail under CI.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import importlib
import importlib.util
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from knitweb.fabric.feed import Feed
from knitweb.p2p import AsyncioP2PNode, RelayPool, RelayTransport
from knitweb.p2p import relay as relay_mod
from knitweb.p2p import wire
from knitweb.p2p.relay import RelayError

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "relay_server.py"
SPEC_PATH = ROOT / "spec" / "openapi" / "pulse-node-v1.yaml"
NGINX_CONF = ROOT / "deploy" / "5mart" / "nginx.conf"
SELF = "scripts/relay_server.py"

pytestmark = pytest.mark.interop


def _need(module: str):
    try:
        return importlib.import_module(module)
    except ImportError:
        if os.environ.get("CI"):
            raise
        pytest.skip(f"{module} is not installed (pip install -e '.[test]')")


@pytest.fixture(scope="module", autouse=True)
def _dependencies():
    for module in ("fastapi", "uvicorn", "jsonschema", "yaml"):
        _need(module)


@pytest.fixture(scope="module")
def spec() -> dict:
    return _need("yaml").safe_load(SPEC_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def script():
    """The script as a module, for its constants. The servers under test run it as a process."""
    loaded = importlib.util.spec_from_file_location("relay_server_under_test", SCRIPT)
    module = importlib.util.module_from_spec(loaded)
    loaded.loader.exec_module(module)
    return module


# -- the server process --------------------------------------------------------------------------


class Relay:
    def __init__(self, port: int) -> None:
        self.port = port
        self.url = f"http://127.0.0.1:{port}"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def call(url: str, body=None, *, raw: bytes | None = None, timeout: float = 30) -> tuple[int, dict]:
    """GET when there is no body, POST otherwise. Returns ``(status, json)``."""
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    request = urllib.request.Request(
        url, data=data, method="GET" if data is None else "POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return reply.status, json.loads(reply.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


@contextlib.contextmanager
def run_relay(**limits: int):
    """Start ``uvicorn scripts.relay_server:app`` on a free port; stop it on exit."""
    port = _free_port()
    env = {**os.environ, **{name: str(value) for name, value in limits.items()}}
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "scripts.relay_server:app",
             "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        relay = Relay(port)
        try:
            deadline = time.monotonic() + 30
            while True:
                if proc.poll() is not None:
                    log.seek(0)
                    pytest.fail(f"the relay script exited: {log.read().decode(errors='replace')}")
                try:
                    if call(f"{relay.url}/api/relay/health", timeout=2)[0] == 200:
                        break
                except (OSError, ValueError):
                    pass
                if time.monotonic() > deadline:
                    pytest.fail("the relay script did not answer on its port within 30 s")
                time.sleep(0.1)
            yield relay
        finally:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@pytest.fixture(scope="module")
def relay():
    """Default limits, except that a fetch waits at most 1 s: ``RelayTransport`` polls from a thread
    that cannot be cancelled, and ``asyncio.run`` waits for it at shutdown."""
    with run_relay(RELAY_MAX_WAIT_S=1) as running:
        yield running


@pytest.fixture(scope="module")
def tight():
    """Small budgets: 2 frames per mailbox, 1000 bytes per mailbox, 3000 bytes in all."""
    with run_relay(RELAY_MAX_WAIT_S=1, RELAY_MAX_QUEUE=2, RELAY_MB_MAX_BYTES=1000,
                   RELAY_TOTAL_MAX_BYTES=3000) as running:
        yield running


def mailbox() -> str:
    return secrets.token_hex(8)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def send(relay: Relay, **body) -> tuple[int, dict]:
    return call(f"{relay.url}/api/relay/send", body)


def fetch(relay: Relay, box: str, wait: int = 0) -> tuple[int, dict]:
    return call(f"{relay.url}/api/relay/fetch", {"mailbox": box, "wait": wait})


# -- the daemon's relay client against the script ------------------------------------------------


def test_relay_client_reads_the_messages_the_script_returns(relay):
    """``RelayTransport`` reads ``messages`` and ``rid`` from ``fetch``; the frame survives intact."""
    box, frame = mailbox(), wire.write_frame_bytes({"kind": "ping", "n": 7})

    async def scenario():
        transport = RelayTransport(base_url=relay.url, mailbox=box)
        await transport._send_frame(box, frame, 4242)
        return await transport._fetch_frames()

    messages = asyncio.run(scenario())
    assert [m["rid"] for m in messages] == [4242]
    assert base64.b64decode(messages[0]["frame"], validate=True) == frame


def test_daemon_relay_pool_replicates_a_feed_through_the_script(relay, monkeypatch):
    """The path ``pulse node --relay URL`` takes: a ``RelayPool`` over the URL, both nodes behind it."""
    monkeypatch.setattr(relay_mod, "_POLL_INTERVAL_S", 0.01)
    feed = Feed.create()
    feed.append({"kind": "knowledge", "title": "alpha"})
    head = feed.append({"kind": "resource", "capacity": 4, "price": 9})

    async def scenario():
        server_pool = RelayPool.from_urls([relay.url], mailbox=mailbox())
        server = AsyncioP2PNode(transport=server_pool)
        client = AsyncioP2PNode(transport=RelayPool.from_urls([relay.url], mailbox=mailbox()))
        server.add_feed(feed)
        async with server, client:
            peer = server_pool.local_address()
            return await asyncio.wait_for(client.sync_feed(peer, feed.feed), timeout=60)

    replica = asyncio.run(scenario())
    assert replica.head.root == head.root
    assert replica.head.verify()
    assert replica.entries == feed.entries


def test_the_client_sees_a_full_mailbox_as_a_refused_send(tight):
    box = mailbox()

    async def scenario():
        transport = RelayTransport(base_url=tight.url, mailbox=mailbox())
        await transport._send_frame(box, b"one", 1)
        await transport._send_frame(box, b"two", 2)
        with pytest.raises(RelayError, match="429"):
            await transport._send_frame(box, b"three", 3)

    asyncio.run(scenario())


# -- behaviour the spec describes, one thing at a time -------------------------------------------


def test_rid_is_kept_in_order_and_defaults_to_zero(relay):
    box = mailbox()
    assert send(relay, mailbox=box, rid=12345, frame=b64(b"a"), **{"from": "sender-1"}) == (200, {"ok": True})
    assert send(relay, mailbox=box, frame=b64(b"b")) == (200, {"ok": True})
    status, reply = fetch(relay, box)
    assert status == 200
    assert reply == {"messages": [{"rid": 12345, "frame": b64(b"a")}, {"rid": 0, "frame": b64(b"b")}]}
    assert fetch(relay, box) == (200, {"messages": []})  # draining removed them


def test_health_rolls_a_sixteen_hex_head(relay):
    first = call(f"{relay.url}/api/relay/health")[1]
    second = call(f"{relay.url}/api/relay/health")[1]
    assert first["ok"] is True and isinstance(first["host"], str)
    assert re.fullmatch(r"[0-9a-f]{16}", first["head"]) and first["head"] != second["head"]
    assert all(isinstance(v, int) for v in first["metrics"].values())


def test_fetch_honours_wait_up_to_the_server_cap(relay):
    box = mailbox()
    started = time.monotonic()
    assert fetch(relay, box, wait=0) == (200, {"messages": []})
    assert time.monotonic() - started < 0.5  # wait 0: answer at once
    started = time.monotonic()
    assert fetch(relay, box, wait=20) == (200, {"messages": []})  # the client's wait, capped to 1 s here
    assert 0.8 < time.monotonic() - started < 5


def test_a_waiting_fetch_returns_when_a_frame_arrives(relay):
    box = mailbox()
    timer = threading.Timer(0.3, lambda: send(relay, mailbox=box, rid=9, frame=b64(b"late")))
    timer.start()
    try:
        started = time.monotonic()
        status, reply = fetch(relay, box, wait=20)
    finally:
        timer.join()
    assert status == 200 and [m["rid"] for m in reply["messages"]] == [9]
    assert time.monotonic() - started < 0.95  # woken by the send, not by the 1 s cap


@pytest.mark.parametrize(
    ("body", "error"),
    [
        ({}, "bad mailbox"),
        ({"frame": "AAAA"}, "bad mailbox"),
        ({"mailbox": 5, "frame": "AAAA"}, "bad mailbox"),
        ({"mailbox": "has space", "frame": "AAAA"}, "bad mailbox"),
        ({"mailbox": "x" * 129, "frame": "AAAA"}, "bad mailbox"),
        ({"mailbox": "m"}, "bad frame"),
        ({"mailbox": "m", "frame": ""}, "bad frame"),
        ({"mailbox": "m", "frame": 5}, "bad frame"),
        ({"mailbox": "m", "frame": "***not base64***"}, "bad frame"),
        ({"mailbox": "m", "frame": "AAAA="}, "bad frame"),  # bad padding
    ],
)
def test_bad_send_input_is_a_400_with_the_relay_error_body(relay, body, error):
    assert call(f"{relay.url}/api/relay/send", body) == (400, {"ok": False, "error": error})


@pytest.mark.parametrize("raw", [b"", b"not json", b"[1, 2]", b'"text"'])
def test_a_body_that_is_not_an_object_is_a_400_not_a_422(relay, raw):
    assert call(f"{relay.url}/api/relay/send", raw=raw)[0] == 400
    status, reply = call(f"{relay.url}/api/relay/fetch", raw=raw)
    assert status == 400 and reply["messages"] == []


def test_the_script_and_the_wire_agree_on_the_frame_limit(script):
    assert script.MAX_FRAME_BYTES == wire.MAX_FRAME_BYTES


# -- the spec: every answer is a documented one --------------------------------------------------


def test_every_answer_of_the_script_is_in_the_spec_and_every_documented_one_is_produced(spec, relay, tight, script):
    from jsonschema import Draft202012Validator

    operations = {
        (method.upper(), path): op
        for path, item in spec["paths"].items()
        for method, op in item.items()
        if method in ("get", "post") and any(i["file"] == SELF for i in op.get("x-implementations", []))
    }
    assert set(operations) == {
        ("POST", "/api/relay/send"), ("POST", "/api/relay/fetch"), ("GET", "/api/relay/health"),
    }
    for (method, path), op in operations.items():
        impl = next(i for i in op["x-implementations"] if i["file"] == SELF)
        assert "deviation" not in impl and impl.get("conforms", True) is not False, (method, path)

    def validate(schema: dict, instance) -> None:
        Draft202012Validator({**schema, "components": spec["components"]}).validate(instance)

    produced: set[tuple[str, str, str]] = set()

    def check(method: str, path: str, status_and_body: tuple[int, dict], request=None) -> dict:
        status, body = status_and_body
        op = operations[(method, path)]
        listed = op["responses"]
        assert str(status) in listed, f"{method} {path} answered {status}, the spec lists {sorted(listed)}"
        validate(listed[str(status)]["content"]["application/json"]["schema"], body)
        if status == 200 and request is not None:  # what the test sends to get a 200 is a valid request
            validate(op["requestBody"]["content"]["application/json"]["schema"], request)
        produced.add((method, path, str(status)))
        return body

    def post(server: Relay, path: str, request=None, raw: bytes | None = None) -> dict:
        reply = call(server.url + path, request, raw=raw)
        return check("POST", path, reply, request)

    S, F = "/api/relay/send", "/api/relay/fetch"
    frame = b64(os.urandom(300))

    # send: 200, 400 (bad mailbox, bad frame, a frame over 8 MiB), 413
    box = mailbox()
    assert post(relay, S, {"mailbox": box, "rid": 5, "frame": frame, "from": "node-a"}) == {"ok": True}
    post(relay, S, {"mailbox": "no spaces", "frame": frame})
    post(relay, S, {"mailbox": box, "frame": "***"})
    post(relay, S, {"mailbox": box, "frame": b64(bytes(wire.MAX_FRAME_BYTES + 1))})
    post(relay, S, raw=json.dumps({"mailbox": box, "frame": "A" * (script.MAX_BODY_B + 1)}).encode())
    assert post(relay, S, {"mailbox": box, "frame": b64(bytes(wire.MAX_FRAME_BYTES))}) == {"ok": True}

    # fetch: 200 with messages, 200 empty, 400
    reply = post(relay, F, {"mailbox": box, "wait": 0})
    assert [m["rid"] for m in reply["messages"]] == [5, 0]
    for message in reply["messages"]:
        base64.b64decode(message["frame"], validate=True)
    assert post(relay, F, {"mailbox": box}) == {"messages": []}
    assert post(relay, F, {"mailbox": ""})["messages"] == []

    # 429 on the tight relay: a mailbox over its frame budget, over its byte budget, a relay over its budget
    q, big, a, b, c, d = (mailbox() for _ in range(6))
    small, kb = b64(b"x"), b64(bytes(600))  # 4 and 800 base64 characters
    assert post(tight, S, {"mailbox": q, "frame": small}) == {"ok": True}
    assert post(tight, S, {"mailbox": q, "frame": small}) == {"ok": True}
    assert post(tight, S, {"mailbox": q, "frame": small})["error"] == "mailbox full"
    assert post(tight, S, {"mailbox": big, "frame": kb}) == {"ok": True}
    assert post(tight, S, {"mailbox": big, "frame": kb})["error"] == "mailbox full"
    assert post(tight, S, {"mailbox": a, "frame": kb}) == {"ok": True}
    assert post(tight, S, {"mailbox": b, "frame": kb}) == {"ok": True}
    assert post(tight, S, {"mailbox": c, "frame": kb})["error"] == "relay full"  # 4 x 800 > 3000
    assert post(tight, F, {"mailbox": a})["messages"]       # draining frees the budget
    assert post(tight, S, {"mailbox": d, "frame": kb}) == {"ok": True}

    # health: 200
    health = check("GET", "/api/relay/health", call(f"{relay.url}/api/relay/health"))
    assert health["ok"] is True

    # the spec lists a 500 (store error) for send; nothing else is left over
    documented = {
        (method, path, status)
        for (method, path), op in operations.items()
        for status in op["responses"]
    }
    assert documented - produced == {("POST", S, "500")}
    assert produced <= documented


# -- nginx proxies to what the script serves -----------------------------------------------------


def _nginx_active_lines() -> str:
    return "\n".join(line.split("#", 1)[0] for line in NGINX_CONF.read_text(encoding="utf-8").splitlines())


def _relay_location() -> tuple[str, str]:
    """The prefix and the body of the active ``location /api/relay/`` block."""
    match = re.search(r"location\s+(/api/relay/)\s*\{(.*?)\}", _nginx_active_lines(), re.S)
    assert match, "deploy/5mart/nginx.conf has no active `location /api/relay/` block"
    return match.group(1), match.group(2)


def test_nginx_does_not_name_a_php_file_that_is_not_there():
    text = NGINX_CONF.read_text(encoding="utf-8")
    for name in set(re.findall(r"\b([\w.-]+\.php)\b", text)):
        assert (ROOT / "deploy" / "5mart" / "api" / "relay" / name).is_file(), f"nginx.conf names {name}"
    assert "relay.php" not in text


def test_nginx_proxies_the_relay_paths_to_paths_the_script_serves(relay, script):
    prefix, block = _relay_location()
    target = re.search(r"proxy_pass\s+http://127\.0\.0\.1:(\d+)(/\S*?);", block)
    assert target, "the relay location has no proxy_pass to a local port"
    port, upstream_prefix = target.group(1), target.group(2)
    assert f"--port {port}" in NGINX_CONF.read_text(encoding="utf-8")  # the command in its comment

    def upstream(public_path: str) -> str:  # nginx replaces the matched location prefix by the URI
        return upstream_prefix + public_path.removeprefix(prefix)

    for public in ("/api/relay/send", "/api/relay/fetch"):
        status, body = call(relay.url + upstream(public), {"mailbox": mailbox(), "wait": 0, "frame": b64(b"x")})
        assert status == 200, (public, body)
    assert call(relay.url + upstream("/api/relay/health"))[0] == 200

    # the proxy has room for the largest frame and waits at least as long as a long-poll
    limit = re.search(r"client_max_body_size\s+(\d+)m\s*;", block)
    assert limit and int(limit.group(1)) * 2**20 >= script.MAX_BODY_B
    timeout = re.search(r"proxy_read_timeout\s+(\d+)s\s*;", block)
    assert timeout and int(timeout.group(1)) > script.MAX_WAIT_S
