"""A local mailbox relay for the devnet: the ``api/relay/send|fetch`` contract of 5mart.ml.

Same semantics as the PHP relay and the test ``StubRelays``: ``send`` queues an opaque
base64 frame in a named mailbox, ``fetch`` drains a mailbox and waits briefly
(bounded long-poll) when it is empty. In memory only; a crash empties every mailbox,
which is what a relay restart looks like to the daemons.

Run: ``python -m tools.devnet.relay --port P``.
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_WAIT_S = 1.0  # cap on the long-poll; the client polls again after an empty reply


class Mailboxes:
    def __init__(self) -> None:
        self._boxes: dict[str, list[dict]] = {}
        self._cond = threading.Condition()

    def send(self, mailbox: str, rid, frame: str) -> None:
        with self._cond:
            self._boxes.setdefault(mailbox, []).append({"rid": rid, "frame": frame})
            self._cond.notify_all()

    def fetch(self, mailbox: str, wait: float) -> list[dict]:
        with self._cond:
            self._cond.wait_for(lambda: self._boxes.get(mailbox), timeout=wait)
            return self._boxes.pop(mailbox, [])


def make_handler(boxes: Mailboxes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # quiet: the devnet keeps its own logs
            pass

        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                mailbox = body["mailbox"]
                if not isinstance(mailbox, str) or not mailbox:
                    raise ValueError("bad mailbox")
            except (KeyError, ValueError, TypeError):
                return self._reply(400, {"ok": False, "error": "bad request"})
            if self.path == "/api/relay/send":
                frame = body.get("frame")
                if not isinstance(frame, str):
                    return self._reply(400, {"ok": False, "error": "bad frame"})
                boxes.send(mailbox, body.get("rid", 0), frame)
                return self._reply(200, {"ok": True})
            if self.path == "/api/relay/fetch":
                wait = body.get("wait", 0)
                wait = min(float(wait), MAX_WAIT_S) if isinstance(wait, (int, float)) else 0.0
                return self._reply(200, {"messages": boxes.fetch(mailbox, max(0.0, wait))})
            return self._reply(404, {"ok": False, "error": "unknown endpoint"})

    return Handler


def serve(port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(Mailboxes()))
    server.daemon_threads = True
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.devnet.relay")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)
    server = serve(args.port)
    print(f"devnet relay listening on 127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
