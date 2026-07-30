import json
import threading
import time
import urllib.request

import pytest

from knitweb.rts import webserver


def _free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.interop
def test_web_view_serves_the_page_and_a_converging_state_json():
    port = _free_port()
    thread = threading.Thread(
        target=lambda: webserver.run(port=port, ticks=5, tick_seconds=0.05, open_browser=False),
        daemon=True,
    )
    thread.start()
    try:
        deadline = time.monotonic() + 5
        page = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1) as resp:
                    page = resp.read()
                    break
            except OSError:
                time.sleep(0.1)
        assert page is not None, "webserver never came up"
        assert b"Knitweb RTS" in page

        # Poll until at least one tick has been published, then check convergence.
        state = None
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/state.json", timeout=1) as resp:
                state = json.loads(resp.read())
            if state["host"] is not None and state["tick"] > 0:
                break
            time.sleep(0.1)

        assert state is not None and state["host"] is not None
        assert state["host"]["hash"] == state["join"]["hash"]
        assert state["grid"]["width"] == 12 and state["grid"]["height"] == 6
        assert [6, 1] in state["grid"]["obstacles"]
    finally:
        # Daemon thread; process teardown reclaims the socket. No explicit
        # server.shutdown() plumbing exists yet -- fine for a short-lived test.
        pass
