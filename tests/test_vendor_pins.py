"""Every vendored file under web/vendor/ matches the sha256 pinned in web/vendor/README.md.

A file whose bytes changed, a listed file that is missing and a file that is not listed all fail,
so third-party code cannot change or arrive without a reviewed README entry (#454).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[1] / "web" / "vendor"
PIN = re.compile(r"^([0-9a-f]{64})  (\S+)$", re.MULTILINE)


def _pins() -> dict[str, str]:
    return {name: digest for digest, name in PIN.findall((VENDOR / "README.md").read_text())}


def test_every_vendored_file_is_pinned_and_matches() -> None:
    pins = _pins()
    files = {p.name for p in VENDOR.iterdir() if p.is_file() and p.name != "README.md"}
    assert pins, "web/vendor/README.md pins no file"
    assert files == set(pins), f"unpinned: {sorted(files - set(pins))}, missing: {sorted(set(pins) - files)}"
    for name, digest in pins.items():
        assert hashlib.sha256((VENDOR / name).read_bytes()).hexdigest() == digest, name


def test_lightnode_imports_only_pinned_vendor_files() -> None:
    pins = _pins()
    web = VENDOR.parent
    for src in [*web.glob("*.js"), *web.glob("*.html")]:
        for name in re.findall(r"""['"]\./vendor/([^'"]+)['"]""", src.read_text()):
            assert name in pins, f"{src.name} imports unpinned vendor/{name}"
