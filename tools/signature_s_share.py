#!/usr/bin/env python3
"""Measure how many stored secp256k1 signatures are in high-s form.

``(r, s)`` and ``(r, n - s)`` both verify, and until ``crypto.sign`` normalised to low-s every
signature was high-s about half of the time. Before the protocol decides whether ``verify``
should refuse the high form, this reports what share of the signatures *kept in the repository*
(fixtures, golden vectors, the light-node vectors and feed) it would affect.

    python3 tools/signature_s_share.py            # tracked files under the repository root
    python3 tools/signature_s_share.py PATH ...   # only these files or directories

A signature is any hex string that is minimal DER of two scalars in ``1..n-1``. Equal
signatures count once, the files holding each are listed. P-256 and Ed25519 signatures in the
light-node vectors are raw ``r||s`` and ``R||S`` bytes, not DER, so they are not matched.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

ROOT = Path(__file__).resolve().parents[1]
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HEX_DER = re.compile(r"(?<![0-9A-Fa-f])30(?:[0-9a-f]{2}){7,71}(?![0-9A-Fa-f])")
SKIP_SUFFIXES = {".png", ".jpg", ".glb", ".pdf", ".ico", ".woff", ".woff2", ".pyc", ".sqlite"}


def parse_signature(hex_text: str):
    """``(r, s)`` if ``hex_text`` is minimal DER of two in-range scalars, else None."""
    try:
        der = bytes.fromhex(hex_text)
        r, s = decode_dss_signature(der)
    except ValueError:
        return None
    if not (0 < r < ORDER and 0 < s < ORDER) or encode_dss_signature(r, s) != der:
        return None
    return r, s


def candidate_files(args: list[str]) -> list[Path]:
    if args:
        out: list[Path] = []
        for arg in args:
            p = Path(arg)
            out.extend(sorted(q for q in p.rglob("*") if q.is_file()) if p.is_dir() else [p])
        return out
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split("\n")
    return [ROOT / name for name in tracked if name]


def scan(files: list[Path]) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for path in files:
        if path.suffix in SKIP_SUFFIXES:
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for match in HEX_DER.finditer(text):
            rs = parse_signature(match.group(0))
            if rs is not None:
                entry = found.setdefault(match.group(0), {"high": rs[1] > ORDER // 2, "files": set()})
                try:
                    entry["files"].add(str(path.relative_to(ROOT)))
                except ValueError:
                    entry["files"].add(str(path))
    return found


def main(argv: list[str]) -> int:
    found = scan(candidate_files(argv))
    high = sum(1 for e in found.values() if e["high"])
    for sig, entry in sorted(found.items(), key=lambda kv: sorted(kv[1]["files"])):
        print(f"{'HIGH-S' if entry['high'] else 'low-s ':6}  {sig[:16]}...  {', '.join(sorted(entry['files']))}")
    total = len(found)
    share = f"{100 * high / total:.0f}%" if total else "n/a"
    print(f"\n{total} distinct signatures, {high} high-s ({share})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
