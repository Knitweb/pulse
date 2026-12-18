"""Validate a bootstrap-peers file against its schema, offline.

A testnet client finds its first peers from a small JSON file: a list of ``{peer_id, address,
roles}`` entries an operator hands out (``testnet/bootstrap_peers.example.json`` is the
template). This script checks the file is well-formed — the peer id looks like a real public
key, the address parses as ``HOST:PORT`` or a peer URI, roles are known, peer ids are unique —
and nothing more. **It never resolves a hostname and never opens a socket**: every check is
pure string/format parsing, in :mod:`knitweb.p2p.bootstrap_peers`, reusing the same parsers the
daemon itself uses for ``--witness``/``--witness-peer``/``--checkpoint-peer``/``--bootstrap-peers``
(``knitweb.p2p.transport.parse_peer_address``, ``knitweb.core.crypto.address``,
``knitweb.p2p.bootstrap.check_region``). ``pulse node --bootstrap-peers`` calls that exact same
module to accept a file, so this offline check cannot silently drift from what the daemon
accepts — there is one validator, not two.

Usage::

    python tools/check_bootstrap_peers.py testnet/bootstrap_peers.example.json
    python tools/check_bootstrap_peers.py --strict-placeholder testnet/bootstrap_peers.example.json

``--strict-placeholder`` additionally requires every address to be an RFC 2606 / RFC 6761
reserved hostname (``*.example``, ``*.invalid``, ``*.test``) or an RFC 5737 TEST-NET IP
literal — the check this repository's own CI runs on the shipped example file, so a reviewer can
tell at a glance that no entry is a live host.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from knitweb.p2p.bootstrap_peers import (
    ALLOWED_ROLES,
    BootstrapPeersError,
    check_bootstrap_peers,
    check_entry,
    is_reserved_placeholder_host,
)

__all__ = [
    "ALLOWED_ROLES",
    "BootstrapPeersError",
    "is_reserved_placeholder_host",
    "check_entry",
    "check_bootstrap_peers",
    "main",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", type=Path, help="bootstrap-peers JSON file to validate")
    parser.add_argument("--strict-placeholder", action="store_true",
                         help="also require every address to be a non-routable placeholder host")
    args = parser.parse_args(argv)

    try:
        data = json.loads(args.path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"{args.path}: cannot read as JSON: {exc}")
        return 1

    try:
        peer_ids = check_bootstrap_peers(data, strict_placeholder=args.strict_placeholder)
    except BootstrapPeersError as exc:
        print(f"{args.path}: invalid bootstrap-peers file: {exc}")
        return 1

    print(f"{args.path}: ok, {len(peer_ids)} peer(s), network {data['network']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
