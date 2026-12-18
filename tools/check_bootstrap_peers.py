"""Validate a bootstrap-peers file against its schema, offline.

A testnet client finds its first peers from a small JSON file: a list of ``{peer_id, address,
roles}`` entries an operator hands out (``testnet/bootstrap_peers.example.json`` is the
template). This script checks the file is well-formed — the peer id looks like a real public
key, the address parses as ``HOST:PORT`` or a peer URI, roles are known, peer ids are unique —
and nothing more. **It never resolves a hostname and never opens a socket**: every check here is
pure string/format parsing, reusing the same parsers the daemon itself uses for
``--witness``/``--witness-peer``/``--checkpoint-peer`` (``knitweb.app.cli._parse_addr``,
``knitweb.p2p.transport.parse_peer_uri``, ``knitweb.core.crypto.address``,
``knitweb.p2p.bootstrap.check_region``), so this check cannot silently drift from what the daemon
accepts.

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
import ipaddress
import json
import sys
from pathlib import Path

from knitweb.app.cli import _parse_addr
from knitweb.core import crypto
from knitweb.p2p.bootstrap import check_region
from knitweb.p2p.transport import parse_peer_uri

ALLOWED_ROLES = frozenset({"witness", "checkpoint", "relay"})
_RESERVED_SUFFIXES = (".example", ".invalid", ".test")
_RESERVED_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
)


class BootstrapPeersError(ValueError):
    """A bootstrap-peers file that fails the schema check."""


def _host_of(address: str) -> str:
    """The bare host of an ``address`` entry, without resolving or dialing it."""
    if "://" in address:
        peer = parse_peer_uri(address)  # string parsing only; raises ValueError if malformed
        host = peer.host
        if host is None:
            raise BootstrapPeersError(f"address {address!r} has no host to check (relay/hp peer)")
        return host
    host, _port = _parse_addr(address)  # HOST:PORT; raises ValueError if malformed
    return host


def is_reserved_placeholder_host(host: str) -> bool:
    """True iff ``host`` is an RFC 2606/5737 placeholder: never a routable live address."""
    if host.lower().endswith(_RESERVED_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in _RESERVED_NETS)


def check_entry(entry: dict, index: int, *, strict_placeholder: bool) -> str:
    """Validate one peer entry; returns its ``peer_id``. Raises ``BootstrapPeersError``."""
    if not isinstance(entry, dict):
        raise BootstrapPeersError(f"peers[{index}] must be an object")
    missing = {"peer_id", "address", "roles"} - set(entry)
    if missing:
        raise BootstrapPeersError(f"peers[{index}] is missing {sorted(missing)}")

    peer_id = entry["peer_id"]
    if not isinstance(peer_id, str):
        raise BootstrapPeersError(f"peers[{index}].peer_id must be a string")
    try:
        crypto.address(peer_id)  # format only: lowercase hex of a 33-byte compressed point
    except ValueError as exc:
        raise BootstrapPeersError(f"peers[{index}].peer_id is not a well-formed public key: {exc}") from None

    address = entry["address"]
    if not isinstance(address, str):
        raise BootstrapPeersError(f"peers[{index}].address must be a string")
    try:
        host = _host_of(address)
    except ValueError as exc:
        raise BootstrapPeersError(f"peers[{index}].address {address!r} is malformed: {exc}") from None
    if strict_placeholder and not is_reserved_placeholder_host(host):
        raise BootstrapPeersError(
            f"peers[{index}].address {address!r} is not an RFC 2606/5737 placeholder host "
            f"(expected *.example, *.invalid, *.test, or a TEST-NET IP)"
        )

    roles = entry["roles"]
    if not isinstance(roles, list) or not roles:
        raise BootstrapPeersError(f"peers[{index}].roles must be a non-empty list")
    unknown = set(roles) - ALLOWED_ROLES
    if unknown:
        raise BootstrapPeersError(f"peers[{index}].roles has unknown role(s) {sorted(unknown)}")

    region = entry.get("region")
    if region is not None:
        try:
            check_region(region)
        except ValueError as exc:
            raise BootstrapPeersError(f"peers[{index}].region is invalid: {exc}") from None

    return peer_id


def check_bootstrap_peers(data: dict, *, strict_placeholder: bool = False) -> list[str]:
    """Validate the whole document. Returns the list of checked peer ids, or raises."""
    if not isinstance(data, dict):
        raise BootstrapPeersError("document must be a JSON object")
    missing = {"version", "network", "peers"} - set(data)
    if missing:
        raise BootstrapPeersError(f"document is missing top-level keys {sorted(missing)}")
    if data["version"] != 1:
        raise BootstrapPeersError(f"unsupported version {data['version']!r} (expected 1)")
    if not isinstance(data["network"], int) or isinstance(data["network"], bool) or data["network"] <= 0:
        raise BootstrapPeersError("network must be a positive integer (the web id)")
    peers = data["peers"]
    if not isinstance(peers, list) or not peers:
        raise BootstrapPeersError("peers must be a non-empty list")

    peer_ids = [
        check_entry(entry, i, strict_placeholder=strict_placeholder) for i, entry in enumerate(peers)
    ]
    duplicates = {pid for pid in peer_ids if peer_ids.count(pid) > 1}
    if duplicates:
        raise BootstrapPeersError(f"duplicate peer_id(s): {sorted(duplicates)}")
    return peer_ids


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
