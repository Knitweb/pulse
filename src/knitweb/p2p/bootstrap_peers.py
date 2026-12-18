"""Schema for a bootstrap-peers file: where a client finds its *initial peers* (#400, #481).

A list of ``{peer_id, address, roles}`` entries an operator hands a new node
(``testnet/bootstrap_peers.example.json`` is the template, checked by
``tools/check_bootstrap_peers.py``). This module holds the one validator both that offline
script and ``pulse node --bootstrap-peers`` call, so the two can never silently drift on what
counts as a well-formed bootstrap-peers file — and the daemon's own address/key parsers
(:func:`~knitweb.p2p.transport.parse_peer_address`, :func:`knitweb.core.crypto.address`,
:func:`~knitweb.p2p.bootstrap.check_region`) decide every check, so this validator accepts
exactly what the daemon accepts.

This is deliberately a different, narrower thing than :mod:`knitweb.p2p.bootstrap`'s
*bootstrap-registry*: that is a publisher-**signed** list of relay URLs a node's relay pool
picks up (region-ranked). A bootstrap-peers file has no signature field at all — it is a flat,
unsigned list of candidate peers of any role (witness/checkpoint/relay), the way a new node
finds out who to *dial first*, not something a node trusts blindly for anything beyond "try
reaching this address". Callers that need an authenticated identity (a witness/checkpoint
peer counted toward quorum) always identify a peer by a key they were separately given
(``--witness``), never by an unauthenticated ``peer_id`` in this file.
"""

from __future__ import annotations

import ipaddress

from ..core import crypto
from .bootstrap import check_region
from .transport import PeerAddress, parse_peer_address, parse_peer_uri, parse_addr

__all__ = [
    "ALLOWED_ROLES",
    "BootstrapPeersError",
    "is_reserved_placeholder_host",
    "check_entry",
    "check_bootstrap_peers",
    "peer_address_of",
]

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
    host, _port = parse_addr(address)  # HOST:PORT; raises ValueError if malformed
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


def peer_address_of(entry: dict) -> PeerAddress:
    """``entry["address"]`` as a dialable :class:`PeerAddress`.

    Call only on an entry :func:`check_entry` has already accepted — this does no validation
    of its own beyond what parsing the address requires.
    """
    return parse_peer_address(entry["address"])
