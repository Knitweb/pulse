"""``testnet/bootstrap_peers.example.json`` and ``tools/check_bootstrap_peers.py`` (#400).

The validator never resolves a hostname or opens a socket — every check here is pure string
parsing reusing the daemon's own key/address/region parsers. These tests exercise both the
shipped example file (must pass, including the strict placeholder-host check) and the
validator's own failure modes (malformed key, bad address, unknown role, duplicate peer id).
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from tools.check_bootstrap_peers import (
    BootstrapPeersError,
    check_bootstrap_peers,
    is_reserved_placeholder_host,
)

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "testnet" / "bootstrap_peers.example.json"


def _load_example() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def test_example_file_is_valid_and_fully_placeholder():
    data = _load_example()
    peer_ids = check_bootstrap_peers(data, strict_placeholder=True)
    assert len(peer_ids) == len(data["peers"]) == 3
    assert len(set(peer_ids)) == 3


def test_validator_never_touches_the_network(monkeypatch):
    """A call to any resolver/socket constructor during validation is a bug, not a feature."""
    def _boom(*_a, **_kw):
        raise AssertionError("bootstrap-peers validation must never touch the network")

    monkeypatch.setattr(socket, "getaddrinfo", _boom)
    monkeypatch.setattr(socket, "socket", _boom)
    check_bootstrap_peers(_load_example(), strict_placeholder=True)


@pytest.mark.parametrize("host", ["example.com", "203.0.114.5", "localhost"])
def test_non_placeholder_hosts_fail_strict_mode(host):
    assert is_reserved_placeholder_host(host) is False


@pytest.mark.parametrize(
    "host", ["bootstrap.example", "bootstrap.invalid", "bootstrap.test", "192.0.2.1", "203.0.113.9"]
)
def test_rfc2606_and_test_net_hosts_pass_strict_mode(host):
    assert is_reserved_placeholder_host(host) is True


def test_bad_peer_id_is_rejected():
    data = _load_example()
    data["peers"][0]["peer_id"] = "not-a-key"
    with pytest.raises(BootstrapPeersError, match="peer_id"):
        check_bootstrap_peers(data)


def test_bad_address_is_rejected():
    data = _load_example()
    data["peers"][0]["address"] = "no-port-here"
    with pytest.raises(BootstrapPeersError, match="address"):
        check_bootstrap_peers(data)


def test_unknown_role_is_rejected():
    data = _load_example()
    data["peers"][0]["roles"] = ["nonexistent-role"]
    with pytest.raises(BootstrapPeersError, match="role"):
        check_bootstrap_peers(data)


def test_duplicate_peer_id_is_rejected():
    data = _load_example()
    data["peers"][1]["peer_id"] = data["peers"][0]["peer_id"]
    with pytest.raises(BootstrapPeersError, match="duplicate"):
        check_bootstrap_peers(data)


def test_live_looking_host_fails_strict_placeholder_check():
    data = _load_example()
    data["peers"][0]["address"] = "5mart.ml:9100"
    with pytest.raises(BootstrapPeersError, match="placeholder"):
        check_bootstrap_peers(data, strict_placeholder=True)
