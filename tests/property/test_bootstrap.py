"""BootstrapRegistry: region-aware relay discovery, integer timestamps, prune."""

from __future__ import annotations

import json
from urllib.parse import urlparse

import pytest

from knitweb.p2p.bootstrap import BootstrapRegistry


@pytest.mark.property
def test_bootstrap_announce_and_nearest_basic():
    reg = BootstrapRegistry()
    reg.announce("https://eu-west.example.com", "pub1", "eu-west")
    reg.announce("https://us-east.example.com", "pub2", "us-east")

    result = reg.nearest_relays("eu-west", n=2)
    assert len(result) <= 2
    first = urlparse(result[0])
    assert first.scheme == "https"
    assert first.hostname == "eu-west.example.com"


@pytest.mark.property
def test_bootstrap_last_seen_is_integer():
    reg = BootstrapRegistry()
    reg.announce("https://r1.example.com", "pub1", "eu")
    entries = reg.all_entries()
    assert len(entries) == 1
    assert isinstance(entries[0]["last_seen_ms"], int)
    assert "." not in str(entries[0]["last_seen_ms"])


@pytest.mark.property
def test_bootstrap_nearest_returns_at_most_n():
    reg = BootstrapRegistry()
    for i in range(5):
        reg.announce(f"https://r{i}.example.com", f"pub{i}", "eu")
    result = reg.nearest_relays("eu", n=3)
    assert len(result) <= 3


@pytest.mark.property
def test_bootstrap_prune_removes_stale(tmp_path):
    reg = BootstrapRegistry()
    # Inject a stale entry manually
    reg._entries.append({
        "region": "ap",
        "relay_url": "https://old.example.com",
        "pubkey": "oldpub",
        "last_seen_ms": 1000,  # epoch + 1s — definitely stale
    })
    reg.announce("https://fresh.example.com", "freshpub", "eu")
    removed = reg.prune(older_than_ms=1_000_000_000_000)  # prune anything older than 1B ms from now
    assert removed == 1
    hosts = {urlparse(e["relay_url"]).hostname for e in reg.all_entries()}
    assert hosts == {"fresh.example.com"}


@pytest.mark.property
def test_bootstrap_persists_to_json(tmp_path):
    path = str(tmp_path / "bootstrap.json")
    reg = BootstrapRegistry(path=path)
    reg.announce("https://r1.example.com", "pub1", "eu")

    # Load fresh instance from the same file
    reg2 = BootstrapRegistry(path=path)
    entries = reg2.all_entries()
    assert len(entries) == 1
    assert entries[0]["relay_url"] == "https://r1.example.com"
    assert isinstance(entries[0]["last_seen_ms"], int)


@pytest.mark.property
def test_bootstrap_sort_is_stable_on_ties():
    reg = BootstrapRegistry()
    urls = [f"https://r{i}.example.com" for i in range(3)]
    for i, url in enumerate(urls):
        reg.announce(url, f"pub{i}", "EU")
    for entry in reg._entries:
        entry["last_seen_ms"] = 5_000  # same region and same time: a full tie
    assert reg.nearest_relays("EU", n=3) == urls


@pytest.mark.property
def test_bootstrap_loader_drops_non_integer_last_seen(tmp_path):
    path = tmp_path / "bootstrap.json"
    path.write_text(json.dumps([
        {"region": "EU", "relay_url": "https://float.example.com", "pubkey": "p1", "last_seen_ms": 1.5},
        {"region": "EU", "relay_url": "https://bool.example.com", "pubkey": "p2", "last_seen_ms": True},
        {"region": "EU", "relay_url": "https://int.example.com", "pubkey": "p3", "last_seen_ms": 7},
    ]))
    entries = BootstrapRegistry(path=str(path)).all_entries()
    assert [e["relay_url"] for e in entries] == ["https://int.example.com"]
    assert all(type(e["last_seen_ms"]) is int for e in entries)
