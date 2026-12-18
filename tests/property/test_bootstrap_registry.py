"""Signed, region-aware bootstrap registry records (#276).

A registry record lists relays with an optional coarse region, is signed by a pinned
publisher key, and names the record it replaces by CID. No test reaches a live relay.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from knitweb.core import canonical, crypto
from knitweb.p2p.bootstrap import (
    BootstrapRegistry,
    check_region,
    order_relays,
    registry_record,
    verify_chain,
    verify_registry,
)
from knitweb.p2p.relay import HttpPoster, RelayError, RelayPool
from knitweb.p2p.transport import PeerAddress

pytestmark = pytest.mark.property

PRIV, PUB = crypto.generate_keypair()
OTHER_PRIV, OTHER_PUB = crypto.generate_keypair()

RELAYS = [
    {"relay_url": "https://us.example", "region": "NA-US"},
    "https://plain.example",  # no region
    {"relay_url": "https://de.example", "region": "EU-DE"},
    {"relay_url": "https://nl.example/", "region": "eu-nl"},  # normalised when signed
    {"relay_url": "https://eu.example", "region": "EU"},
    {"relay_url": "https://sg.example", "region": "AS-SG"},
]


def _resign(record: dict, priv: str) -> dict:
    body = {k: v for k, v in record.items() if k != "sig"}
    return {**body, "sig": crypto.sign(priv, canonical.encode(body))}


def test_check_region_accepts_continent_and_country_only():
    assert check_region("EU") == "EU"
    assert check_region(" eu-nl ") == "EU-NL"
    assert check_region("NA-US") == "NA-US"
    # A bare country is refused: NA, SA, AS, AF and AN are continents and countries.
    for bad in ("NL", "EU-NL-NH", "eu-west", "XX", "EU-N", "EU-NLD", "", "EU-", "EU_NL"):
        with pytest.raises(ValueError):
            check_region(bad)
    with pytest.raises(ValueError):
        check_region(3)


def test_record_signs_verifies_and_survives_json():
    record = registry_record(PRIV, RELAYS, created_at=1_000)
    assert verify_registry(record, PUB)
    assert record["prev"] is None and record["publisher"] == PUB
    assert record["entries"][3] == {"relay_url": "https://nl.example", "region": "EU-NL"}
    assert record["entries"][1] == {"relay_url": "https://plain.example", "region": None}
    # bootstrap.json is JSON: the record survives a round trip with the same CID.
    loaded = json.loads(json.dumps(record))
    assert verify_registry(loaded, PUB)
    assert canonical.cid(loaded) == canonical.cid(record)


def test_only_the_pinned_publisher_is_accepted():
    record = registry_record(PRIV, RELAYS, created_at=1_000)
    assert not verify_registry(record, OTHER_PUB)
    # Someone else's own, validly signed registry is still not the pinned one.
    forged = registry_record(OTHER_PRIV, ["https://evil.example"], created_at=2_000)
    assert verify_registry(forged, OTHER_PUB)
    assert not verify_registry(forged, PUB)
    assert not verify_registry({**forged, "publisher": PUB}, PUB)


def test_tampered_or_malformed_records_are_rejected_without_raising():
    record = registry_record(PRIV, RELAYS, created_at=1_000)
    entries = [dict(e) for e in record["entries"]]
    entries[0]["region"] = "EU-NL"
    tampered = [
        {**record, "entries": entries},
        {**record, "created_at": 1_001},
        {**record, "prev": canonical.cid({"x": 1})},
        {**record, "extra": 1},
        {k: v for k, v in record.items() if k != "sig"},
        {**record, "sig": "zz"},
        {**record, "version": True},
    ]
    for bad in tampered:
        assert not verify_registry(bad, PUB)
    # Re-signed, but not in canonical form (lower-case region, trailing slash, finer region).
    for i, entry in enumerate(
        ({"relay_url": "https://a.example", "region": "eu"},
         {"relay_url": "https://a.example/", "region": None},
         {"relay_url": "https://a.example", "region": "EU-NL-NH"},
         {"relay_url": "https://a.example"},
         {"relay_url": "ftp://a.example", "region": None})
    ):
        assert not verify_registry(_resign({**record, "entries": [entry]}, PRIV), PUB), i
    for junk in (None, [], "x", {"type": "bootstrap-registry"}, {**record, "entries": "x"}):
        assert not verify_registry(junk, PUB)


def test_builder_refuses_invalid_input():
    with pytest.raises(ValueError):
        registry_record(PRIV, [], created_at=1)
    with pytest.raises(ValueError):
        registry_record(PRIV, ["https://a.example", "https://a.example/"], created_at=1)
    with pytest.raises(ValueError):
        registry_record(PRIV, ["5mart.ml"], created_at=1)
    with pytest.raises(ValueError):
        registry_record(PRIV, ["https://a.example"], created_at=1.5)
    first = registry_record(PRIV, ["https://a.example"], created_at=1_000)
    with pytest.raises(ValueError):  # prev must be later-replaced, not the same time
        registry_record(PRIV, ["https://b.example"], created_at=1_000, prev=first)
    other = registry_record(OTHER_PRIV, ["https://a.example"], created_at=1_000)
    with pytest.raises(ValueError):  # prev must be the same publisher's
        registry_record(PRIV, ["https://b.example"], created_at=2_000, prev=other)


def test_prev_chain_is_auditable():
    r0 = registry_record(PRIV, ["https://a.example"], created_at=1_000)
    r1 = registry_record(PRIV, ["https://a.example", "https://b.example"], created_at=2_000, prev=r0)
    r2 = registry_record(PRIV, ["https://b.example"], created_at=3_000, prev=r1)
    assert r1["prev"] == canonical.cid(r0) and r2["prev"] == canonical.cid(r1)
    assert verify_chain([r0, r1, r2], PUB)
    assert verify_chain([r1, r2], PUB)  # a window of the history
    assert not verify_chain([], PUB)
    assert not verify_chain([r0, r2], PUB)  # a skipped update
    assert not verify_chain([r1, r0], PUB)
    assert not verify_chain([r0, r1, r2], OTHER_PUB)
    # A successor that names its prev but is not later is refused.
    backdated = _resign({**r1, "created_at": 1_000}, PRIV)
    assert verify_registry(backdated, PUB)
    assert not verify_chain([r0, backdated], PUB)
    # Another publisher cannot continue this chain.
    hijack = _resign({**r1, "publisher": OTHER_PUB}, OTHER_PRIV)
    assert not verify_chain([r0, hijack], PUB)


def test_order_relays_same_country_then_continent_then_rest():
    record = registry_record(PRIV, RELAYS, created_at=1_000)
    us, plain, de, nl, eu, sg = (e["relay_url"] for e in record["entries"])
    assert order_relays(record, "EU-NL") == [nl, de, eu, us, plain, sg]
    assert order_relays(record, "eu-nl") == [nl, de, eu, us, plain, sg]
    assert order_relays(record, "EU") == [de, nl, eu, us, plain, sg]
    assert order_relays(record, "NA") == [us, plain, de, nl, eu, sg]
    assert order_relays(record, "OC-AU") == [us, plain, de, nl, eu, sg]
    assert order_relays(record) == [us, plain, de, nl, eu, sg]  # no region: publisher order


def test_cache_ranks_whole_region_segments():
    # Character prefixes would put EU-NL nearer to EU-NO than EU-SE (shared "EU-N").
    # Whole segments make both "same continent", so the fresher one leads.
    reg = BootstrapRegistry()
    reg.announce("https://nl.example", "pub1", "EU-NL")
    reg.announce("https://se.example", "pub2", "EU-SE")
    reg._entries[0]["last_seen_ms"] -= 10  # NL is older
    assert reg.nearest_relays("EU-NO", n=2) == ["https://se.example", "https://nl.example"]
    assert reg.nearest_relays("eu-nl", n=1) == ["https://nl.example"]


class _SendLog(HttpPoster):
    """Stub relays that accept every frame and never deliver a reply."""

    def __init__(self) -> None:
        super().__init__()
        self.sends: list[str] = []

    async def post(self, url: str, payload: dict) -> dict:
        base, _, endpoint = url.partition("/api/relay/")
        if endpoint == "send":
            self.sends.append(base)
            return {"ok": True}
        return {"messages": []}


def test_ordered_relays_feed_a_relay_pool_same_region_first():
    record = registry_record(PRIV, RELAYS, created_at=1_000)
    urls = order_relays(record, "EU-NL")
    log = _SendLog()
    pool = RelayPool.from_urls(urls, mailbox="me", poster=log, fanout=2, timeout_s=0.05)
    assert [r.base_url for r in pool.relays] == urls
    assert pool.local_address().params["base_url"] == "https://nl.example"

    async def dial():
        try:
            with pytest.raises(RelayError):
                await pool.dial(PeerAddress(transport="relay", params={"mailbox": "peer"}), {"x": 1})
        finally:
            await pool.close()

    asyncio.run(dial())
    # The first fanout batch goes to the same-country and the same-continent relay.
    assert set(log.sends[:2]) == {"https://nl.example", "https://de.example"}
    assert set(log.sends[2:4]) == {"https://eu.example", "https://us.example"}
    assert sorted(log.sends) == sorted(urls)
