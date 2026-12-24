"""Property tests for harvesting: anchors, politeness, competitions and book reading."""

from __future__ import annotations

import pytest

from knitweb.ingest.harvest import (
    Epistemic, Frontier, HarvestError, HarvestRecord, HostGate, ReadingCursor, SourceKind,
    anchor_of, harvest_competitions, harvest_web, read_book,
)

SHA = "ab" * 32
ME = "did:key:zSpider"


def rec(**kw):
    base = dict(source=SourceKind.WEB, locator="https://Example.org/a#top", harvester=ME, retrieved_at=1000, content_sha256=SHA)
    base.update(kw)
    return HarvestRecord(**base)


@pytest.mark.property
def test_anchor_depends_on_place_only():
    a, b = rec(), rec(locator="https://example.org/a", retrieved_at=2000, content_sha256="cd" * 32, author="x")
    assert a.anchor == b.anchor == anchor_of(SourceKind.WEB, "HTTPS://EXAMPLE.ORG/a")
    assert a.cid() != b.cid()
    assert rec(locator="https://example.org/b").anchor != a.anchor


@pytest.mark.property
def test_record_is_canonical_and_order_free():
    assert rec(tags=("B", "a", "a ")).cid() == rec(tags=("a", "b")).cid()
    assert all(not isinstance(v, float) for v in rec().to_record().values())


@pytest.mark.property
@pytest.mark.parametrize("bad", [
    dict(retrieved_at=1.5), dict(retrieved_at=-1), dict(harvester=""), dict(content_sha256="xyz"),
    dict(published_at=2000), dict(epistemic=Epistemic.CONCEPT), dict(locator="ftp://example.org/a"), dict(locator=" "),
])
def test_record_rejects(bad):
    with pytest.raises(HarvestError):
        rec(**bad)


def site(pages, robots=(200, b"User-agent: *\nDisallow: /private\n")):
    calls = []
    def fetch(url):
        calls.append(url)
        if url.endswith("/robots.txt"):
            return robots
        return pages.get(url, (404, b""))
    return fetch, calls


@pytest.mark.property
def test_web_reads_robots_first_and_waits_between_requests():
    fetch, calls = site({"https://example.org/a": (200, b"hello")})
    g = HostGate(min_interval=10)
    assert harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=0) is None
    assert calls == ["https://example.org/robots.txt"]
    assert harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=5) is None   # too soon
    r, body = harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=10, author="A. Writer")
    assert body == b"hello" and r.author == "A. Writer" and len(calls) == 2


@pytest.mark.property
def test_web_obeys_disallow_and_unreadable_rules():
    fetch, calls = site({"https://example.org/private/x": (200, b"secret")})
    g = HostGate(min_interval=0)
    harvest_web("https://example.org/private/x", gate=g, fetch=fetch, harvester=ME, now=0)
    assert harvest_web("https://example.org/private/x", gate=g, fetch=fetch, harvester=ME, now=1) is None
    assert len(calls) == 1                                    # the page was never asked for
    fetch2, calls2 = site({"https://b.org/": (200, b"x")}, robots=(401, b""))
    g2 = HostGate(min_interval=0, block_seconds=0)
    harvest_web("https://b.org/", gate=g2, fetch=fetch2, harvester=ME, now=0)
    assert harvest_web("https://b.org/", gate=g2, fetch=fetch2, harvester=ME, now=1) is None and len(calls2) == 1


@pytest.mark.property
def test_refusal_closes_the_host_and_doubles():
    fetch, calls = site({"https://example.org/a": (429, b"")})
    g = HostGate(min_interval=0, block_seconds=100)
    harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=0)
    assert harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=1) is None
    assert g.blocked_until("example.org") == 101
    n = len(calls)
    assert harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=50) is None and len(calls) == n
    harvest_web("https://example.org/a", gate=g, fetch=fetch, harvester=ME, now=101)
    assert g.blocked_until("example.org") == 301             # second refusal in a row: twice as long


@pytest.mark.property
def test_one_request_in_flight_per_host():
    g = HostGate(min_interval=0)
    g.begin("example.org", 0)
    assert not g.may_ask("example.org", 0) and g.may_ask("other.org", 0)
    with pytest.raises(HarvestError):
        g.begin("example.org", 0)


@pytest.mark.property
def test_frontier_dedups_and_skips_waiting_hosts():
    f, g = Frontier(), HostGate(min_interval=10)
    assert f.add(SourceKind.WEB, "https://a.org/1") and not f.add(SourceKind.WEB, "https://A.org/1#x")
    f.add(SourceKind.WEB, "https://b.org/1")
    g.begin("a.org", 0)
    g.end("a.org", 200, 0)
    assert f.take(g, 1) == (SourceKind.WEB, "https://b.org/1")
    assert f.take(g, 1) is None and len(f) == 1
    assert f.take(g, 10) == (SourceKind.WEB, "https://a.org/1")


@pytest.mark.property
def test_competitions_are_deterministic_and_metadata_only():
    listing = [{"ref": "Frontier-B", "title": "B", "category": "Research", "metric": "AUC", "opened_at": 500, "prize": 1.5},
               {"ref": "frontier-a", "title": "A", "tags": ["Chemistry"], "opened_at": 9999}, {"title": "no ref"}]
    out = list(harvest_competitions(listing, harvester=ME, now=1000))
    assert [r.locator for r in out] == ["kaggle:frontier-b", "kaggle:frontier-a"]
    assert out[0].tags == ("auc", "research") and out[1].published_at == 1000
    assert [r.cid() for r in out] == [r.cid() for r in harvest_competitions(list(reversed(listing)), harvester=ME, now=1000)]


@pytest.mark.property
def test_book_reading_resumes_and_covers_every_byte():
    text = b"\n\n".join(b"Paragraph %d. " % i + b"x" * 300 for i in range(40))
    c, parts = ReadingCursor("gutenberg:1234"), []
    for now in range(1000):
        if now == 3:                                         # a restart: the cursor is all that survives
            c = ReadingCursor(c.book, c.offset, c.part, c.done, list(c.history))
        got = read_book(text, c, harvester=ME, now=now, licence="public-domain", chunk=1000, author="W. D. Gann", published_at=0)
        if got is None:
            break
        parts.append(got)
    assert b"".join(p for _, p in parts) == text and c.done
    assert [r.part for r, _ in parts] == list(range(1, len(parts) + 1))
    assert len({r.anchor for r, _ in parts}) == 1 and len(set(c.history)) == len(parts)
    assert all(p.endswith(b"\n\n") for _, p in parts[:-1])


@pytest.mark.property
def test_book_under_closed_licence_is_not_read():
    with pytest.raises(HarvestError):
        read_book(b"text", ReadingCursor("isbn:1"), harvester=ME, now=1, licence="all-rights-reserved")
    assert not rec(licence="").may_carry_content and rec(licence="cc0").may_carry_content
