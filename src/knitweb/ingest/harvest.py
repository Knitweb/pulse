"""Harvesting: spiders that keep reading the open web, competition listings and old books.

A harvesting spider turns what it reads into *harvest records*: small, float-free,
content-addressed statements of who wrote what, where it was found and when. The
record carries provenance only; the text itself is addressed by ``content_sha256``
and travels as a blob. See ``docs/HARVEST.md``.

Three rules shape this module:

* **Anchored identities.** A thing that was read (a page, a competition, a book
  chunk) has one ``anchor`` that depends only on *where it is*, never on what it
  said that day. Re-reading yields a new record under the same anchor, so merges
  of two spiders' work keep identities intact.
* **Epistemic dimension instead of trust by default.** Every record says whether
  it states a fact, a category or a concept. A harvest record is a claim by the
  harvester; it earns nothing by itself and becomes knowledge only through the
  usual verification states (received, sampled, final).
* **Politeness is not optional.** One request at a time per host, a minimum
  interval, robots rules obeyed, and a host that answers 403 or 429 is left
  alone until its block expires. There is no code path that works around a
  refusal.

Nothing here opens a socket. Fetching is an injected callable so the scheduler,
the gate and the records stay deterministic and testable.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterator
from urllib.parse import urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from ..core import canonical

__all__ = [
    "SourceKind",
    "Epistemic",
    "HarvestError",
    "HarvestRecord",
    "anchor_of",
    "normalise_locator",
    "HostGate",
    "Frontier",
    "ReadingCursor",
    "harvest_web",
    "harvest_competitions",
    "read_book",
    "OPEN_LICENCES",
]

USER_AGENT = "knitweb-harvester"

# Licences under which a whole text may be copied into the fabric. Anything else
# is recorded by reference only (locator, title, author), without its content.
OPEN_LICENCES = frozenset({"public-domain", "cc0", "cc-by", "cc-by-sa"})


class SourceKind(str, Enum):
    WEB = "web"
    COMPETITION = "competition"
    BOOK = "book"


class Epistemic(str, Enum):
    """What kind of thing a record states (its epistemic dimension)."""

    FACT = "fact"          # something observed: a page said this at that time
    CATEGORY = "category"  # a grouping used by a source: tag, shelf, metric family
    CONCEPT = "concept"    # a meaning shared across sources; set by curation, not by a harvester


class HarvestError(ValueError):
    """Raised when a record or a harvesting step breaks a rule of this module."""


def normalise_locator(kind: SourceKind, locator: str) -> str:
    """One spelling per place, so two spiders derive the same anchor."""
    loc = locator.strip()
    if not loc:
        raise HarvestError("empty locator")
    if kind is SourceKind.WEB:
        u = urlsplit(loc)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise HarvestError(f"not a web address: {locator!r}")
        host = u.hostname.lower()
        if u.port and u.port not in (80, 443):
            host = f"{host}:{u.port}"
        return urlunsplit((u.scheme, host, u.path or "/", u.query, ""))  # fragment dropped
    return loc.lower()


def anchor_of(kind: SourceKind, locator: str) -> str:
    """Identity of the place that was read. Independent of content, author and time."""
    return canonical.cid({"kind": "harvest-anchor", "source": kind.value, "locator": normalise_locator(kind, locator)})


@dataclass(frozen=True)
class HarvestRecord:
    """Provenance of one reading. All times are whole seconds since the Unix epoch (UTC)."""

    source: SourceKind
    locator: str
    harvester: str            # DID or public key of the spider that read it
    retrieved_at: int
    content_sha256: str       # hex digest of the bytes that were read
    epistemic: Epistemic = Epistemic.FACT
    author: str = ""          # as stated by the source; empty when the source names none
    publisher: str = ""
    published_at: int = 0     # 0 when the source gives no publication time
    licence: str = ""
    lang: str = ""
    title: str = ""
    part: int = 0             # chunk number within a book, 0 otherwise
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "locator", normalise_locator(self.source, self.locator))
        object.__setattr__(self, "tags", tuple(sorted({t.strip().lower() for t in self.tags if t and t.strip()})))
        for name in ("retrieved_at", "published_at", "part"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise HarvestError(f"{name} must be a non-negative integer")
        if not self.harvester:
            raise HarvestError("a harvest record needs its harvester")
        if len(self.content_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.content_sha256):
            raise HarvestError("content_sha256 must be a lower-case hex SHA-256 digest")
        if self.published_at > self.retrieved_at:
            raise HarvestError("published after it was retrieved")
        if self.epistemic is Epistemic.CONCEPT:
            raise HarvestError("a harvester states facts and categories; concepts come from curation")

    @property
    def anchor(self) -> str:
        return anchor_of(self.source, self.locator)

    def to_record(self) -> dict:
        return {
            "kind": "harvest",
            "anchor": self.anchor,
            "source": self.source.value,
            "locator": self.locator,
            "part": self.part,
            "harvester": self.harvester,
            "retrieved_at": self.retrieved_at,
            "content_sha256": self.content_sha256,
            "epistemic": self.epistemic.value,
            "author": self.author,
            "publisher": self.publisher,
            "published_at": self.published_at,
            "licence": self.licence,
            "lang": self.lang,
            "title": self.title,
            "tags": list(self.tags),
        }

    def cid(self) -> str:
        return canonical.cid(self.to_record())

    @property
    def may_carry_content(self) -> bool:
        return self.licence in OPEN_LICENCES


# ---------------------------------------------------------------- politeness

@dataclass
class _Host:
    busy: bool = False
    next_at: int = 0
    blocked_until: int = 0
    robots: RobotFileParser | None = None


class HostGate:
    """Decides whether a spider may ask a host something now.

    ``min_interval`` seconds between requests, one request in flight per host, and
    a refusal (403, 429) or server error closes the host for ``block_seconds``,
    doubled each time it happens again in a row.
    """

    def __init__(self, *, min_interval: int = 10, block_seconds: int = 3600, max_block: int = 7 * 86400) -> None:
        self.min_interval, self.block_seconds, self.max_block = min_interval, block_seconds, max_block
        self._hosts: dict[str, _Host] = {}
        self._strikes: dict[str, int] = {}

    def _h(self, host: str) -> _Host:
        return self._hosts.setdefault(host.lower(), _Host())

    def set_robots(self, host: str, text: str) -> None:
        rp = RobotFileParser()
        rp.parse(text.splitlines())
        self._h(host).robots = rp

    def knows_robots(self, host: str) -> bool:
        return self._h(host).robots is not None

    def allowed_by_robots(self, url: str) -> bool:
        """False until the host's robots rules were read: no rules known means no fetch."""
        rp = self._h(urlsplit(url).netloc).robots
        return bool(rp and rp.can_fetch(USER_AGENT, url))

    def may_ask(self, host: str, now: int) -> bool:
        h = self._h(host)
        return not h.busy and now >= h.next_at and now >= h.blocked_until

    def begin(self, host: str, now: int) -> None:
        if not self.may_ask(host, now):
            raise HarvestError(f"{host}: not allowed to ask now")
        self._h(host).busy = True

    def end(self, host: str, status: int, now: int) -> None:
        h = self._h(host)
        h.busy = False
        h.next_at = now + self.min_interval
        if status in (403, 429) or status >= 500:
            n = self._strikes.get(host.lower(), 0)
            h.blocked_until = now + min(self.block_seconds << n, self.max_block)
            self._strikes[host.lower()] = n + 1
        elif 200 <= status < 400:
            self._strikes.pop(host.lower(), None)

    def blocked_until(self, host: str) -> int:
        return self._h(host).blocked_until


class Frontier:
    """What is still to be read, each place once, in the order it was found."""

    def __init__(self) -> None:
        self._queue: list[tuple[SourceKind, str]] = []
        self._seen: set[str] = set()

    def add(self, kind: SourceKind, locator: str) -> bool:
        loc = normalise_locator(kind, locator)
        a = anchor_of(kind, loc)
        if a in self._seen:
            return False
        self._seen.add(a)
        self._queue.append((kind, loc))
        return True

    def __len__(self) -> int:
        return len(self._queue)

    def take(self, gate: HostGate, now: int) -> tuple[SourceKind, str] | None:
        """First queued place whose host may be asked now; None when all must wait."""
        for i, (kind, loc) in enumerate(self._queue):
            host = urlsplit(loc).netloc if kind is SourceKind.WEB else kind.value
            if gate.may_ask(host, now) and (kind is not SourceKind.WEB or gate.allowed_by_robots(loc) or not gate.knows_robots(host)):
                return self._queue.pop(i)
        return None


# ---------------------------------------------------------------- the three readers

Fetch = Callable[[str], tuple[int, bytes]]  # url -> (status, body); the only place a socket may live


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def harvest_web(url: str, *, gate: HostGate, fetch: Fetch, harvester: str, now: int, **meta) -> tuple[HarvestRecord, bytes] | None:
    """Read one page. Returns None when robots rules, the gate or the host say no."""
    url = normalise_locator(SourceKind.WEB, url)
    u = urlsplit(url)
    host = u.netloc
    if not gate.may_ask(host, now):
        return None
    if not gate.knows_robots(host):
        gate.begin(host, now)
        status, body = fetch(urlunsplit((u.scheme, host, "/robots.txt", "", "")))
        gate.end(host, status if status != 404 else 200, now)
        if status == 404:
            gate.set_robots(host, "")                       # no file: nothing is disallowed
        elif 200 <= status < 300:
            gate.set_robots(host, body.decode("utf-8", "replace"))
        else:
            gate.set_robots(host, "User-agent: *\nDisallow: /")  # unreadable rules: stay out
        return None                                          # the page itself waits for the interval
    if not gate.allowed_by_robots(url):
        return None
    gate.begin(host, now)
    status, body = fetch(url)
    gate.end(host, status, now)
    if not 200 <= status < 300:
        return None
    return HarvestRecord(SourceKind.WEB, url, harvester, now, _sha(body), **meta), body


def harvest_competitions(listing: list[dict], *, harvester: str, now: int, publisher: str = "kaggle") -> Iterator[HarvestRecord]:
    """Records for competition listings as returned by the platform's own API client.

    Only the public description is recorded: name, deadline, category, metric and
    tags. Competition data and other people's notebooks are not copied; they stay
    under the rules each participant accepted.
    """
    for c in sorted(listing, key=lambda c: str(c.get("ref", ""))):
        ref = str(c.get("ref", "")).strip()
        if not ref:
            continue
        body = canonical.encode({k: c[k] for k in sorted(c) if isinstance(c[k], (str, int)) and not isinstance(c[k], bool)})
        tags = tuple(str(t) for t in c.get("tags", ())) + tuple(str(c[k]) for k in ("category", "metric") if c.get(k))
        yield HarvestRecord(
            SourceKind.COMPETITION, f"{publisher}:{ref}", harvester, now, _sha(body),
            epistemic=Epistemic.FACT, publisher=publisher, title=str(c.get("title", "")),
            published_at=min(int(c.get("opened_at", 0) or 0), now), tags=tags,
        )


@dataclass
class ReadingCursor:
    """Where a spider is in a book, so reading resumes after a restart."""

    book: str
    offset: int = 0
    part: int = 0
    done: bool = False
    history: list[str] = field(default_factory=list)  # CIDs of the records written so far


def read_book(text: bytes, cursor: ReadingCursor, *, harvester: str, now: int, licence: str, chunk: int = 4096,
              author: str = "", title: str = "", published_at: int = 0, lang: str = "") -> tuple[HarvestRecord, bytes] | None:
    """Read the next part of a book. Only books under an open licence are read in full."""
    if licence not in OPEN_LICENCES:
        raise HarvestError(f"{cursor.book}: licence {licence!r} does not allow copying the text")
    if cursor.done or cursor.offset >= len(text):
        cursor.done = True
        return None
    end = min(cursor.offset + chunk, len(text))
    if end < len(text):                                   # break on a paragraph, else a line, else the hard limit
        for sep in (b"\n\n", b"\n"):
            cut = text.rfind(sep, cursor.offset + chunk // 2, end)
            if cut > 0:
                end = cut + len(sep)
                break
    part = text[cursor.offset:end]
    rec = HarvestRecord(SourceKind.BOOK, cursor.book, harvester, now, _sha(part), author=author, title=title,
                        published_at=published_at, licence=licence, lang=lang, part=cursor.part + 1)
    cursor.offset, cursor.part = end, cursor.part + 1
    cursor.done = end >= len(text)
    cursor.history.append(rec.cid())
    return rec, part
