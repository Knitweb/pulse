"""Region-aware bootstrap registry for Knitweb relay discovery.

Two parts:

* :class:`BootstrapRegistry` is a local, mutable cache. Nodes announce their relay
  URL, pubkey and region, and :meth:`~BootstrapRegistry.nearest_relays` ranks the
  relays by region. Timestamps are integer milliseconds, never floats. The backing
  store is an optional JSON file; without ``path`` the registry stays in memory.
* A **registry record** is a signed, CID-addressed list of relays, each with an
  optional coarse region. The publisher signs it like a ``node-profile``
  (:mod:`knitweb.p2p.owner`): secp256k1 ECDSA over the canonical bytes without
  ``sig``. Its CID is :func:`knitweb.core.canonical.cid` of the whole signed record.
  Each update names the record it replaces by CID in ``prev``, so the history of a
  registry can be audited (:func:`verify_chain`). A client checks a record against a
  publisher key it pins (:func:`verify_registry`), orders the relays with its own
  region first (:func:`order_relays`), and gives that list to
  :meth:`~knitweb.p2p.relay.RelayPool.from_urls`. The pool dials healthy relays in
  that order.

A region is self-declared and optional. Nothing here derives a region from an IP
address. In a registry record a region is a continent code, optionally followed by an
ISO 3166-1 alpha-2 country code: ``EU`` or ``EU-NL``. Nothing finer is accepted. The
continent comes first because AF, AN, AS, NA and SA are continent codes and also
country codes.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from ..core import canonical, crypto

__all__ = [
    "BootstrapRegistry",
    "CONTINENTS",
    "NS",
    "RECORD_TYPE",
    "check_region",
    "registry_record",
    "verify_registry",
    "verify_chain",
    "order_relays",
]

NS = "knitweb-bootstrap:v1"
RECORD_TYPE = "bootstrap-registry"
CONTINENTS = ("AF", "AN", "AS", "EU", "NA", "OC", "SA")
_REGION_RE = re.compile(r"(?:%s)(?:-[A-Z]{2})?" % "|".join(CONTINENTS))
_RECORD_KEYS = frozenset({"type", "ns", "version", "publisher", "entries", "prev", "created_at", "sig"})
_ENTRY_KEYS = frozenset({"relay_url", "region"})


def _ms_now() -> int:
    return int(time.time() * 1000)


def _region_rank(client: str | None, region: Any) -> int:
    """How many leading ``-``-separated segments ``region`` shares with ``client``.

    Case-insensitive. ``EU-NL`` against ``EU-NL`` is 2, against ``EU-DE`` 1, against
    ``NA-US`` or no region 0. Whole segments are compared, so ``NL`` and ``NO`` do not
    count as near.
    """
    if not isinstance(client, str) or not isinstance(region, str) or not client or not region:
        return 0
    rank = 0
    for a, b in zip(client.lower().split("-"), region.lower().split("-")):
        if a != b:
            break
        rank += 1
    return rank


class BootstrapRegistry:
    """In-memory relay registry with optional JSON persistence.

    Parameters
    ----------
    path:
        Path to the backing JSON file.  The file is read once on construction
        (if it exists) and written on every :meth:`announce` call.  Pass
        ``None`` (default) for a pure in-memory registry.
    """

    def __init__(self, path: str | None = None) -> None:
        self._path = path
        self._entries: list[dict[str, Any]] = []
        if path is not None:
            try:
                with open(path, encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, list):
                    self._entries = [
                        e for e in loaded
                        if isinstance(e, dict)
                        and isinstance(e.get("last_seen_ms"), int)
                    ]
            except (OSError, json.JSONDecodeError):
                pass

    def announce(self, relay_url: str, pubkey: str, region: str) -> None:
        """Register or refresh a relay entry.  Stamps ``last_seen_ms`` as an integer."""
        relay_url = relay_url.rstrip("/")
        for entry in self._entries:
            if entry.get("relay_url") == relay_url and entry.get("pubkey") == pubkey:
                entry["last_seen_ms"] = _ms_now()
                entry["region"] = region
                self._persist()
                return
        self._entries.append({
            "region": region,
            "relay_url": relay_url,
            "pubkey": pubkey,
            "last_seen_ms": _ms_now(),
        })
        self._persist()

    def nearest_relays(self, region: str, n: int = 3) -> list[str]:
        """Return up to ``n`` relay URLs nearest to ``region``.

        Nearness is the number of leading ``-``-separated region segments shared with
        ``region``, then ``last_seen_ms`` descending (freshest first).  All comparisons
        are purely integer or string — no float arithmetic.
        """
        def _score(entry: dict) -> tuple[int, int]:
            return (_region_rank(region, entry.get("region")), int(entry.get("last_seen_ms", 0)))

        sorted_entries = sorted(self._entries, key=_score, reverse=True)
        return [e["relay_url"] for e in sorted_entries[:n]]

    def prune(self, older_than_ms: int) -> int:
        """Remove entries not seen within the last ``older_than_ms`` milliseconds.

        Returns the number of entries removed.
        """
        cutoff = _ms_now() - older_than_ms
        before = len(self._entries)
        self._entries = [
            e for e in self._entries
            if int(e.get("last_seen_ms", 0)) >= cutoff
        ]
        removed = before - len(self._entries)
        if removed:
            self._persist()
        return removed

    def all_entries(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def _persist(self) -> None:
        if self._path is None:
            return
        try:
            with open(self._path, "w", encoding="utf-8") as fh:
                json.dump(self._entries, fh, indent=2)
        except OSError:
            pass


# -- signed registry record ---------------------------------------------------


def check_region(region: str) -> str:
    """``region`` in upper case if it is a coarse region tag, else ``ValueError``.

    A tag is a continent code (:data:`CONTINENTS`), optionally followed by ``-`` and an
    ISO 3166-1 alpha-2 country code: ``EU``, ``EU-NL``. Anything finer is refused.
    """
    if not isinstance(region, str):
        raise ValueError("region must be a string")
    tag = region.strip().upper()
    if _REGION_RE.fullmatch(tag) is None:
        raise ValueError(
            f"region must be a continent code, optionally with an ISO country "
            f"(e.g. EU or EU-NL), got {region!r}"
        )
    return tag


def _entry(item: str | dict) -> dict:
    """One registry entry ``{relay_url, region}`` in its canonical form; ``ValueError`` if invalid."""
    if isinstance(item, str):
        item = {"relay_url": item}
    if not isinstance(item, dict):
        raise ValueError("a registry entry is a relay URL or a {relay_url, region} map")
    url = item.get("relay_url")
    if not isinstance(url, str):
        raise ValueError("relay_url must be a string")
    url = url.rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"relay_url must be an http(s) base URL, got {url!r}")
    region = item.get("region")
    return {"relay_url": url, "region": None if region is None else check_region(region)}


def _entries(items: list) -> list[dict]:
    entries = [_entry(item) for item in items]
    if not entries:
        raise ValueError("a registry lists at least one relay")
    urls = [e["relay_url"] for e in entries]
    if len(set(urls)) != len(urls):
        raise ValueError("a registry lists each relay once")
    return entries


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def registry_record(
    publisher_priv: str,
    relays: list,
    *,
    created_at: int,
    prev: dict | None = None,
) -> dict:
    """A publisher-signed ``bootstrap-registry`` record listing ``relays``.

    ``relays`` are base URLs or ``{"relay_url", "region"}`` maps, in the publisher's
    order of preference; ``region`` is optional (:func:`check_region`). ``created_at``
    is in integer milliseconds. ``prev`` is the record this one replaces (``None`` for
    the first); it must be a valid record of the same publisher with an earlier
    ``created_at``, and the new record names it by CID.
    """
    publisher = crypto.public_from_private(publisher_priv)
    if not _is_int(created_at) or created_at < 0:
        raise ValueError("created_at must be a non-negative integer (ms)")
    if prev is not None:
        if not verify_registry(prev, publisher):
            raise ValueError("prev is not a valid registry record of this publisher")
        if created_at <= prev["created_at"]:
            raise ValueError("created_at must be later than prev's")
    body = {
        "type": RECORD_TYPE,
        "ns": NS,
        "version": 1,
        "publisher": publisher,
        "entries": _entries(relays),
        "prev": None if prev is None else canonical.cid(prev),
        "created_at": created_at,
    }
    return {**body, "sig": crypto.sign(publisher_priv, canonical.encode(body))}


def verify_registry(record: dict, publisher: str) -> bool:
    """True iff ``record`` is a well-formed registry signed by the pinned ``publisher`` key.

    ``publisher`` is the compressed secp256k1 public key hex the caller trusts, not the
    key the record names, so nobody else can publish a registry the caller accepts.
    Malformed input returns ``False`` and never raises.
    """
    try:
        if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
            return False
        if record["type"] != RECORD_TYPE or record["ns"] != NS:
            return False
        if not _is_int(record["version"]) or record["version"] != 1:
            return False
        if record["publisher"] != publisher:
            return False
        if not _is_int(record["created_at"]) or record["created_at"] < 0:
            return False
        if record["prev"] is not None and not isinstance(record["prev"], str):
            return False
        entries = record["entries"]
        if not isinstance(entries, list):
            return False
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
                return False
        if _entries(entries) != entries:
            return False
        unsigned = {k: v for k, v in record.items() if k != "sig"}
        return crypto.verify(publisher, canonical.encode(unsigned), record["sig"])
    except (AttributeError, TypeError, ValueError):  # CanonicalError is a ValueError
        return False


def verify_chain(records: list[dict], publisher: str) -> bool:
    """True iff every record verifies for ``publisher`` and each one replaces the one before.

    Replacing means: ``prev`` is the CID of the previous record and ``created_at`` is
    later. The first record's own ``prev`` is not followed, so a window of a longer
    history can be audited; start from a record with ``prev`` ``None`` to audit all of it.
    """
    if not records:
        return False
    for i, record in enumerate(records):
        if not verify_registry(record, publisher):
            return False
        if i and (
            record["prev"] != canonical.cid(records[i - 1])
            or record["created_at"] <= records[i - 1]["created_at"]
        ):
            return False
    return True


def order_relays(record: dict, region: str | None = None) -> list[str]:
    """The relay URLs of a verified registry ``record``, nearest ``region`` first.

    Same country first, then same continent, then the rest, which includes relays
    without a region. Within each group the publisher's order is kept, and without a
    ``region`` that order is returned unchanged. Verify the record first
    (:func:`verify_registry`).
    """
    entries = record["entries"]
    ranked = sorted(entries, key=lambda e: -_region_rank(region, e["region"]))
    return [e["relay_url"] for e in ranked]
