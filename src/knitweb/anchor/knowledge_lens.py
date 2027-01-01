"""A read-only Lens over a :class:`~knitweb.anchor.knowledge_asset.VersionedKnowledgeGraph`.

The graph holds signed, versioned Knowledge Assets; this module makes them *askable*.
Wire it into an app with ``App.set_lens(build_lens(graph))`` and ``/interpret`` answers::

    assets                               a page of assets: identity, head revision, UAL
    assets kind=quantum-circuit          filter by kind and/or author (author=pls1…)
    assets limit=500 after=<cursor>      page size (default 100, at most 1000) and cursor
    asset   <base | UAL>                 the head state of one asset
    history <base | UAL> [limit= after=] a page of states, from revision ``after``
    verify  <base | UAL>                 re-check the whole lineage, signatures included

Every answer is bounded. Listings come a page at a time, in publication order, with a
``next`` cursor to pass back as ``after`` (absent on the last page) — so the cost of a
query depends on the page asked for, not on how many assets or revisions exist. ``verify``
checks every signature and therefore refuses lineages longer than ``MAX_VERIFY``.

An asset is named by its ``base`` (a content id) or by its base UAL, optionally followed
by ``/<revision>``. With a revision, ``asset`` returns that one state; ``history`` and
``verify`` always cover the whole asset, and require a named revision to exist. A
reference that is malformed, or names a revision the asset does not have, is an error —
it never quietly falls back to the head.

The lens never mutates the graph and never raises: a malformed or unknown query returns
``{"error": …}``. Every answer is built from fresh copies, so a caller cannot reach what
the graph holds. ``verify`` re-runs :func:`~knitweb.anchor.knowledge_asset.verify_chain`
on what the graph returns, so a reader does not have to take the graph's word for it.
"""

from __future__ import annotations

from collections.abc import Mapping

from .knowledge_asset import MAX_PAGE, DKG_NAMESPACE, VersionedKnowledgeGraph, verify_chain

__all__ = ["build_lens", "query_graph", "DEFAULT_PAGE", "MAX_VERIFY"]

_PREFIX = f"{DKG_NAMESPACE}/"
_FILTERS = ("kind", "author")
DEFAULT_PAGE = 100
MAX_VERIFY = 10_000      # the longest lineage ``verify`` will re-check in one query


def _uint(text: str) -> "int | None":
    """A canonical ASCII non-negative integer that fits a uint64, else None."""
    if not (0 < len(text) <= 20 and text.isascii() and text.isdigit()
            and str(int(text)) == text):
        return None
    return int(text)


def _options(tokens, allowed) -> "dict[str, str] | str":
    """Parse ``key=value`` tokens; return the map, or an error message."""
    out: dict[str, str] = {}
    for tok in tokens:
        key, sep, val = tok.partition("=")
        if not sep or key not in allowed or not val or key in out:
            return f"unknown filter: {tok}"
        out[key] = val
    return out


def _paging(opts: dict) -> "tuple[int, int] | str":
    limit = _uint(opts["limit"]) if "limit" in opts else DEFAULT_PAGE
    after = _uint(opts["after"]) if "after" in opts else 0
    if limit is None or not 1 <= limit <= MAX_PAGE:
        return f"limit must be 1..{MAX_PAGE}"
    if after is None:
        return "after must be a cursor from a previous answer"
    return limit, after


def _parse_ref(ref: str) -> "tuple[str, int | None] | None":
    """Split an asset reference into ``(base, revision)``; None if it is malformed.

    Accepted spellings, and nothing else: ``<base>``, ``<base>/<revision>``, and either
    of those behind the UAL prefix. The revision must be ASCII digits in canonical form
    (no sign, no leading zero) and fit a uint64. Extra path segments, empty segments and
    any other suffix are malformed — a reference never quietly degrades to "the head".
    """
    body = ref[len(_PREFIX):] if ref.startswith(_PREFIX) else ref
    parts = body.split("/")
    if not parts[0] or len(parts) > 2:
        return None
    if len(parts) == 1:
        return parts[0], None
    rev = parts[1]
    if not (0 < len(rev) <= 20 and rev.isascii() and rev.isdigit()
            and str(int(rev)) == rev):
        return None
    return parts[0], int(rev)


def query_graph(graph: VersionedKnowledgeGraph, query: str) -> dict:
    """Answer one structured query against ``graph``. Never raises."""
    try:
        return _query(graph, query)
    except Exception as exc:  # a lens must not take the gateway down
        return {"error": f"query failed: {type(exc).__name__}"}


def _query(graph: VersionedKnowledgeGraph, query: str) -> dict:
    if type(graph) is not VersionedKnowledgeGraph:
        return {"error": "no knowledge graph"}
    if type(query) is not str or not query.strip():
        return {"error": "empty query"}
    parts = query.split()
    head_word, args = parts[0].lower(), parts[1:]

    if head_word == "assets":
        opts = _options(args, _FILTERS + ("limit", "after"))
        if type(opts) is str:
            return {"error": opts}
        paging = _paging(opts)
        if type(paging) is str:
            return {"error": paging}
        limit, after = paging
        kind, author = opts.get("kind"), opts.get("author")
        rows, cursor = graph.page(kind=kind, author=author, after=after, limit=limit)
        answer = {"assets": rows, "count": len(rows), "total": graph.count(kind, author)}
        if cursor is not None:
            answer["next"] = cursor
        return answer

    if head_word in ("asset", "history", "verify"):
        if not args:
            return {"error": f"{head_word} takes exactly one asset reference"}
        extra = _options(args[1:], ("limit", "after") if head_word == "history" else ())
        if type(extra) is str:
            return {"error": f"{head_word} takes exactly one asset reference"
                    if head_word != "history" else extra}
        parsed = _parse_ref(args[0])
        if parsed is None:
            return {"error": "malformed asset reference"}
        base, rev = parsed
        # Assets only grow, so a length read once stays a valid lower bound for the
        # point reads that follow; no query copies a whole lineage to answer about one state.
        revisions = graph.length(base)
        if not revisions:
            return {"error": "unknown asset"}
        if rev is not None and rev >= revisions:
            return {"error": "unknown revision"}

        if head_word == "asset":
            # A reference with a revision pins that state; without one it names the head.
            at = rev if rev is not None else revisions - 1
            signed = graph.resolve_signed(f"{_PREFIX}{base}/{at}")
            return {
                "ual": signed.state.version_ual,
                "assertion_id": signed.state.assertion_id,
                "state": signed.state.to_assertion(),
                "revisions": revisions,
            }

        if head_word == "history":
            paging = _paging(extra)
            if type(paging) is str:
                return {"error": paging}
            limit, after = paging
            chain = graph.history(base, start=after, limit=limit)
            answer = {
                "base": base,
                "states": [
                    {"ual": s.state.version_ual, "assertion_id": s.state.assertion_id,
                     "state": s.state.to_assertion()}
                    for s in chain
                ],
                "count": len(chain),
                "revisions": revisions,
            }
            if after + len(chain) < revisions:
                answer["next"] = after + len(chain)
            return answer

        if revisions > MAX_VERIFY:
            return {"error": f"lineage longer than {MAX_VERIFY} revisions: verify it offline"}
        chain = graph.history(base)
        return {"base": base, "verified": verify_chain(chain), "revisions": len(chain)}

    return {"error": f"unknown query head: {head_word}"}


def build_lens(graph: VersionedKnowledgeGraph):
    """Return a Lens callable ``(query, snapshot, params) -> dict`` over ``graph``.

    ``snapshot``/``params`` are accepted for the ``App.set_lens`` contract; the lens is a
    pure read over the graph and never touches live Web state.
    """
    def _lens(query: str, snapshot: Mapping | None = None,
              params: Mapping | None = None) -> dict:
        return query_graph(graph, query)
    return _lens
