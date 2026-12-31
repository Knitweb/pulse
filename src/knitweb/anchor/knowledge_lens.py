"""A read-only Lens over a :class:`~knitweb.anchor.knowledge_asset.VersionedKnowledgeGraph`.

The graph holds signed, versioned Knowledge Assets; this module makes them *askable*.
Wire it into an app with ``App.set_lens(build_lens(graph))`` and ``/interpret`` answers::

    assets                               every asset: identity, head revision, UAL
    assets kind=quantum-circuit          filter by kind and/or author (author=pls1…)
    asset   <base | UAL>                 the head state of one asset
    history <base | UAL>                 every state, revision 0 … head
    verify  <base | UAL>                 re-check the whole lineage, signatures included

An asset is named either by its ``base`` (a content id) or by any of its UALs; a version
UAL (``…/<revision>``) pins that one state for ``asset``.

The lens never mutates the graph and never raises: a malformed or unknown query returns
``{"error": …}``. Every answer is built from fresh copies, so a caller cannot reach what
the graph holds. ``verify`` re-runs :func:`~knitweb.anchor.knowledge_asset.verify_chain`
on what the graph returns, so a reader does not have to take the graph's word for it.
"""

from __future__ import annotations

from collections.abc import Mapping

from .knowledge_asset import DKG_NAMESPACE, VersionedKnowledgeGraph, verify_chain

__all__ = ["build_lens", "query_graph"]

_PREFIX = f"{DKG_NAMESPACE}/"
_FILTERS = ("kind", "author")


def _base_of(ref: str) -> str:
    """The asset ``base`` named by a base id, a base UAL or a version UAL."""
    body = ref[len(_PREFIX):] if ref.startswith(_PREFIX) else ref
    return body.split("/", 1)[0]


def _summary(graph: VersionedKnowledgeGraph, base: str) -> dict | None:
    head = graph.head(base)
    if head is None:
        return None
    st = head.state
    return {
        "base": st.base,
        "kind": st.kind,
        "subject": st.subject,
        "author": st.author,
        "head_revision": st.revision,
        "ual": st.base_ual,
    }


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
        wanted: dict[str, str] = {}
        for tok in args:
            key, sep, val = tok.partition("=")
            if not sep or key not in _FILTERS or not val:
                return {"error": f"unknown filter: {tok}"}
            wanted[key] = val
        rows = [r for r in (_summary(graph, b) for b in graph.assets()) if r is not None]
        rows = [r for r in rows if all(r[k] == v for k, v in wanted.items())]
        return {"assets": rows, "count": len(rows)}

    if head_word in ("asset", "history", "verify"):
        if len(args) != 1:
            return {"error": f"{head_word} takes exactly one asset reference"}
        ref = args[0]
        base = _base_of(ref)
        chain = graph.history(base)
        if not chain:
            return {"error": "unknown asset"}

        if head_word == "asset":
            # A version UAL pins its own state; anything else names the head.
            signed = graph.resolve_signed(ref) if ref.startswith(_PREFIX) else chain[-1]
            if signed is None:
                return {"error": "unknown revision"}
            return {
                "ual": signed.state.version_ual,
                "assertion_id": signed.state.assertion_id,
                "state": signed.state.to_assertion(),
                "revisions": len(chain),
            }

        if head_word == "history":
            return {
                "base": base,
                "states": [
                    {"ual": s.state.version_ual, "assertion_id": s.state.assertion_id,
                     "state": s.state.to_assertion()}
                    for s in chain
                ],
                "count": len(chain),
            }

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
