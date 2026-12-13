"""Opt-in, read-only explanations over a Pulse Web snapshot."""
from collections import deque
from threading import Lock
from knitweb.core.canonical import cid

FOCUS = {
    "trace_fragment": {
        "strongSignal",
        "weakSignal",
        "massCompatible",
        "testsSignal",
        "testsSignal2",
        "interprets",
        "warnsAbout",
    },
    "explain_model": {"referencesModelFile", "predictionFor", "byVersion", "evaluates"},
    "inspect_review": {"reviews"},
    "trace_provenance": None,
    "explain_molecule": None,
    "find_contradictions": None,
}


class SMILELens:
    """Cache one adjacency index by trusted gateway state root."""

    def __init__(self, trusted_claims=(), max_nodes=160000, max_edges=1100000):
        self.trusted_claims = frozenset(trusted_claims)
        self.limits = max_nodes, max_edges
        self.cache = None
        self.lock = Lock()

    def index(self, snapshot):
        root = snapshot["state_root"]
        with self.lock:
            if self.cache and self.cache[0] == root:
                return self.cache[1]
            self.cache = None
            adj = {k: [] for k in snapshot["records"]}

            for n in snapshot["jsonld"]["@graph"]:
                a = n["id"]
                for e in n["edges"]:
                    b = e["dst"]
                    edge = (a, e["rel"], b)
                    adj[a].append((b, edge))
                    adj[b].append((a, edge))
            for links in adj.values():
                links.sort()
            self.cache = root, adj
            return adj

    def __call__(self, query, snapshot, params):
        records = snapshot["records"]
        result = {"state_root": snapshot["state_root"], "status": "ok"}
        if params.get("lens", "smile") != "smile":
            return dict(result, status="unsupported")
        if query not in FOCUS and query not in (
            "compare_candidates",
            "explain_relation",
        ):
            return dict(result, status="unsupported")
        if len(records) > self.limits[0] or snapshot["edge_count"] > self.limits[1]:
            return dict(result, status="graph-limit")
        adj = self.index(snapshot)
        claims = {}
        for key in self.trusted_claims.intersection(records):
            r = records[key]
            if r.get("kind") != "smile-claim":
                continue
            s, c, src = (r.get(k) for k in ("spectrum", "candidate", "source"))
            if not all(isinstance(k, str) and k in records for k in (s, c, src)):
                continue
            if (
                records[s].get("kind") != "casmi-spectrum"
                or records[c].get("kind") != "smile-candidate"
            ):
                continue
            if r.get("stance") not in ("supports", "opposes"):
                continue
            if all(cid(records[k]) == k for k in (key, s, c, src)):
                claims.setdefault((s, c), []).append(key)

        def known(k):
            return isinstance(k, str) and k in records

        def describe(edges):
            return [{"src": a, "rel": r, "dst": b} for a, r, b in edges]

        def evidence(s, c):
            groups = {"supports": [], "opposes": []}
            for key in sorted(claims.get((s, c), [])):
                claim = records[key]
                source = claim.get("source")
                stance = claim.get("stance")
                if (
                    known(source)
                    and records[source].get("kind")
                    in (
                        "smile-model-output",
                        "casmi-jev-rule",
                        "ms-rule-evidence",
                        "casmi-spectral-signal",
                    )
                    and stance in groups
                ):
                    groups[stance].append(
                        {"cid": key, "source": source, "record": records[source]}
                    )
            return dict(
                groups,
                candidate=c,
                spectrum=s,
                conflict=all(groups.values()),
                uncertainty="uncalibrated" if any(groups.values()) else "unknown",
            )

        if query == "compare_candidates":
            s, a, b = (
                params.get(k) for k in ("spectrum", "candidate_a", "candidate_b")
            )
            if not all(map(known, (s, a, b))):
                return dict(result, status="unknown")
            if (
                records[s].get("kind") != "casmi-spectrum"
                or any(records[x].get("kind") != "smile-candidate" for x in (a, b))
                or records[a].get("smiles") == records[b].get("smiles")
            ):
                return dict(result, status="ambiguous")
            return dict(result, comparison=[evidence(s, x) for x in (a, b)])
        start = params.get("node")
        if not known(start):
            return dict(result, status="unknown")
        if query == "explain_relation":
            end = params.get("target")
            if not known(end):
                return dict(result, status="unknown")
            queue = deque([start])
            prev = {start: None}
            while queue:
                current = queue.popleft()
                if current == end:
                    path = []
                    while current != start:
                        current, edge = prev[current]
                        path.append(edge)
                    return dict(
                        result,
                        path=describe(reversed(path)),
                        meaning="connectivity only",
                    )
                for other, edge in adj[current]:
                    if other not in prev:
                        prev[other] = (current, edge)
                        queue.append(other)
            return dict(result, status="disconnected")
        if query not in FOCUS:
            return dict(result, status="unsupported")
        links = FOCUS[query]
        nodes = {start}
        edges = set()
        for _ in range(2 if links else 1):
            for node in sorted(nodes):
                for other, edge in adj[node]:
                    if links is None or edge[1] in links:
                        nodes.add(other)
                        edges.add(edge)
        if query == "inspect_review":
            nodes.update(
                k
                for k, r in records.items()
                if r.get("kind") == "chemfield-vbank-review"
                and r.get("subject_cid") == start
            )
        groups = [
            evidence(s, c)
            for s, c in sorted(claims)
            if start in (s, c)
            or any(records[k].get("source") == start for k in claims[s, c])
        ]
        if query == "find_contradictions":
            groups = [g for g in groups if g["conflict"]]
        fragments = sorted(
            {
                x
                for a, r, b in edges
                if r == "massCompatible"
                for x in (a, b)
                if records[x].get("kind") == "ms-fragment-ion"
            }
        )
        return dict(
            result,
            context=describe(sorted(edges)),
            records={k: records[k] for k in sorted(nodes)},
            evidence=groups,
            fragment_hypotheses=fragments,
            ambiguous=len(fragments) > 1,
        )
