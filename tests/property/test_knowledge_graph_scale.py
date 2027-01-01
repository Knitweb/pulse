"""The knowledge graph under many publishers and readers: bounded reads, striped locks,
batch verification. These pin the properties that let it be shared at scale; the numbers
themselves are measured in ``experiments`` (see the ledger record)."""

from __future__ import annotations

import multiprocessing
import threading
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

import pytest

from knitweb.anchor import knowledge_asset as ka
from knitweb.anchor.knowledge_asset import (MAX_PAGE, VersionedKnowledgeGraph, genesis,
                                            revise, sign_state, verify_chain)
from knitweb.anchor.knowledge_lens import DEFAULT_PAGE, MAX_VERIFY, query_graph
from knitweb.core import crypto


def _key():
    priv, pub = crypto.generate_keypair()
    return priv, crypto.address(pub)


def _fill(graph, priv, author, n, kind="agent-note", prefix="a"):
    signed = [sign_state(priv, genesis(kind, f"name:{prefix}{i}", f"c{i}", author, 10 + i))
              for i in range(n)]
    for s in signed:
        graph.publish(s)
    return signed


def _walk(graph, **filters):
    """Every row, following cursors; also returns the number of pages."""
    rows, cursor, pages = [], 0, 0
    while cursor is not None:
        part, cursor = graph.page(after=cursor, **filters)
        rows.extend(part)
        pages += 1
        assert pages < 10_000
    return rows, pages


def test_pages_cover_every_asset_once_in_publication_order():
    priv, author = _key()
    priv2, author2 = _key()
    g = VersionedKnowledgeGraph()
    mine = _fill(g, priv, author, 23)
    notes = _fill(g, priv2, author2, 9, prefix="b")
    circuits = _fill(g, priv2, author2, 5, kind="quantum-circuit", prefix="q")
    order = [s.state.base for s in mine + notes + circuits]

    rows, pages = _walk(g, limit=7)
    assert [r["base"] for r in rows] == order and pages == 6
    assert g.count() == 37 and sorted(order) == g.assets()
    first, cursor = g.page(limit=7)
    assert len(first) == 7 and cursor == 7
    assert g.page(after=37) == ([], None) and g.page(after=10**9) == ([], None)

    by_kind, _ = _walk(g, kind="quantum-circuit", limit=2)
    assert [r["base"] for r in by_kind] == [s.state.base for s in circuits]
    by_author, _ = _walk(g, author=author2, limit=4)
    assert [r["base"] for r in by_author] == [s.state.base for s in notes + circuits]
    both, _ = _walk(g, kind="agent-note", author=author2, limit=3)
    assert [r["base"] for r in both] == [s.state.base for s in notes]
    assert (g.count(kind="agent-note"), g.count(author=author2)) == (32, 14)
    assert g.count(kind="agent-note", author=author2) is None       # not indexed together
    assert g.count(kind="nope") == 0 and g.page(kind="nope") == ([], None)

    row = rows[0]
    assert row == {"base": order[0], "kind": "agent-note", "subject": "name:a0",
                   "author": author, "head_revision": 0, "ual": mine[0].state.base_ual}
    g.publish(sign_state(priv, revise(mine[0].state, "c-new", 99)))
    assert g.page(limit=1)[0][0]["head_revision"] == 1              # rows read the live head
    row["kind"] = "tampered"                                        # rows are copies
    assert g.page(limit=1)[0][0]["kind"] == "agent-note"

    for bad in (dict(limit=0), dict(limit=MAX_PAGE + 1), dict(limit=True), dict(limit="5"),
                dict(after=-1), dict(after=None), dict(after=1.0)):
        with pytest.raises(ValueError, match="limit must be|after must be"):
            g.page(**bad)
    for bad in (dict(kind=5), dict(author=[]), dict(kind="k", author=b"a")):
        with pytest.raises(TypeError, match="filter must be a str"):
            g.page(**bad)
        with pytest.raises(TypeError, match="filter must be a str"):
            g.count(**bad)


def test_a_selective_double_filter_does_bounded_work_per_page():
    priv, author = _key()
    priv2, author2 = _key()
    g = VersionedKnowledgeGraph()
    _fill(g, priv, author, 300)                              # 300 notes by one author
    circuits = _fill(g, priv2, author2, 70, kind="quantum-circuit", prefix="q")
    notes = _fill(g, priv2, author2, 90, prefix="z")         # then 70 circuits + 90 notes
    # kind=agent-note & author=author2 walks author2's index (160 rows, the 70 circuits
    # first). One call examines at most limit * 64 candidates, so the first page
    # comes back empty WITH a cursor, instead of scanning on without bound.
    rows, cursor = g.page(kind="agent-note", author=author2, limit=1)
    assert rows == [] and cursor == 64
    rows, cursor = g.page(kind="agent-note", author=author2, limit=1, after=cursor)
    assert [r["base"] for r in rows] == [notes[0].state.base] and cursor == 71
    everything, pages = _walk(g, kind="agent-note", author=author2, limit=1)
    assert [r["base"] for r in everything] == [s.state.base for s in notes]
    assert pages == 91                                       # 1 empty page + 90 rows
    assert [r["base"] for r in _walk(g, kind="quantum-circuit", author=author2)[0]] == \
        [s.state.base for s in circuits]
    assert g.page(kind="quantum-circuit", author=author, limit=5) == ([], None)


def test_point_reads_and_history_slices_never_copy_a_whole_lineage():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    st = genesis("agent-note", "name:long", "c0", author, 1)
    chain = [sign_state(priv, st)]
    for i in range(1, 40):
        st = revise(st, f"c{i}", 1 + i)
        chain.append(sign_state(priv, st))
    for s in chain:
        g.publish(s)
    base = st.base
    assert g.length(base) == 40 and g.length("unknown") == 0 and g.length(None) == 0
    assert [s.state.revision for s in g.history(base, start=35)] == [35, 36, 37, 38, 39]
    assert [s.state.revision for s in g.history(base, start=3, limit=2)] == [3, 4]
    assert g.history(base, start=40) == [] and g.history(base, limit=0) == []
    assert verify_chain(g.history(base))
    with pytest.raises(ValueError, match="start must be"):
        g.history(base, start=-1)
    with pytest.raises(ValueError, match="limit must be"):
        g.history(base, limit=-1)

    # The lens pages a long history and says where to continue.
    seen, after = [], 0
    while after is not None:
        ans = query_graph(g, f"history {base} limit=7 after={after}")
        assert ans["revisions"] == 40 and ans["count"] == len(ans["states"]) <= 7
        seen += [x["state"]["revision"] for x in ans["states"]]
        after = ans.get("next")
    assert seen == list(range(40))
    assert query_graph(g, f"asset {base}")["state"]["revision"] == 39
    assert query_graph(g, f"asset {base}/12")["state"]["revision"] == 12


def test_the_lens_bounds_every_answer():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    _fill(g, priv, author, DEFAULT_PAGE + 30)
    ans = query_graph(g, "assets")
    assert (ans["count"], ans["total"], ans["next"]) == (DEFAULT_PAGE, DEFAULT_PAGE + 30,
                                                         DEFAULT_PAGE)
    rest = query_graph(g, f"assets after={ans['next']}")
    assert rest["count"] == 30 and "next" not in rest
    assert query_graph(g, "assets limit=5")["count"] == 5
    assert query_graph(g, f"assets author={author} limit=3")["total"] == DEFAULT_PAGE + 30
    for bad in ("assets limit=0", f"assets limit={MAX_PAGE + 1}", "assets limit=x",
                "assets limit=05", "assets after=-1", "assets after=1.5", "assets limit=",
                "assets limit=1 limit=2", "assets kind=a kind=b", "assets cursor=3",
                f"assets after={'9' * 30}", "asset x limit=3", "verify x after=2",
                "history x limit=0", "history x foo=1"):
        assert set(query_graph(g, bad)) == {"error"}, bad

    # verify re-checks every signature, so it refuses a lineage that is too long.
    long = VersionedKnowledgeGraph()
    st = genesis("agent-note", "name:v", "c0", author, 1)
    long.publish(sign_state(priv, st))
    i = long._stripe(st.base)
    long._stripes[i][st.base] = long._stripes[i][st.base] * (MAX_VERIFY + 1)   # length only
    assert "longer than" in query_graph(long, f"verify {st.base}")["error"]
    assert query_graph(g, f"verify {g.page(limit=1)[0][0]['base']}")["verified"] is True


def test_publishers_of_different_assets_do_not_share_a_lock_and_none_is_lost():
    priv, author = _key()
    g = VersionedKnowledgeGraph()
    signed = [sign_state(priv, genesis("agent-note", f"name:t{i}", "c", author, 1))
              for i in range(400)]
    assert len({g._stripe(s.state.base) for s in signed}) > 32     # spread over the stripes
    stop = threading.Event()
    seen_bad: list = []

    def reader():
        while not stop.is_set():
            rows, cursor = g.page(limit=50)
            if any(r["head_revision"] != 0 for r in rows):
                seen_bad.append(rows)
            g.count()

    threads = [threading.Thread(target=reader) for _ in range(3)]
    for t in threads:
        t.start()
    with ThreadPoolExecutor(8) as ex:
        uals = list(ex.map(g.publish, signed))
    stop.set()
    for t in threads:
        t.join()
    assert not seen_bad and len(set(uals)) == 400 and g.count() == 400
    rows, _ = _walk(g, limit=MAX_PAGE)
    assert sorted(r["base"] for r in rows) == sorted(s.state.base for s in signed)
    # Holding one stripe's lock does not stop a publish to another stripe.
    fresh = [sign_state(priv, genesis("agent-note", f"name:u{i}", "c", author, 1))
             for i in range(64)]
    held = g._stripe(fresh[0].state.base)
    other = next(s for s in fresh if g._stripe(s.state.base) != held)
    with g._locks[held]:
        done = threading.Event()
        t = threading.Thread(target=lambda: (g.publish(other), done.set()))
        t.start()
        assert done.wait(5)
        t.join()


def test_publish_many_reports_per_state_and_keeps_going():
    priv, author = _key()
    priv2, author2 = _key()
    g = VersionedKnowledgeGraph()
    a0 = genesis("agent-note", "name:a", "c0", author, 1)
    a1 = revise(a0, "c1", 2)
    b0 = genesis("agent-note", "name:b", "c0", author2, 1)
    forged = ka.SignedKnowledgeAssetState(state=b0, author_pub=crypto.public_from_private(priv),
                                          sig=sign_state(priv, a0).sig)
    batch = [sign_state(priv, a0), forged, "junk", sign_state(priv, a1),
             sign_state(priv, a1), sign_state(priv2, b0)]
    out = g.publish_many(batch)
    assert out[0] == a0.version_ual and out[3] == a1.version_ual and out[5] == b0.version_ual
    assert isinstance(out[1], ValueError) and "not signed" in str(out[1])
    assert isinstance(out[2], TypeError)
    assert isinstance(out[4], ValueError) and "revision must be 2" in str(out[4])
    assert g.length(a0.base) == 2 and g.length(b0.base) == 1 and g.count() == 2
    assert g.publish_many([]) == []


def test_publish_many_verifies_in_other_processes_with_the_same_results():
    priv, author = _key()
    priv2, author2 = _key()
    states = [genesis("agent-note", f"name:p{i}", f"c{i}", author, 1) for i in range(40)]
    batch = [sign_state(priv, s) for s in states]
    wrong = genesis("agent-note", "name:w", "c", author2, 1)
    batch.insert(7, ka.SignedKnowledgeAssetState(
        state=wrong, author_pub=crypto.public_from_private(priv), sig=batch[0].sig))
    here, there = VersionedKnowledgeGraph(), VersionedKnowledgeGraph()
    local = here.publish_many(batch)
    with ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn")) as pool:
        pooled = there.publish_many(batch, executor=pool)
    assert [str(x) for x in local] == [str(x) for x in pooled]
    assert isinstance(pooled[7], ValueError) and there.count() == 40 == here.count()
    assert there.page(limit=MAX_PAGE)[0] == here.page(limit=MAX_PAGE)[0]
    assert verify_chain(there.history(states[3].base))


def test_a_double_filter_walk_is_stable_while_others_publish():
    # The cursor is a position in ONE index. If the index were chosen by size, another
    # publisher could change the choice between two pages and the walk would skip or
    # repeat assets. It is always the author's index, whatever the sizes are.
    priv_a, a = _key()
    priv_b, b = _key()

    def put(g, priv, author, kind, name):
        s = sign_state(priv, genesis(kind, f"name:{name}", "c", author, 1))
        g.publish(s)
        return s.state.base

    # Skip: kind K starts smaller than author A's index, then grows past it mid-walk.
    g = VersionedKnowledgeGraph()
    for i in range(3):
        put(g, priv_b, b, "K", f"bk{i}")
    x1, x2 = put(g, priv_a, a, "K", "x1"), put(g, priv_a, a, "K", "x2")
    for i in range(4):
        put(g, priv_a, a, "J", f"aj{i}")
    rows, cursor = g.page(kind="K", author=a, limit=1)
    assert [r["base"] for r in rows] == [x1]
    for i in range(2):
        put(g, priv_b, b, "K", f"late{i}")
    seen = [x1]
    while cursor is not None:
        rows, cursor = g.page(kind="K", author=a, limit=1, after=cursor)
        seen += [r["base"] for r in rows]
    assert seen == [x1, x2]

    # Repeat: the author's index starts smaller, then kind K grows mid-walk.
    g = VersionedKnowledgeGraph()
    for i in range(2):
        put(g, priv_a, a, "J", f"aj{i}")
    want = [put(g, priv_a, a, "K", f"x{i}") for i in range(3)]
    rows, cursor = g.page(kind="K", author=a, limit=1)
    seen = [r["base"] for r in rows]
    for i in range(3):
        put(g, priv_b, b, "K", f"late{i}")
    while cursor is not None:
        rows, cursor = g.page(kind="K", author=a, limit=1, after=cursor)
        seen += [r["base"] for r in rows]
    assert seen == want

    # Under live publishers: every asset that existed before a walk is returned once.
    g = VersionedKnowledgeGraph()
    before = [put(g, priv_a, a, "K" if i % 2 else "J", f"p{i}") for i in range(40)]
    want = [base for i, base in enumerate(before) if i % 2]
    extra = [sign_state(priv_b, genesis("K", f"name:n{i}", "c", b, 1)) for i in range(150)]
    extra += [sign_state(priv_a, genesis("K", f"name:m{i}", "c", a, 1)) for i in range(60)]
    stop = threading.Event()

    def publisher():
        for s in extra:
            g.publish(s)
        stop.set()

    t = threading.Thread(target=publisher)
    t.start()
    walks = 0
    while not stop.is_set() or walks < 3:
        rows, _ = _walk(g, kind="K", author=a, limit=3)
        got = [r["base"] for r in rows]
        assert len(got) == len(set(got))                       # nothing repeated
        assert [x for x in got if x in set(want)] == want      # nothing missed, in order
        walks += 1
    t.join()


def test_a_batch_survives_an_item_a_process_pool_cannot_pickle():
    priv, author = _key()
    good = [sign_state(priv, genesis("agent-note", f"name:k{i}", "c", author, 1))
            for i in range(3)]
    batch = [good[0], lambda: None, good[1], threading.Lock(), good[2], None]
    here, there = VersionedKnowledgeGraph(), VersionedKnowledgeGraph()
    local = here.publish_many(batch)
    with ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn")) as pool:
        pooled = there.publish_many(batch, executor=pool)
    assert [type(x) for x in pooled] == [str, TypeError, str, TypeError, str, TypeError]
    assert [str(x) for x in pooled] == [str(x) for x in local]
    assert there.count() == 3 == here.count()


def test_state_fields_are_bounded_so_every_row_is():
    _, author = _key()
    ok = "s" * ka.MAX_FIELD_CHARS
    genesis("agent-note", ok, ok, author, 1)
    for field in ("kind", "subject", "content_cid"):
        args = {"kind": "k", "subject": "s", "content_cid": "c"}
        args[field] = "x" * (ka.MAX_FIELD_CHARS + 1)
        with pytest.raises(ValueError, match="longer than"):
            genesis(args["kind"], args["subject"], args["content_cid"], author, 1)
