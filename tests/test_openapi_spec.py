"""The OpenAPI spec of the node interfaces and the code must not drift apart (#458, #400).

``spec/openapi/pulse-node-v1.yaml`` describes three interfaces, and every one is checked against
the code that serves it, in both directions:

* the daemon wire protocol: the ``kind`` values ``AsyncioP2PNode._route`` handles;
* the relay: the PHP endpoint files and their ``.htaccess`` rewrites, the self-hosted server and
  the devnet server, and the paths the clients (``relay.py``, ``holepunch.py``) post to;
* the app gateway: the paths ``knitweb.gateway.serve`` handles, per HTTP method.

Routes are read from the source with ``ast`` (nothing heavy is imported, ``fastapi`` is not a
dependency). The spec is also validated with ``openapi-spec-validator``, which is in the ``test``
extra. When it is missing the tests skip locally and fail under CI, so a CI job cannot skip them.
"""

from __future__ import annotations

import ast
import copy
import importlib
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "spec" / "openapi" / "pulse-node-v1.yaml"
RELAY_DIR = ROOT / "deploy" / "5mart" / "api" / "relay"
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _need(module: str):
    try:
        return importlib.import_module(module)
    except ImportError:
        if os.environ.get("CI"):
            raise
        pytest.skip(f"{module} is not installed (pip install -e '.[test]')")


@pytest.fixture(scope="module")
def spec() -> dict:
    yaml = _need("yaml")
    return yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))


# -- reading the code ----------------------------------------------------------------------------


def _tree(rel: str) -> ast.Module:
    return ast.parse((ROOT / rel).read_text(encoding="utf-8"), filename=rel)


def code_wire_kinds() -> set[str]:
    """The ``kind`` values ``AsyncioP2PNode._route`` compares ``kind`` against."""
    node_module = importlib.import_module("knitweb.p2p.node")
    route = next(
        fn
        for cls in _tree("src/knitweb/p2p/node.py").body
        if isinstance(cls, ast.ClassDef) and cls.name == "AsyncioP2PNode"
        for fn in cls.body
        if isinstance(fn, ast.FunctionDef) and fn.name == "_route"
    )

    def literal(expr: ast.expr) -> list[str]:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr, ast.Name):  # a module constant such as PEER_EXCHANGE_KIND
            return [getattr(node_module, expr.id)]
        if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            return [v for e in expr.elts for v in literal(e)]
        raise AssertionError(f"_route compares kind with something unreadable: {ast.dump(expr)}")

    kinds: set[str] = set()
    for node in ast.walk(route):
        if (
            isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Name)
            and node.left.id == "kind"
            and isinstance(node.ops[0], (ast.Eq, ast.In))
        ):
            kinds.update(literal(node.comparators[0]))
    return kinds


def code_handler_routes(rel: str) -> set[tuple[str, str]]:
    """``(METHOD, path)`` for every ``<x>.path == "/..."`` inside a ``do_<METHOD>`` handler."""
    routes: set[tuple[str, str]] = set()
    for fn in ast.walk(_tree(rel)):
        if isinstance(fn, ast.FunctionDef) and fn.name.startswith("do_"):
            method = fn.name[3:]
            for node in ast.walk(fn):
                if (
                    isinstance(node, ast.Compare)
                    and isinstance(node.left, ast.Attribute)
                    and node.left.attr == "path"
                    and isinstance(node.ops[0], ast.Eq)
                    and isinstance(node.comparators[0], ast.Constant)
                    and str(node.comparators[0].value).startswith("/")
                ):
                    routes.add((method, node.comparators[0].value))
    return routes


def code_fastapi_routes(rel: str) -> set[tuple[str, str]]:
    """``(METHOD, path)`` for every ``@app.<method>("/path")`` decorator."""
    routes: set[tuple[str, str]] = set()
    for fn in ast.walk(_tree(rel)):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in fn.decorator_list:
                if (
                    isinstance(deco, ast.Call)
                    and isinstance(deco.func, ast.Attribute)
                    and isinstance(deco.func.value, ast.Name)
                    and deco.func.value.id == "app"
                    and deco.func.attr.upper() in {m.upper() for m in HTTP_METHODS}
                    and deco.args
                    and isinstance(deco.args[0], ast.Constant)
                ):
                    routes.add((deco.func.attr.upper(), deco.args[0].value))
    return routes


def code_php_routes() -> dict[str, str]:
    """``{file: public path}`` for the PHP relay: ``.htaccess`` rewrites, else the file name."""
    rewrites = {
        m.group(2): m.group(1)
        for m in re.finditer(
            r"^RewriteRule \^(\w+)\$ (\w+\.php) \[", (RELAY_DIR / ".htaccess").read_text(), re.M
        )
    }
    out: dict[str, str] = {}
    for php in sorted(RELAY_DIR.glob("*.php")):
        if not php.name.startswith("_"):
            out[f"deploy/5mart/api/relay/{php.name}"] = "/api/relay/" + rewrites.get(php.name, php.name)
    return out


def code_client_relay_paths() -> set[str]:
    """Relay paths the Python clients post to."""
    found: set[str] = set()
    for rel in ("src/knitweb/p2p/relay.py", "src/knitweb/p2p/holepunch.py"):
        found.update(re.findall(r"/api/relay/[a-z]+", (ROOT / rel).read_text(encoding="utf-8")))
    return found


# -- reading the spec ----------------------------------------------------------------------------


def spec_operations(spec: dict) -> list[tuple[str, str, dict]]:
    return [
        (method.upper(), path, op)
        for path, item in spec["paths"].items()
        for method, op in item.items()
        if method in HTTP_METHODS
    ]


def spec_ops_by_file(spec: dict) -> dict[str, set[tuple[str, str]]]:
    out: dict[str, set[tuple[str, str]]] = {}
    for method, path, op in spec_operations(spec):
        for impl in op.get("x-implementations", []):
            out.setdefault(impl["file"], set()).add((method, path))
    return out


# -- the comparisons: each returns a list of problems, empty when the spec and the code agree ----


def wire_problems(spec: dict) -> list[str]:
    problems: list[str] = []
    wire = spec["x-pulse-wire"]
    schemas = spec["components"]["schemas"]
    requests = set(schemas[wire["request_schema"]]["discriminator"]["mapping"])
    replies = set(schemas[wire["response_schema"]]["discriminator"]["mapping"])
    listed = set(wire["kinds"])
    code = code_wire_kinds()
    if requests != listed:
        problems.append(f"discriminator and x-pulse-wire.kinds differ: {sorted(requests ^ listed)}")
    for kind in sorted(code - listed):
        problems.append(f"the daemon routes {kind!r} and the spec does not list it")
    for kind in sorted(listed - code):
        problems.append(f"the spec lists {kind!r} and the daemon does not route it")
    for kind, entry in wire["kinds"].items():
        target = schemas[wire["request_schema"]]["discriminator"]["mapping"].get(kind, "")
        if target != f"#/components/schemas/{entry['request']}":
            problems.append(f"{kind}: the mapping points at {target}, kinds says {entry['request']}")
        for reply in entry["replies"]:
            if reply not in replies:
                problems.append(f"{kind}: reply {reply!r} is not in the response mapping")
    used = {r for entry in wire["kinds"].values() for r in entry["replies"]} | {"error"}
    for reply in sorted(replies - used):
        problems.append(f"reply kind {reply!r} belongs to no request")
    return problems


def http_problems(spec: dict) -> list[str]:
    problems: list[str] = []
    by_file = spec_ops_by_file(spec)
    php = code_php_routes()
    for file in sorted(set(php) | {f for f in by_file if f.endswith(".php")}):
        want = {p for _, p in by_file.get(file, set())}
        have = {php[file]} if file in php else set()
        if want != have:
            problems.append(f"{file}: the spec says {sorted(want)}, the code serves {sorted(have)}")
    readers = {
        "scripts/relay_server.py": code_fastapi_routes,
        "tools/devnet/relay.py": code_handler_routes,
        "src/knitweb/gateway.py": code_handler_routes,
    }
    for file, read in readers.items():
        want, have = by_file.get(file, set()), read(file)
        for route in sorted(have - want):
            problems.append(f"{file} serves {route} and the spec does not list it")
        for route in sorted(want - have):
            problems.append(f"the spec lists {route} for {file} and the code does not serve it")
    for file in by_file:
        if not file.endswith(".php") and file not in readers:
            problems.append(f"{file}: no reader for this implementation file")
        if not (ROOT / file).is_file():
            problems.append(f"{file}: the file does not exist")
    spec_paths = {p for _, p, _ in spec_operations(spec)}
    for path in sorted(code_client_relay_paths() - spec_paths):
        problems.append(f"a client posts to {path} and the spec does not list it")
    for method, path, op in spec_operations(spec):
        if not any(i.get("role") == "reference" for i in op.get("x-implementations", [])):
            problems.append(f"{method} {path}: no reference implementation")
    return problems


# -- tests ---------------------------------------------------------------------------------------


def test_spec_is_valid_openapi_3_1(spec):
    validator = _need("openapi_spec_validator")
    validator.validate(spec)
    assert spec["openapi"].startswith("3.1")


def test_version_is_v1_and_matches_the_file_name(spec):
    assert spec["info"]["version"].split(".")[0] == "1"
    assert SPEC_PATH.name == "pulse-node-v1.yaml"


def test_wire_kinds_match_the_daemon_router(spec):
    assert wire_problems(spec) == []


def test_every_wire_kind_is_routed_and_unknown_kinds_are_refused(spec):
    """Behavioural twin of the AST check: the real router, called with an empty request."""
    from knitweb.p2p.node import AsyncioP2PNode

    node = AsyncioP2PNode()

    def answer(kind: str):
        try:
            return node._route(kind, {})
        except Exception:  # a handler that raises on an empty request still handled the kind
            return {"kind": "error", "code": "handled"}

    for kind in spec["x-pulse-wire"]["kinds"]:
        assert answer(kind).get("code") != "unknown-kind", kind
    assert answer("no-such-kind-in-the-spec")["code"] == "unknown-kind"


def test_wire_constants_match_the_wire_module(spec):
    from knitweb.p2p import wire

    assert spec["x-pulse-wire"]["wire_version"] == wire.WIRE_VERSION
    assert spec["x-pulse-wire"]["max_frame_bytes"] == wire.MAX_FRAME_BYTES


def test_reply_kinds_appear_in_the_code(spec):
    text = "".join(
        (ROOT / rel).read_text(encoding="utf-8")
        for rel in ("src/knitweb/p2p/node.py", "src/knitweb/p2p/catchup.py", "src/knitweb/p2p/discovery.py",
                    "src/knitweb/p2p/fastsync.py", "src/knitweb/fabric/state_snapshot.py")
    )
    for kind in spec["components"]["schemas"]["WireResponse"]["discriminator"]["mapping"]:
        assert f'"{kind}"' in text or f"'{kind}'" in text, f"reply kind {kind!r} is not in the code"


def test_http_routes_match_the_code(spec):
    assert http_problems(spec) == []


def test_schema_references_resolve(spec):
    names = set(spec["components"]["schemas"])
    text = SPEC_PATH.read_text(encoding="utf-8")
    for ref in re.findall(r"#/components/schemas/(\w+)", text):
        assert ref in names, f"{ref} is referenced and not defined"


def test_api_doc_points_at_the_spec_and_states_the_rule():
    doc = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
    assert "spec/openapi/pulse-node-v1.yaml" in doc
    assert "additive" in doc.lower()


# -- the check must be able to fail --------------------------------------------------------------


def test_a_kind_only_in_the_spec_is_reported(spec):
    broken = copy.deepcopy(spec)
    broken["x-pulse-wire"]["kinds"]["made-up"] = {"request": "FeedRequest", "replies": ["feed-data"]}
    broken["components"]["schemas"]["WireRequest"]["discriminator"]["mapping"]["made-up"] = (
        "#/components/schemas/FeedRequest"
    )
    assert any("made-up" in p for p in wire_problems(broken))


def test_a_kind_only_in_the_code_is_reported(spec):
    broken = copy.deepcopy(spec)
    del broken["x-pulse-wire"]["kinds"]["peer-exchange"]
    del broken["components"]["schemas"]["WireRequest"]["discriminator"]["mapping"]["peer-exchange"]
    assert any("peer-exchange" in p for p in wire_problems(broken))


def test_a_route_only_in_the_spec_is_reported(spec):
    broken = copy.deepcopy(spec)
    broken["paths"]["/api/relay/send"]["get"] = copy.deepcopy(broken["paths"]["/api/relay/send"]["post"])
    assert any("GET" in p and "relay_server" in p for p in http_problems(broken))


def test_a_route_only_in_the_code_is_reported(spec):
    broken = copy.deepcopy(spec)
    del broken["paths"]["/balance"]
    assert any("/balance" in p for p in http_problems(broken))
    broken = copy.deepcopy(spec)
    del broken["paths"]["/api/relay/status.php"]
    assert any("status.php" in p for p in http_problems(broken))
