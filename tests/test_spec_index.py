"""``docs/SPEC_INDEX.md`` and the KIPs under ``docs/kip/`` must stay true (#462, #400).

The index maps each protocol area to its spec document, code and vectors. This test fails when a
path in it does not exist, when an area is missing, when a link is dead, or when a KIP is not
listed with its real status. It also lints the KIPs against ``docs/kip/KIP-0000-process.md``:
header, status, required sections, and what a Final KIP must name.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "docs" / "SPEC_INDEX.md"
KIP_DIR = ROOT / "docs" / "kip"

AREAS = [
    "Encoding and CIDs",
    "Signatures and keys",
    "Records",
    "Attestations",
    "Finality",
    "Checkpoints",
    "Light proofs",
    "Receipts",
    "PLS economics",
]
STATUS_WORDS = ("Executable", "Partly executable", "Specified")
KIP_STATUSES = ("Draft", "Review", "Accepted", "Final", "Withdrawn")
REQUIRED_SECTIONS = [
    "Summary",
    "Motivation",
    "Specification",
    "Test vectors",
    "Backwards compatibility",
    "Security considerations",
]


# -- reading -------------------------------------------------------------------------------------


def parse_table(text: str, first_header: str) -> list[dict[str, str]]:
    """The rows of the first Markdown table whose header starts with ``first_header``."""
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith(f"| {first_header} "))
    header = [c.strip() for c in lines[start].strip().strip("|").split("|")]
    rows = []
    for ln in lines[start + 2 :]:
        if not ln.startswith("|"):
            break
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        rows.append(dict(zip(header, cells, strict=True)))
    return rows


def paths_in(cell: str) -> list[str]:
    """The repository paths in a cell: backticked spans that contain a slash."""
    spans = re.findall(r"`([^`]+)`", cell)
    return [s.split("#")[0] for s in spans if "/" in s and " " not in s]


def front_matter(text: str) -> dict[str, str]:
    assert text.startswith("---\n"), "a KIP starts with a front-matter block"
    block = text[4 : text.index("\n---\n", 4)]
    out = {}
    for ln in block.splitlines():
        key, _, value = ln.partition(":")
        out[key.strip()] = value.strip()
    return out


def kips() -> dict[str, tuple[dict[str, str], str]]:
    return {
        p.relative_to(ROOT).as_posix(): (front_matter(p.read_text(encoding="utf-8")), p.read_text(encoding="utf-8"))
        for p in sorted(KIP_DIR.glob("KIP-*.md"))
    }


def released_versions() -> set[str]:
    text = (ROOT / "spec" / "vectors" / "RELEASED").read_text(encoding="utf-8")
    return {ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")}


# -- the checks: each returns a list of problems, empty when all is well -----------------------


def index_problems(text: str) -> list[str]:
    problems: list[str] = []
    rows = parse_table(text, "Area")
    names = [r["Area"] for r in rows]
    for area in AREAS:
        if area not in names:
            problems.append(f"area {area!r} is missing from the index")
    for row in rows:
        area = row["Area"]
        for column in ("Spec document", "KIP", "Code", "Vectors"):
            cell = row[column]
            paths = paths_in(cell)
            if not paths and not cell.lower().startswith("none"):
                problems.append(f"{area}: the {column} cell names no path and does not say 'none'")
            for path in paths:
                if not (ROOT / path).exists():
                    problems.append(f"{area}: {column} path does not exist: {path}")
        if not paths_in(row["Code"]):
            problems.append(f"{area}: an area needs a code module")
        if not row["Status"].startswith(STATUS_WORDS):
            problems.append(f"{area}: the status must start with one of {STATUS_WORDS}")
    return problems


def link_problems(path: Path) -> list[str]:
    problems: list[str] = []
    for target in re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8")):
        if re.match(r"[a-z]+:", target) or target.startswith("#"):
            continue
        if not (path.parent / target.split("#")[0]).exists():
            problems.append(f"{path.relative_to(ROOT)}: dead link {target}")
    return problems


def proposal_problems(text: str, found: dict[str, tuple[dict[str, str], str]]) -> list[str]:
    problems: list[str] = []
    rows = {paths_in(r["KIP"])[0]: r for r in parse_table(text, "KIP")}
    for path, (meta, _) in found.items():
        if path not in rows:
            problems.append(f"{path} is not listed under Proposals")
        elif rows[path]["Status"] != meta.get("status"):
            problems.append(f"{path}: the index says {rows[path]['Status']}, the KIP says {meta.get('status')}")
    for path in rows:
        if path not in found:
            problems.append(f"Proposals lists {path} and there is no such KIP")
    return problems


def kip_problems(found: dict[str, tuple[dict[str, str], str]]) -> list[str]:
    problems: list[str] = []
    numbers = []
    for path, (meta, text) in found.items():
        name = Path(path).name
        for key in ("kip", "title", "status", "type", "created", "author", "decider", "vectors"):
            if not meta.get(key):
                problems.append(f"{name}: front matter has no {key}")
        match = re.match(r"KIP-(\d{4})-[a-z0-9-]+\.md$", name)
        if not match or not meta.get("kip", "x").isdigit() or int(match.group(1)) != int(meta["kip"]):
            problems.append(f"{name}: the file name and the kip number disagree")
        else:
            numbers.append(int(meta["kip"]))
        if meta.get("status") not in KIP_STATUSES:
            problems.append(f"{name}: status must be one of {KIP_STATUSES}")
        if meta.get("decider") != "owner":
            problems.append(f"{name}: the decider is the owner")
        if meta.get("type") == "Standards":
            headings = re.findall(r"^## (.+)$", text, re.M)
            positions = [headings.index(s) if s in headings else -1 for s in REQUIRED_SECTIONS]
            if -1 in positions:
                missing = [s for s, p in zip(REQUIRED_SECTIONS, positions) if p == -1]
                problems.append(f"{name}: missing sections {missing}")
            elif positions != sorted(positions):
                problems.append(f"{name}: the required sections are out of order")
        vectors = [v.strip() for v in meta.get("vectors", "none").split(",")]
        listed = [v for v in vectors if v and v != "none"]
        for v in listed:
            if not (ROOT / v).exists():
                problems.append(f"{name}: vector path does not exist: {v}")
        if meta.get("status") == "Final":
            if not listed:
                problems.append(f"{name}: a Final KIP names vectors in spec/vectors/")
            for v in listed:
                version = Path(v).parts[2] if v.startswith("spec/vectors/") else ""
                if version not in released_versions():
                    problems.append(f"{name}: Final needs released vectors, {v} is not in RELEASED")
    if numbers != sorted(set(numbers)):
        problems.append("KIP numbers are not unique and ascending")
    if 0 not in numbers:
        problems.append("KIP-0000, the process, is missing")
    return problems


# -- tests ---------------------------------------------------------------------------------------


def test_every_path_in_the_index_exists_and_every_area_is_present():
    assert index_problems(INDEX.read_text(encoding="utf-8")) == []


def test_links_in_the_index_and_the_kips_resolve():
    problems = link_problems(INDEX)
    for path in sorted(KIP_DIR.glob("KIP-*.md")):
        problems += link_problems(path)
    assert problems == []


def test_every_kip_is_listed_with_its_real_status():
    assert proposal_problems(INDEX.read_text(encoding="utf-8"), kips()) == []


def test_kips_follow_the_process():
    assert kip_problems(kips()) == []


def test_the_seed_kips_are_drafts_and_the_open_decisions_are_marked():
    found = kips()
    by_number = {int(meta["kip"]): (meta, text) for meta, text in found.values()}
    assert {n: m["status"] for n, (m, _) in by_number.items()} == {0: "Draft", 1: "Draft", 2: "Draft", 3: "Draft"}
    assert "**OPEN**" in by_number[2][1]            # the activation point of low-s
    assert "OPEN" in by_number[3][1]                # the burn share
    assert by_number[3][0]["vectors"] == "none"     # receipts have no vectors yet


# -- the checks must be able to fail -------------------------------------------------------------


def test_a_missing_path_is_reported():
    text = INDEX.read_text(encoding="utf-8").replace(
        "`src/knitweb/core/canonical.py`", "`src/knitweb/core/canonical_gone.py`", 1
    )
    assert any("canonical_gone" in p for p in index_problems(text))


def test_a_missing_area_is_reported():
    text = INDEX.read_text(encoding="utf-8").replace("| Light proofs |", "| Light proofs of old |", 1)
    assert any("Light proofs" in p for p in index_problems(text))


def test_a_kip_with_the_wrong_status_in_the_index_is_reported():
    text = INDEX.read_text(encoding="utf-8").replace("| Low-s signatures and their activation | Draft |",
                                                    "| Low-s signatures and their activation | Final |")
    assert any("KIP-0002" in p for p in proposal_problems(text, kips()))


def test_a_final_kip_without_released_vectors_is_reported():
    found = copy.deepcopy(kips())
    meta, text = found["docs/kip/KIP-0003-query-receipts-and-fees.md"]
    meta["status"] = "Final"
    assert any("Final" in p for p in kip_problems(found))
    meta["vectors"] = "spec/vectors/v9/none.json"
    assert any("does not exist" in p for p in kip_problems(found))


def test_a_kip_missing_a_required_section_is_reported():
    found = copy.deepcopy(kips())
    path = "docs/kip/KIP-0001-canonical-encoding-and-cids.md"
    meta, text = found[path]
    found[path] = (meta, text.replace("## Security considerations", "## Safety"))
    assert any("Security considerations" in p for p in kip_problems(found))
