"""Pulse Python runs the whole cross-client conformance vector set (``spec/vectors/``).

``web/lightnode.js`` runs the same files in ``tests/js/conformance.test.mjs``; ledgerfield fetches
them pinned by commit SHA. The format and the versioning rule are in ``spec/vectors/README.md``.

Pulse Python implements every capability, so no case is skipped: a case whose ``expect`` is
``accept`` or ``accept-for-now`` must be accepted, one whose ``expect`` is ``reject`` must be refused
with the typed error of the layer (``CanonicalError`` for canonical bytes, ``ValueError`` for
signature helpers, a ``False`` verdict for verifiers).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from knitweb.core import activation, canonical, crypto
from knitweb.fabric.attest import Attestation, check_record
from knitweb.fabric.checkpoint import Checkpoint
from knitweb.fabric.equivocation import VoteSlashing, slashable_offence, verify_vote_slashing, vote_epochs
from knitweb.fabric.finality_proof import verify_proof

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "spec" / "vectors"


def _released() -> list[str]:
    text = (VECTORS / "RELEASED").read_text()
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def _load(version: str) -> dict[str, dict]:
    return {p.name: json.loads(p.read_text()) for p in sorted((VECTORS / version).glob("*.json"))}


SETS = {v: _load(v) for v in _released()}
MANIFESTS = {v: docs.pop("manifest.json") for v, docs in SETS.items()}
# Every released version, in RELEASED order; a case with the same id in a later version replaces the earlier one.
_EFFECTIVE = {case["id"]: (v, case) for v, docs in SETS.items() for doc in docs.values() for case in doc["cases"]}
CASES = list(_EFFECTIVE.values())
OPS = {
    "encode", "encode_reject", "decode_reject", "decode_accept", "cid_of_bytes", "address", "verify", "canonical_signature",
    "node_record", "check_record", "attestation", "cid_of_record", "vote_epochs", "slashable_offence",
    "vote_slashing", "finality_proof", "ingest_signature",
}


# ---------------------------------------------------------------------------
# Tagged values
# ---------------------------------------------------------------------------

def untag(v):
    if isinstance(v, list):
        return [untag(x) for x in v]
    if isinstance(v, dict):
        if len(v) == 1:
            (tag, body), = v.items()
            if tag == "$bytes":
                return bytes.fromhex(body)
            if tag == "$int":
                return int(body)
            if tag == "$utf16":
                return bytes.fromhex(body).decode("utf-16-be", "surrogatepass")
            if tag == "$float":
                return float(body)
            if tag == "$map":
                return {untag(k): untag(x) for k, x in body}
        return {k: untag(x) for k, x in v.items()}
    return v


def cbor_bytes(spec) -> bytes:
    """The ``cbor`` of a case: hex, or ``{"$repeat": {head, fill, count}}`` for input too big to write out."""
    if isinstance(spec, str):
        return bytes.fromhex(spec)
    rep = spec["$repeat"]
    return bytes.fromhex(rep["head"]) + bytes.fromhex(rep["fill"]) * rep["count"]


def accepted(case) -> bool:
    return case["expect"] in ("accept", "accept-for-now")


# ---------------------------------------------------------------------------
# One runner per op
# ---------------------------------------------------------------------------

def run_encode(case):
    value, body = untag(case["value"]), bytes.fromhex(case["cbor"])
    assert canonical.encode(value) == body
    assert canonical.cid(value) == case["cid"]
    assert canonical.decode(body) == value
    assert canonical.encode(canonical.decode(body)) == body


def run_encode_reject(case):
    with pytest.raises(canonical.CanonicalError):
        canonical.encode(untag(case["value"]))


def run_decode_reject(case):
    with pytest.raises(canonical.CanonicalError):
        canonical.decode(cbor_bytes(case["cbor"]))


def run_decode_accept(case):
    body = cbor_bytes(case["cbor"])
    value = canonical.decode(body)
    kind = {bytes: "bytes", str: "text", list: "array", dict: "map"}[type(value)]
    assert (kind, len(value)) == (case["check"]["type"], case["check"]["length"])
    assert canonical.encode(value) == body


def run_cid_of_bytes(case):
    body = bytes.fromhex(case["bytes"])
    assert hashlib.sha256(body).hexdigest() == case["digest"]
    assert canonical.cid_of_encoded(body) == case["cid"]


def run_address(case):
    if accepted(case):
        assert crypto.address(case["pub"]) == case["address"]
        assert crypto.is_valid_address(case["address"])
    else:
        with pytest.raises(ValueError):
            crypto.address(case["pub"])


def run_verify(case):
    verdict = crypto.verify(case["pub"], bytes.fromhex(case["msg"]), case["sig"])
    assert verdict is accepted(case)
    if "low_s" in case:
        assert crypto.is_low_s(case["sig"]) is case["low_s"]


def run_canonical_signature(case):
    if accepted(case):
        assert crypto.canonical_signature(case["sig"]) == case["low"]
        assert crypto.is_low_s(case["low"])
    else:
        with pytest.raises(ValueError):
            crypto.canonical_signature(case["sig"])
        assert crypto.is_low_s(case["sig"]) is False


def run_node_record(case):
    """A collector verifies a light-node record with stock ``cryptography`` over the canonical bytes."""
    record = untag(case["record"])
    assert canonical.cid(record) == case["cid"]
    body = dict(record)
    sig = bytes.fromhex(body.pop("sig"))
    message = canonical.encode(body)
    raw = bytes.fromhex(body["pubkey"]["key"])
    try:
        if body["pubkey"]["alg"] == "ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(sig, message)
        else:  # WebCrypto ECDSA P-256: raw r||s
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw).verify(
                encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        verdict = True
    except InvalidSignature:
        verdict = False
    assert verdict is accepted(case)


def run_check_record(case):
    verdict = check_record(untag(case["record"]), case["cid"], case["author_pub"], case["sig"],
                           author_field=case["author_field"])
    assert (verdict.ok, verdict.reason) == (accepted(case), case["reason"])


def run_attestation(case):
    record = untag(case["record"])
    env = Attestation(record, case["author_pub"], case["sig"])
    assert env.verify(author_field=case["author_field"]) is accepted(case)
    if "cid" in case:
        assert env.cid == case["cid"]


def run_cid_of_record(case):
    record = untag(case["record"])
    assert canonical.cid(record) == case["cid"]
    if record.get("kind") == "checkpoint":  # the class that reads and writes this record agrees
        checkpoint = Checkpoint.from_record(record)
        assert checkpoint.to_record() == record
        assert checkpoint.cid == case["cid"]


def run_vote_epochs(case):
    epochs = vote_epochs(untag(case["record"]))
    assert (None if epochs is None else list(epochs)) == case["epochs"]


def run_slashable_offence(case):
    assert slashable_offence(untag(case["a"]), untag(case["b"])) == case["offence"]


def run_vote_slashing(case):
    record = case["record"]
    evidence = VoteSlashing(record.get("author_pub"), record.get("offence"), record.get("vote_a"),
                            record.get("vote_b"), record.get("reporter"))
    if case.get("why") != "structure":
        assert evidence.to_record() == record
        assert evidence.cid == case["cid"]
    # no work_check: evidence that needs a re-execution never verifies on its own
    assert verify_vote_slashing(evidence) is accepted(case)


def run_finality_proof(case):
    result = verify_proof(untag(case["proof"]), trusted_set=case["trusted_set"], network=case["network"],
                          min_epoch=case["min_epoch"])
    assert (result.ok, result.reason) == (accepted(case), case["reason"])
    if accepted(case):
        assert (result.epoch, result.cid, result.kind) == (case["epoch"], case["cid"], case["kind"])


def run_ingest_signature(case):
    """The ingest rule of protocol v2 (``v4``, KIP-0002): refuse a new high-s signature from the
    activation epoch on; judge history by ``crypto.verify`` alone."""
    verdict = activation.signature_accepted(
        case["pub"], bytes.fromhex(case["msg"]), case["sig"], context=case["context"],
        finalised_epoch=case["finalised_epoch"], activation_epoch=case["activation_epoch"])
    assert verdict is accepted(case)
    if case["context"] == "historical":   # history never depends on the epochs
        assert crypto.verify(case["pub"], bytes.fromhex(case["msg"]), case["sig"]) is accepted(case)


RUNNERS = {name[4:]: fn for name, fn in globals().items() if name.startswith("run_") and callable(fn)}


def _tagged(case):
    """Cases name their JSON values with tags; the vote-slashing record is plain JSON."""
    if case["op"] == "vote_slashing":
        case = dict(case, record=untag(case["record"]))
    return case


@pytest.mark.parametrize("version,case", CASES, ids=[c["id"] for _, c in CASES])
def test_case(version, case):
    assert not case.get("requires") or set(case["requires"]) <= set(MANIFESTS[version]["capabilities"])
    RUNNERS[case["op"]](_tagged(case))


# ---------------------------------------------------------------------------
# The set itself
# ---------------------------------------------------------------------------

def test_a_released_version_exists_and_every_op_has_a_runner():
    assert _released()[0] == "v1"
    assert set(RUNNERS) == OPS
    assert {case["op"] for _, case in CASES} == OPS


def test_case_ids_are_unique_and_well_formed():
    for version, docs in SETS.items():   # unique inside a version; across versions a later id replaces an earlier one
        ids = [case["id"] for doc in docs.values() for case in doc["cases"]]
        assert len(ids) == len(set(ids)), version
    for _, case in CASES:
        assert case["expect"] in ("accept", "reject", "accept-for-now"), case["id"]
        assert case["id"].split("/")[1] == case["op"], case["id"]


def test_accept_for_now_is_only_the_high_s_twin():
    # #434: the high-s form verifies today; refusing it is a protocol decision, so it belongs to a new version.
    marked = [case for _, case in CASES if case["expect"] == "accept-for-now"]
    assert marked
    assert {case.get("why") for case in marked} == {"high-s-twin"}


@pytest.mark.parametrize("version", sorted(SETS))
def test_manifest_matches_the_files(version):
    manifest = MANIFESTS[version]
    on_disk = sorted(p.name for p in (VECTORS / version).glob("*.json") if p.name != "manifest.json")
    assert on_disk == sorted(manifest["files"])
    for name, entry in manifest["files"].items():
        data = (VECTORS / version / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], name
        assert len(SETS[version][name]["cases"]) == entry["cases"], name
    assert manifest["total"] == sum(e["cases"] for e in manifest["files"].values())


def test_case_counts_by_op():
    counts = Counter(case["op"] for _, case in CASES)
    # every layer is covered: a regression to one empty suite must not pass silently
    assert all(counts[op] >= 5 for op in OPS if op not in {"cid_of_record", "decode_accept"}), counts
    assert counts["decode_accept"] >= 4
    assert counts["ingest_signature"] >= 20
    assert counts["decode_reject"] >= 50 and counts["encode_reject"] >= 15


def _generator():
    spec = importlib.util.spec_from_file_location("gen_conformance_vectors", ROOT / "tools" / "gen_conformance_vectors.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["gen_conformance_vectors"] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("version", sorted(SETS))
def test_generator_reproduces_the_released_files_byte_for_byte(version):
    # Deterministic keys and RFC 6979 signatures: a changed generator or a changed file shows up here.
    gen = _generator()
    for name, data in gen.render_version(version).items():
        assert (VECTORS / version / name).read_bytes() == data, name


def test_v4_does_not_override_a_v1_case_and_leaves_the_historical_rule_alone():
    # A later version replaces an earlier case with the same id. v4 uses an op and ids of its own,
    # so every v1 high-s verdict is still "accept-for-now" and verify still accepts both spellings.
    v1_ids = {case["id"] for docs in [SETS["v1"]] for doc in docs.values() for case in doc["cases"]}
    v4_ids = {case["id"] for doc in SETS["v4"].values() for case in doc["cases"]}
    assert not v1_ids & v4_ids
    assert {case["op"] for doc in SETS["v4"].values() for case in doc["cases"]} == {"ingest_signature"}
    assert {c["expect"] for doc in SETS["v4"].values() for c in doc["cases"]} == {"accept", "reject"}
    high_s = [c for v, c in CASES if c["id"].startswith("signatures/verify/high-s")]
    assert high_s and all(c["expect"] == "accept-for-now" for c in high_s)


def test_v4_covers_the_epoch_boundary_both_contexts_and_the_live_head():
    cases = {c["id"].split("/")[-1]: c for doc in SETS["v4"].values() for c in doc["cases"]}
    assert cases["high-s-one-epoch-before-activation"]["expect"] == "accept"
    assert cases["high-s-at-activation"]["expect"] == "reject"       # the activation epoch itself counts
    assert cases["high-s-historical-after-activation"]["expect"] == "accept"
    assert cases["high-s-no-activation"]["activation_epoch"] is None
    assert cases["live-feed-head-historical-after-activation"]["expect"] == "accept"
    assert {c["context"] for c in cases.values()} == {"ingest", "historical"}
