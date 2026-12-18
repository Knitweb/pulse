"""The vein procedure executor (``knitweb.pouw.vein_exec``): expressions, limits, verification."""

from __future__ import annotations

import pytest

from knitweb.core import canonical
from knitweb.core.crypto import generate_keypair, verify as ecdsa_verify
from knitweb.pouw import vein_exec as vx
from knitweb.pouw.vein_exec import (
    ContractExecutionError,
    ContractProof,
    ProcedureSpec,
    SmartContractProcedureJob,
    SmartContractRecord,
    execute,
    verify,
)

PRIV, PUB = generate_keypair()


def _ident(name: str) -> dict:
    return {"type": "identity", "input": name}


def _job(body, args=None, *, pub: str = PUB) -> SmartContractProcedureJob:
    spec = ProcedureSpec(name="p", params={}, body=body)
    contract = SmartContractRecord(name="C", originator=pub, procedures={"p": spec})
    return SmartContractProcedureJob(contract.to_record(), "p", args or {}, pub)


def _run(body, args=None):
    return execute(_job(body, args), PRIV).result


def test_expression_forms():
    assert _run(_ident("x"), {"x": 7}) == {"value": 7}
    assert _run({"type": "literal", "value": "hi"}) == {"value": "hi"}
    assert _run({"type": "add", "left": _ident("a"), "right": {"type": "literal", "value": 3}}, {"a": 4}) == {"value": 7}
    assert _run({"type": "eq", "left": _ident("a"), "right": _ident("b")}, {"a": 1, "b": 1}) == {"value": True}
    assert _run({"type": "list", "elements": [_ident("a"), {"type": "literal", "value": 2}]}, {"a": 1}) == {"value": [1, 2]}
    assert _run({"type": "dict", "fields": {"k": _ident("a")}}, {"a": 5}) == {"k": 5}


def test_if_runs_only_the_chosen_branch():
    body = {
        "type": "if",
        "cond": {"type": "eq", "left": _ident("a"), "right": {"type": "literal", "value": 1}},
        "then": {"type": "literal", "value": "yes"},
        "else": _ident("missing"),  # would raise if evaluated
    }
    assert _run(body, {"a": 1}) == {"value": "yes"}
    with pytest.raises(ContractExecutionError, match="parameter not found"):
        _run(body, {"a": 2})


@pytest.mark.parametrize(
    "body, args",
    [
        ({"type": "add", "left": _ident("a"), "right": _ident("b")}, {"a": True, "b": 1}),  # bool is not an int here
        ({"type": "add", "left": _ident("a"), "right": _ident("b")}, {"a": "1", "b": 1}),
        ({"type": "literal"}, {}),  # missing "value"
        ({"type": "nope"}, {}),
        ({"type": "dict", "fields": []}, {}),
        ({"type": "literal", "value": 1.5}, {}),  # a float result is not canonical
        ("some-cid-string", {}),  # bodies by CID are refused, not guessed
    ],
)
def test_bad_procedures_raise_a_contract_error(body, args):
    with pytest.raises(ContractExecutionError):
        _run(body, args)


def test_unknown_procedure_and_bad_contract():
    job = _job(_ident("x"), {"x": 1})
    with pytest.raises(ContractExecutionError, match="procedure not found"):
        execute(SmartContractProcedureJob(job.contract_asset, "other", {}, PUB), PRIV)
    with pytest.raises(ContractExecutionError, match="kind='smart-contract'"):
        execute(SmartContractProcedureJob({"kind": "blob"}, "p", {}, PUB), PRIV)
    with pytest.raises(ContractExecutionError, match="record dict"):
        execute(SmartContractProcedureJob("bafy-cid", "p", {}, PUB), PRIV)


def test_evaluation_is_bounded():
    shared = {"type": "literal", "value": 1}
    for _ in range(20):  # a doubling tree built from shared sub-objects: tiny in memory, huge to walk
        shared = {"type": "add", "left": shared, "right": shared}
    with pytest.raises(ContractExecutionError, match="step limit"):
        _run(shared)
    deep = {"type": "literal", "value": 0}
    for _ in range(vx.MAX_DEPTH + 2):
        deep = {"type": "if", "cond": {"type": "literal", "value": True}, "then": deep, "else": deep}
    with pytest.raises(ContractExecutionError):
        _run(deep)


def test_proof_matches_pulse_crypto_and_canonical_bytes():
    job = _job({"type": "add", "left": _ident("a"), "right": _ident("b")}, {"a": 1, "b": 2})
    proof = execute(job, PRIV)
    data = canonical.encode(proof.result)
    assert proof.result == {"value": 3}
    assert ecdsa_verify(PUB, data, proof.signature)
    assert verify(job, proof)


def test_contract_record_and_cid_are_canonical():
    spec = ProcedureSpec("p", {"a": "int"}, _ident("a"), returns="int")
    contract = SmartContractRecord("C", PUB, {"p": spec}, {"v": 1})
    record = contract.to_record()
    assert record["procedures"]["p"]["body"] == _ident("a")  # inline, never a body CID
    assert contract.cid() == canonical.cid(record)


def test_verify_rejects_every_kind_of_bad_proof():
    job = _job({"type": "add", "left": _ident("a"), "right": _ident("b")}, {"a": 1, "b": 2})
    proof = execute(job, PRIV)
    assert verify(job, proof)

    other_priv, other_pub = generate_keypair()
    wrong_signer = execute(job, other_priv)  # signed by a key that is not job.originator_pub
    assert not verify(job, wrong_signer)
    assert not verify(job, ContractProof({"value": 4}, proof.signature, proof.digest))  # result tampered
    assert not verify(job, ContractProof(proof.result, proof.signature, "00" * 32))  # digest tampered
    assert not verify(job, ContractProof(proof.result, "00" * 70, proof.digest))  # junk signature
    assert not verify(job, ContractProof(proof.result, "zz", proof.digest))
    # a different job's arguments do not re-execute to this result
    other_args = SmartContractProcedureJob(job.contract_asset, "p", {"a": 5, "b": 5}, PUB)
    assert not verify(other_args, proof)
    # a job that does not run, and values that are not proofs, are False, never an exception
    broken = SmartContractProcedureJob(job.contract_asset, "missing", {}, PUB)
    assert not verify(broken, proof)
    assert not verify(job, "not a proof")  # type: ignore[arg-type]
    assert not verify(job, ContractProof("x", proof.signature, proof.digest))  # type: ignore[arg-type]
    assert not verify(SmartContractProcedureJob(job.contract_asset, "p", job.arguments, "04" + "11" * 64), proof)


def test_execution_is_deterministic():
    job = _job({"type": "dict", "fields": {"z": _ident("a"), "a": _ident("a")}}, {"a": 9})
    assert execute(job, PRIV).digest == execute(job, PRIV).digest
