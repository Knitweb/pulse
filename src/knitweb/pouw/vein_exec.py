"""Deterministic smart-contract procedures as proof-of-useful-work jobs.

A contract is a Fabric record whose procedures are pure expressions. A
:class:`SmartContractProcedureJob` calls one procedure with arguments; ``execute``
evaluates it and signs the canonical result, ``verify`` re-runs the job and checks
the digest, the re-executed bytes and the originator's signature. The job class
settles under uniform verification (see :mod:`knitweb.pouw.vein_register`), and
:mod:`knitweb.pouw.vein_bridge` publishes contracts and proofs into the Fabric.

This is the part of the former ``knitweb_vein`` package (0.1.1, MIT, archived) that
the bridge and its interop tests use. The expression language and the job/proof
shapes follow that release; the implementation is this repository's own and rests
on :mod:`knitweb.core.canonical` and :mod:`knitweb.core.crypto`, so results hash
as every other record does and signatures are ordinary low-s secp256k1 ECDSA.

Expression forms (``type`` selects one):

  ``identity``  ``{"input": name}``                 the named argument
  ``literal``   ``{"value": v}``                    a constant
  ``dict``      ``{"fields": {key: expr}}``         a map of evaluated fields
  ``list``      ``{"elements": [expr, ...]}``       a list of evaluated elements
  ``eq``        ``{"left": expr, "right": expr}``   equality, a bool
  ``add``       ``{"left": expr, "right": expr}``   integer sum (no floats, no bools)
  ``if``        ``{"cond": e, "then": e, "else": e}``  only the chosen branch runs

A procedure body is always an inline expression dict. A body given as a CID string
is refused: nothing resolves it, and a silent fallback would make verifiers
disagree. Evaluation is bounded (:data:`MAX_STEPS`, :data:`MAX_DEPTH`), so a
hostile contract cannot stall a verifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core import canonical, crypto

__all__ = [
    "ContractExecutionError",
    "ContractProof",
    "ProcedureSpec",
    "SmartContractProcedureJob",
    "SmartContractRecord",
    "MAX_STEPS",
    "MAX_DEPTH",
    "execute",
    "execute_procedure",
    "resolve_contract",
    "verify",
]

MAX_STEPS = 10_000  # expression nodes evaluated per procedure call
MAX_DEPTH = 64      # expression nesting


class ContractExecutionError(Exception):
    """A contract or procedure could not be resolved or evaluated."""


@dataclass(frozen=True)
class ProcedureSpec:
    """A stored procedure: name, parameter schema, inline expression body, return type."""

    name: str
    params: dict[str, str]
    body: dict
    returns: str = "any"

    def to_record(self) -> dict:
        return {"name": self.name, "params": self.params, "body": self.body, "returns": self.returns}


@dataclass(frozen=True)
class SmartContractRecord:
    """A contract as stored in the Fabric."""

    name: str
    originator: str
    procedures: dict[str, ProcedureSpec] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_record(self) -> dict:
        return {
            "kind": "smart-contract",
            "name": self.name,
            "originator": self.originator,
            "procedures": {n: p.to_record() for n, p in self.procedures.items()},
            "metadata": self.metadata,
        }

    def cid(self) -> str:
        return canonical.cid(self.to_record())


@dataclass(frozen=True)
class SmartContractProcedureJob:
    """A unit of useful work: call ``procedure_name`` of ``contract_asset`` with ``arguments``."""

    contract_asset: dict
    procedure_name: str
    arguments: dict[str, Any]
    originator_pub: str  # compressed secp256k1 key (hex) whose signature the result must carry


@dataclass(frozen=True)
class ContractProof:
    """The result of a job, with its canonical-result digest and the originator's signature."""

    result: dict
    signature: str
    digest: str  # SHA-256 (hex) of the canonical encoding of ``result``


class _Evaluator:
    """One bounded evaluation of a procedure body."""

    def __init__(self) -> None:
        self.steps = 0

    def eval(self, expr: Any, env: dict[str, Any], depth: int = 0) -> Any:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise ContractExecutionError(f"step limit exceeded ({MAX_STEPS})")
        if depth > MAX_DEPTH:
            raise ContractExecutionError(f"expression nested deeper than {MAX_DEPTH}")
        if not isinstance(expr, dict):
            raise ContractExecutionError(f"expression must be a dict, got {type(expr).__name__}")
        kind = expr.get("type")

        def sub(key: str) -> Any:
            return self.eval(self._need(expr, key), env, depth + 1)

        if kind == "identity":
            name = expr.get("input")
            if name not in env:
                raise ContractExecutionError(f"parameter not found: {name}")
            return env[name]
        if kind == "literal":
            return self._need(expr, "value")
        if kind == "dict":
            fields = self._need(expr, "fields")
            if not isinstance(fields, dict):
                raise ContractExecutionError("dict fields must be a dict")
            return {k: self.eval(v, env, depth + 1) for k, v in fields.items()}
        if kind == "list":
            elements = self._need(expr, "elements")
            if not isinstance(elements, list):
                raise ContractExecutionError("list elements must be a list")
            return [self.eval(e, env, depth + 1) for e in elements]
        if kind == "eq":
            return sub("left") == sub("right")
        if kind == "add":
            left, right = sub("left"), sub("right")
            for operand in (left, right):
                if isinstance(operand, bool) or not isinstance(operand, int):
                    raise ContractExecutionError(
                        f"add requires integer operands, got {type(operand).__name__}"
                    )
            return left + right
        if kind == "if":
            return sub("then") if sub("cond") else sub("else")
        raise ContractExecutionError(f"unsupported expression type: {kind!r}")

    @staticmethod
    def _need(expr: dict, key: str) -> Any:
        if key not in expr:
            raise ContractExecutionError(f"{expr.get('type')} expression needs {key!r}")
        return expr[key]


def resolve_contract(contract_asset: dict) -> dict:
    """Return ``contract_asset`` if it is a contract record, else raise.

    A CID string is refused: this module has no Fabric to fetch it from.
    """
    if not isinstance(contract_asset, dict):
        raise ContractExecutionError(
            f"contract_asset must be a contract record dict, got {type(contract_asset).__name__}"
        )
    if contract_asset.get("kind") != "smart-contract":
        raise ContractExecutionError(
            f"contract must have kind='smart-contract', got {contract_asset.get('kind')!r}"
        )
    return contract_asset


def execute_procedure(contract: dict, procedure_name: str, arguments: dict[str, Any]) -> Any:
    """Evaluate ``procedure_name`` of ``contract`` on ``arguments``; the value is canonical."""
    procedures = contract.get("procedures")
    if not isinstance(procedures, dict) or procedure_name not in procedures:
        raise ContractExecutionError(f"procedure not found: {procedure_name!r}")
    if not isinstance(arguments, dict):
        raise ContractExecutionError("arguments must be a dict")
    spec = procedures[procedure_name]
    body = spec.get("body") if isinstance(spec, dict) else None
    if isinstance(body, str):
        raise ContractExecutionError(f"procedure bodies by CID are not supported: {body}")
    if not isinstance(body, dict) or not body:
        raise ContractExecutionError(f"procedure {procedure_name!r} has no expression body")
    return _Evaluator().eval(body, arguments)


def _result_bytes(value: Any) -> tuple[dict, bytes]:
    """Wrap a non-dict value as ``{"value": v}`` and return it with its canonical bytes."""
    result = value if isinstance(value, dict) else {"value": value}
    try:
        return result, canonical.encode(result)
    except (canonical.CanonicalError, RecursionError) as exc:
        raise ContractExecutionError(f"result is not canonical: {exc}") from exc


def execute(job: SmartContractProcedureJob, originator_priv: str) -> ContractProof:
    """Run ``job`` and sign its canonical result with ``originator_priv`` (a private-key hex)."""
    contract = resolve_contract(job.contract_asset)
    result, data = _result_bytes(execute_procedure(contract, job.procedure_name, job.arguments))
    return ContractProof(
        result=result,
        signature=crypto.sign(originator_priv, data),
        digest=crypto.sha256_hex(data),
    )


def verify(job: SmartContractProcedureJob, proof: ContractProof) -> bool:
    """True iff ``proof`` is the originator's signature on exactly what re-running ``job`` yields.

    Checks the digest of the claimed result, re-executes the job and compares the
    canonical bytes, then verifies the signature with ``job.originator_pub``. Any
    failure, including a job that does not run, is ``False``: this never raises on
    input from a peer.
    """
    if not isinstance(proof, ContractProof) or not isinstance(proof.result, dict):
        return False
    try:
        _, claimed = _result_bytes(proof.result)
        if crypto.sha256_hex(claimed) != proof.digest:
            return False
        contract = resolve_contract(job.contract_asset)
        _, rerun = _result_bytes(execute_procedure(contract, job.procedure_name, job.arguments))
        if rerun != claimed:
            return False
    except ContractExecutionError:
        return False
    return crypto.verify(job.originator_pub, claimed, proof.signature)
