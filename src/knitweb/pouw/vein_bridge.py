"""Vein bridge: publish contracts and execution proofs to the P2P Fabric.

Integrates Vein contract execution proofs into Pulse's fabric. Contracts and
proofs propagate over the existing InventoryRelay + ReconcileSession rails (no
new transport protocol).

Two flavours, mirroring :mod:`knitweb.quantum.publish`:

  - ``publish_contract_async`` / ``publish_proof_async`` await a live
    :class:`~knitweb.fabric.node.FabricNode`, whose ``weave``/``link`` are
    coroutines that also announce each CID to peers.
  - ``publish_contract`` / ``publish_proof`` are synchronous and take a plain
    :class:`~knitweb.fabric.web.Web` (tests, offline indexing). Nothing is
    announced. Passing a ``FabricNode`` raises ``TypeError``: its coroutines
    would otherwise never run and nothing would be woven (#380).

Design:
  - publish_contract(node, record) → weave the contract record
  - publish_proof(node, job, proof, contract_cid) → weave the proof record and
    link it to the contract (proof --[executes]--> contract)
  - Result: node B receives both contract + proof, independently re-executes
    and verifies, decides to accept or slash
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..fabric.node import FabricNode
    from ..fabric.web import Web
    from knitweb_vein import ContractProof, SmartContractProcedureJob

__all__ = [
    "publish_contract",
    "publish_proof",
    "publish_contract_async",
    "publish_proof_async",
]


def _proof_record(job, proof, contract_cid: str) -> dict:
    """The canonical-serializable proof record for ``job``/``proof``."""
    return {
        "kind": "smart-contract-procedure-proof",
        "job_class": "smart-contract-procedure",
        "contract_cid": contract_cid,
        "procedure_name": job.procedure_name,
        "arguments": job.arguments,
        "originator_pub": job.originator_pub,
        "result": proof.result,
        "signature": proof.signature,
        "digest": proof.digest,
    }


def _sync(result, name: str):
    """Return ``result``; refuse a coroutine from an async node instead of dropping it."""
    if inspect.isawaitable(result):
        if inspect.iscoroutine(result):
            result.close()  # never scheduled: close it so no "never awaited" warning
        raise TypeError(
            f"{name}() takes a plain Web; for a FabricNode use await {name}_async()"
        )
    return result


def publish_contract(node: Web, record: dict) -> str:
    """Weave a smart contract record into a local ``Web``; return its CID.

    Idempotent: weaving the same record twice returns the same CID. Use
    :func:`publish_contract_async` for a live ``FabricNode``.
    """
    return _sync(node.weave(record), "publish_contract")


def publish_proof(
    node: Web,
    job: SmartContractProcedureJob,
    proof: ContractProof,
    contract_cid: str,
) -> str:
    """Weave a proof record into a local ``Web`` and link it to its contract.

    Creates ``proof --[executes]--> contract`` and returns the proof CID. Use
    :func:`publish_proof_async` for a live ``FabricNode``.
    """
    proof_cid = _sync(node.weave(_proof_record(job, proof, contract_cid)), "publish_proof")
    node.link(src=proof_cid, dst=contract_cid, rel="executes", weight=1)
    return proof_cid


async def publish_contract_async(node: FabricNode, record: dict) -> str:
    """Weave a contract record into a running ``FabricNode`` and announce it to peers.

    Returns the contract CID (idempotent, like :func:`publish_contract`).
    """
    return await node.weave(record)


async def publish_proof_async(
    node: FabricNode,
    job: SmartContractProcedureJob,
    proof: ContractProof,
    contract_cid: str,
) -> str:
    """Weave a proof into a running ``FabricNode``, link it to its contract, announce both.

    The contract must already be woven on ``node``. Peers receive the proof record
    and the ``executes`` edge, then verify independently and decide whether to
    accept and propagate further. Returns the proof CID.
    """
    proof_cid = await node.weave(_proof_record(job, proof, contract_cid))
    await node.link(src=proof_cid, dst=contract_cid, rel="executes", weight=1)
    return proof_cid
