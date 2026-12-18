"""Integration test: Vein contract procedures over the Fabric.

Verifies the flow between two local Webs:
  1. Node A executes a smart contract procedure (pouw.vein_exec)
  2. Node A publishes contract + proof into its Web (pouw.vein_bridge)
  3. Node B receives both records (handed over as anti-entropy would deliver them)
  4. Node B independently re-verifies the proof from the woven records
  5. A tampered proof fails verification

Contract records keep each procedure body as an inline expression dict, the one form
the executor runs. These tests need no external package: the executor lives in
``knitweb.pouw.vein_exec`` and runs in CI like every other test (#451).
"""

from __future__ import annotations

import unittest

from knitweb.core import canonical
from knitweb.fabric.web import Web
from knitweb.pouw.vein_bridge import publish_contract, publish_proof
from knitweb.pouw.vein_exec import (
    ContractProof,
    ProcedureSpec,
    SmartContractProcedureJob,
    SmartContractRecord,
    execute,
    verify,
)
from knitweb.pouw.vein_register import *  # noqa: F401,F403


class TestVeinP2P(unittest.TestCase):
    """2-node contract execution and verification."""

    def setUp(self):
        """Set up two local Fabric webs."""
        self.web_a = Web()
        self.web_b = Web()

        # Generate keypair for contract originator
        from knitweb.core.crypto import generate_keypair
        self.priv, self.pub = generate_keypair()

        # Create a simple test contract
        add_spec = ProcedureSpec(
            name="add",
            params={"a": "int", "b": "int"},
            body={
                "type": "add",
                "left": {"type": "identity", "input": "a"},
                "right": {"type": "identity", "input": "b"},
            },
            returns="int",
        )

        self.contract = SmartContractRecord(
            name="TestAddContract",
            originator=self.pub,
            procedures={"add": add_spec},
        )
        self.record = self.contract.to_record()

    def _job(self, record: dict, a: int, b: int) -> SmartContractProcedureJob:
        return SmartContractProcedureJob(
            contract_asset=record,
            procedure_name="add",
            arguments={"a": a, "b": b},
            originator_pub=self.pub,
        )

    def test_contract_weave_and_sync(self):
        """A contract published on node A weaves to the same CID on node B."""
        cid_a = publish_contract(self.web_a, self.record)
        self.assertEqual(cid_a, canonical.cid(self.record))

        # Anti-entropy hands node B the record body; B re-derives the same CID.
        record = self.web_a.get(cid_a)
        self.assertIsNotNone(record, "Contract should be weaveable")
        cid_b = self.web_b.weave(record)
        self.assertEqual(cid_a, cid_b)
        self.assertEqual(self.web_b.get(cid_b), self.record)

    def test_contract_proof_verification(self):
        """Test execute → verify round-trip for a contract procedure."""
        job = self._job(self.record, 10, 32)

        # Node A executes the job
        proof = execute(job, self.priv)

        # Verify the proof is valid
        is_valid = verify(job, proof)
        self.assertTrue(is_valid, "Proof should be valid")

        # Verify result is correct
        self.assertEqual(proof.result, {"value": 42})

    def test_deterministic_execution(self):
        """Test that executing the same job twice yields the same proof digest."""
        job = self._job(self.record, 7, 13)

        proof1 = execute(job, self.priv)
        proof2 = execute(job, self.priv)

        # Same result digest
        self.assertEqual(proof1.digest, proof2.digest)

        # Both verify independently
        self.assertTrue(verify(job, proof1))
        self.assertTrue(verify(job, proof2))

    def test_proof_tampering_detected(self):
        """Test that tampering with the proof is detected on verification."""
        job = self._job(self.record, 5, 6)

        proof = execute(job, self.priv)

        # Tamper with the result
        tampered_proof = ContractProof(
            result={"value": 999},
            signature=proof.signature,
            digest=proof.digest,
        )

        # Verification should fail
        is_valid = verify(job, tampered_proof)
        self.assertFalse(is_valid, "Tampered proof should not verify")

    def test_published_proof_reverified_on_peer(self):
        """Node B re-verifies a proof from the records node A published."""
        contract_cid = publish_contract(self.web_a, self.record)
        job = self._job(self.web_a.get(contract_cid), 20, 22)
        proof = execute(job, self.priv)
        proof_cid = publish_proof(self.web_a, job, proof, contract_cid)
        self.assertEqual(self.web_a.neighbors(proof_cid, rel="executes"), [contract_cid])

        # Node B receives both records and rebuilds the job + proof from them.
        for cid in (contract_cid, proof_cid):
            self.assertEqual(self.web_b.weave(self.web_a.get(cid)), cid)
        proof_rec = self.web_b.get(proof_cid)
        job_b = SmartContractProcedureJob(
            contract_asset=self.web_b.get(proof_rec["contract_cid"]),
            procedure_name=proof_rec["procedure_name"],
            arguments=proof_rec["arguments"],
            originator_pub=proof_rec["originator_pub"],
        )
        proof_b = ContractProof(
            result=proof_rec["result"],
            signature=proof_rec["signature"],
            digest=proof_rec["digest"],
        )
        self.assertTrue(verify(job_b, proof_b))
        self.assertEqual(proof_b.result, {"value": 42})


if __name__ == "__main__":
    unittest.main()
