"""AccountNode.bound_subject — optional personhood-attestation link for Sybil-resistant committees."""
import pytest

from knitweb.ledger.node import AccountNode


def test_default_account_has_no_bound_subject():
    a = AccountNode()
    assert a.bound_subject is None


def test_bind_subject_stores_the_digest():
    a = AccountNode()
    a.bind_subject("digest:abc123")
    assert a.bound_subject == "digest:abc123"


def test_bound_subject_can_be_set_at_construction():
    a = AccountNode(bound_subject="digest:preset")
    assert a.bound_subject == "digest:preset"


def test_rebinding_overwrites_the_previous_subject():
    a = AccountNode()
    a.bind_subject("digest:first")
    a.bind_subject("digest:second")
    assert a.bound_subject == "digest:second"


def test_bind_subject_rejects_empty_or_non_str():
    a = AccountNode()
    with pytest.raises(ValueError):
        a.bind_subject("")
    with pytest.raises(ValueError):
        a.bind_subject(None)


def test_bound_subject_does_not_affect_settlement():
    a = AccountNode(bound_subject="digest:alice", genesis_balances={"PLS": 100})
    b = AccountNode()
    a.transfer_to(b, "PLS", 10, timestamp=1)
    assert a.balance("PLS") == 90 and b.balance("PLS") == 10
