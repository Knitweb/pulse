"""Plain regression tests for the defects the fuzz suite found (the seeds are in ``corpus/``).

Each of these used to raise an exception outside the decoder's documented error type, to
accept a second spelling of one value, or to leave a resource unbounded. The Hypothesis tests
would catch a return; these say what is expected in a few lines each.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

import fuzzsupport as fz
from knitweb.core import canonical, crypto
from knitweb.fabric.attest import check_record
from knitweb.fabric.feed import FeedHead
from knitweb.p2p import wire
from knitweb.quantum import simulator

pytestmark = pytest.mark.fuzz


@pytest.mark.parametrize("data", [
    bytes.fromhex("61ff"),        # text string that is not UTF-8
    bytes.fromhex("a18000"),      # map keyed by an array
    bytes.fromhex("a1a000"),      # map keyed by a map
    bytes.fromhex("a1f600"),      # map keyed by null
    bytes.fromhex("a1f500"),      # map keyed by true
    bytes.fromhex("a20100f500"),  # 1 and true would collapse onto one key
    bytes.fromhex("a20000f400"),  # 0 and false would collapse onto one key
])
def test_decode_rejects_with_canonical_error(data):
    with pytest.raises(canonical.CanonicalError):
        canonical.decode(data)


def test_frames_with_such_bodies_raise_wire_error():
    for body in (bytes.fromhex("a161ff00"), bytes.fromhex("a18000"), bytes.fromhex("a20100f500")):
        with pytest.raises(wire.WireError):
            wire.read_frame_bytes(len(body).to_bytes(4, "big") + body)


@pytest.mark.parametrize("value", ["\ud800", "a\udfffb"])
def test_encode_rejects_lone_surrogates_with_canonical_error(value):
    for wrapped in (value, [value], {"k": value}, {value: 1}):
        with pytest.raises(canonical.CanonicalError):
            canonical.encode(wrapped)
    assert not check_record({"author": value}, "bnotacid", "02" + "00" * 32, "30")


def test_address_has_one_spelling():
    addr = crypto.address("02" + "11" * 32)
    assert crypto.is_valid_address(addr)
    last = addr[-1]
    other = "b" if last != "b" else "a"
    for alias in (
        addr[:-1] + other,                       # other value for the unused trailing bits
        crypto.ADDRESS_HRP + addr[4:].upper(),   # upper case
        addr + "======",                         # explicit padding
    ):
        assert alias != addr
        assert crypto.is_valid_address(alias) is False
        with pytest.raises(ValueError):
            crypto.decode_address(alias)


@pytest.mark.parametrize("expr", ["1e999", "-1e999", "1e308*10", "1e308*10-1e308*10"])
def test_non_finite_angle_is_a_malformed_angle(expr):
    assert simulator._angle(expr) == 0.0


@pytest.mark.parametrize("angle", ["1e999", "1e308*10-1e308*10"])
def test_rotation_by_a_non_finite_angle_is_the_identity(angle):
    # Before: inf raised "math domain error"; nan ran on a nan statevector (every shot on 0).
    for gate in ("rx", "ry", "rz"):
        qasm = f"OPENQASM 2.0;\nqreg q[1];\nh q[0];\n{gate}({angle}) q[0];\nh q[0];"
        assert simulator.simulate_counts(qasm, 8, 1) == simulator.simulate_counts(
            "OPENQASM 2.0;\nqreg q[1];\nh q[0];\nh q[0];", 8, 1
        )
    cp = f"qreg q[2];\nh q[0];\nh q[1];\ncp({angle}) q[0],q[1];"
    assert simulator.simulate_counts(cp, 16, 1) == simulator.simulate_counts(
        "qreg q[2];\nh q[0];\nh q[1];\ncp(0) q[0],q[1];", 16, 1
    )


def test_operands_outside_the_register_are_ignored_like_unknown_gates():
    base = "OPENQASM 2.0;\nqreg q[2];\nh q[0];\ncx q[0],q[1];"
    expected = simulator.simulate_counts(base, 16, 3)
    for extra in ("h q[2];", "cx q[0],q[9];", "ccx q[0],q[1],q[7];", "swap q[1],q[99999999];",
                  "cswap q[1],q[0],q[999999999];", "rz(pi) q[5];", "h ;", "cx q[0];"):
        assert simulator.simulate_counts(base + "\n" + extra, 16, 3) == expected, extra


def test_extra_operands_beyond_the_arity_are_still_ignored_not_checked():
    # 'h q[0], q[7]' has always acted on q[0] only; it must keep doing so.
    with_extra = simulator.simulate_counts("qreg q[1];\nh q[0], q[7];", 16, 3)
    assert with_extra == simulator.simulate_counts("qreg q[1];\nh q[0];", 16, 3)


def test_shots_above_the_limit_are_refused_before_any_work():
    qasm = "OPENQASM 2.0;\nqreg q[1];\nh q[0];"
    with fz.time_cap("shots limit"):
        for shots in (simulator.MAX_SHOTS + 1, 10**18, 10**400):
            with pytest.raises(ValueError, match="exceeds the limit"):
                simulator.simulate_counts(qasm, shots, 1)
    # the limit is a parameter, and the shots a run is allowed are untouched by it
    assert sum(simulator.simulate_counts(qasm, 10, 1, max_shots=10).values()) == 10
    with pytest.raises(ValueError, match="exceeds the limit of 10"):
        simulator.simulate_counts(qasm, 11, 1, max_shots=10)
    assert simulator.simulate_counts(qasm, 64, 1) == simulator.simulate_counts(qasm, 64, 1, max_shots=64)


@pytest.mark.parametrize("shots", [1.0, 2.5, "5", None, True, b"5"])
def test_shots_must_be_an_integer(shots):
    with pytest.raises(ValueError, match="integer"):
        simulator.simulate_counts("qreg q[1];", shots, 1)


def test_a_run_at_the_limit_finishes_in_seconds():
    # 16 qubits is the worst case for the state; sampling is O(log) per shot, not O(2**n).
    qasm = "OPENQASM 2.0;\nqreg q[16];\nh q[0];\ncx q[0],q[15];"
    with fz.time_cap("shots limit"):
        counts = simulator.simulate_counts(qasm, simulator.MAX_SHOTS, 1)
    assert sum(counts.values()) == simulator.MAX_SHOTS
    assert set(counts) == {"0" * 16, "1" + "0" * 14 + "1"}


def test_signatures_are_made_in_low_s_form():
    priv, pub = crypto.generate_keypair()
    signer = crypto.Signer(priv)
    for i in range(40):
        message = b"m%d" % i
        for sig in (crypto.sign(priv, message), signer.sign(message)):
            assert crypto.is_low_s(sig) and crypto.verify(pub, message, sig)


def test_canonical_signature_folds_the_two_spellings():
    priv, pub = crypto.generate_keypair()
    message = b"twin"
    low = crypto.sign(priv, message)
    r, s = decode_dss_signature(bytes.fromhex(low))
    high = encode_dss_signature(r, crypto._ORDER - s).hex()
    assert crypto.canonical_signature(high) == low and crypto.canonical_signature(low) == low
    assert not crypto.is_low_s(high)
    # verify still accepts both spellings: refusing the high one is not decided yet
    assert crypto.verify(pub, message, low) and crypto.verify(pub, message, high)
    for bad in ("", "00", low.upper(), low + "00", " " + low, "3006020100020101"):
        with pytest.raises(ValueError):
            crypto.canonical_signature(bad)
        assert crypto.is_low_s(bad) is False


def test_stored_signatures_are_not_touched():
    """The vectors and the signed feed head are kept as they are: a high-s signature in them
    still verifies and still has the CID it was pinned with."""
    import json
    from pathlib import Path

    fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "lightnode_vectors.json"
    vectors = json.loads(fixtures.read_text())
    head = vectors["feed_head"]["head"]
    assert not crypto.is_low_s(head["sig"])
    assert FeedHead(**head).verify()
    for rec in vectors["node_records"]:
        assert canonical.cid(rec["record"]) == rec["cid"]
