"""Plain regression tests for the defects the fuzz suite found (the seeds are in ``corpus/``).

Each of these used to raise an exception outside the decoder's documented error type, or to
accept a second spelling of one value. The Hypothesis tests would catch a return; these say
what is expected in one line each.
"""

import pytest

from knitweb.core import canonical, crypto
from knitweb.fabric.attest import check_record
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
