"""QASM angle expressions: plain arithmetic only, same values as before."""

import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

import knitweb
from knitweb.quantum import QuantumCircuitJob, execute, simulate_counts
from knitweb.quantum.simulator import MAX_ANGLE_EXPR_LEN, _angle


@pytest.mark.property
@pytest.mark.parametrize(
    "expr, expected",
    [
        ("pi/2", math.pi / 2),
        ("-pi/4", -math.pi / 4),
        ("+pi/2", math.pi / 2),
        ("-(pi/4)", -(math.pi / 4)),
        ("2*pi/3", 2 * math.pi / 3),
        ("3*pi/2", 3 * math.pi / 2),
        ("pi-pi", 0.0),
        ("--pi", math.pi),
        ("0.5", 0.5),
        (".5", 0.5),
        ("1e-3", 1e-3),
        ("-0.7853981633974483", -0.7853981633974483),
        (" pi / 2 ", math.pi / 2),
        ("7", 7.0),
    ],
)
def test_angle_expressions_match_plain_arithmetic(expr, expected):
    value = _angle(expr)
    assert type(value) is float
    assert value == expected


@pytest.mark.property
@pytest.mark.parametrize(
    "expr",
    ["", " ", "1/0", "()", "1 2", "...", "pi(2)", "e", "abs(1)", "__import__", "1;2", "2**3", "pi//2"],
)
def test_malformed_or_unsupported_angle_is_zero(expr):
    assert _angle(expr) == 0.0


@pytest.mark.property
def test_angle_expression_length_is_capped():
    ok = "+".join(["1"] * (MAX_ANGLE_EXPR_LEN // 2))
    assert len(ok) <= MAX_ANGLE_EXPR_LEN and _angle(ok) == float(MAX_ANGLE_EXPR_LEN // 2)
    too_long = "+".join(["1"] * MAX_ANGLE_EXPR_LEN)
    assert _angle(too_long) == 0.0
    assert _angle("(" * 500 + "1" + ")" * 500) == 0.0


@pytest.mark.property
def test_exponent_expression_returns_promptly():
    """Exponentiation is not part of the angle grammar; it evaluates to 0.0 at once."""
    code = "from knitweb.quantum.simulator import _angle; print(_angle('9**9**9'))"
    src = str(Path(knitweb.__file__).resolve().parents[1])  # the package under test
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([src, os.environ.get("PYTHONPATH", "")])}
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=10, check=True, env=env
    )
    assert out.stdout.strip() == "0.0"


ROTATIONS = """OPENQASM 2.0;
include "qelib1.inc";
qreg q[3];
h q[0];
rx(pi/3) q[1];
ry(-pi/4) q[2];
rz(0.3) q[0];
cp(pi/2) q[0],q[1];
cu1(-3*pi/8) q[1],q[2];
rx(1e-1) q[2];
cx q[0],q[2];
"""


@pytest.mark.property
def test_rotation_circuit_results_are_pinned():
    """Counts and proof digest for a circuit using every angle-taking gate are stable."""
    counts = simulate_counts(ROTATIONS, shots=1000, seed=7)
    assert counts == {
        "000": 357, "001": 61, "010": 108, "011": 17,
        "100": 55, "101": 269, "110": 17, "111": 116,
    }
    proof = execute(QuantumCircuitJob(qasm=ROTATIONS, shots=1000, seed=7))
    assert proof.digest == "f14c336447d9f29caec30e9d8bc9711bf5c0c5acedb9fdf36c807a547b526b40"
