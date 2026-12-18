"""Fuzz: the QASM angle-expression parser and the simulator front end (``quantum/simulator.py``)."""

import pytest
from hypothesis import given, strategies as st

import fuzzsupport as fz

pytestmark = pytest.mark.fuzz


@given(fz.angle_texts)
def test_angle_never_raises_and_is_finite(expr):
    fz.check_angle(expr)


@pytest.mark.parametrize("expr", [
    "1e999", "-1e999", "1e308*10", "1e308*10-1e308*10", "9" * 127, "9*" * 60 + "9",
    "(" * 120 + "1" + ")" * 120, "1/0", "0/0", "pi/" + "0" * 100, "1e5e5", "\ud800", "١٢٣",
])
def test_angle_hostile_expressions(expr):
    fz.check_angle(expr)


@given(fz.qasm_texts())
def test_simulator_front_end(qasm):
    fz.check_qasm(qasm)


@given(st.text(alphabet="qreg[]0123456789;\n rxyzhcpiswt(),.-*/", max_size=200))
def test_simulator_on_qasm_shaped_noise(qasm):
    fz.check_qasm(qasm)


@given(fz.shots_values)
def test_shots_are_validated_and_capped(shots):
    fz.check_shots(shots)


@given(st.lists(st.floats(0, 1e6), min_size=1, max_size=40), st.floats(0, 1))
def test_sampling_lookup_matches_the_linear_scan(weights, r):
    fz.check_sampling_matches_linear_scan(weights, r)
