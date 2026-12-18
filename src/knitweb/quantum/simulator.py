"""A tiny, dependency-free, deterministic statevector simulator.

Just enough to *execute* the built-in circuit library so a quantum-circuit
proof-of-useful-work job can produce reproducible measurement counts. It is
deliberately minimal (pure Python, no numpy) and deterministic: the same QASM +
seed + shots always yields byte-identical integer counts, which is what the PoUW
verifier re-checks.

Supported gates: h x y z s t sdg tdg, rx ry rz, cx cz swap, ccx cswap, cp/cu1.
Unknown gate lines are ignored deterministically (a seam, not a full compiler),
so execution never crashes on an exotic instruction — verification only needs
reproducibility, not physical completeness.
"""

from __future__ import annotations

import ast
import bisect
import cmath
import math
import operator
import random
import re

__all__ = ["simulate_counts", "MAX_QUBITS"]

MAX_QUBITS = 16  # 2^16 amplitudes; guards against accidental blow-ups

# Most shots one call samples. A job names its own ``shots`` and every worker and verifier
# re-runs it, so an unbounded count lets one job keep them busy for as long as it likes. The
# limit is far above any real circuit run (jobs default to 1024) and the sampling cost per shot
# is logarithmic in the state size, so a run at the limit takes seconds. Raise it for one call
# with ``max_shots=``, or for the process by setting this name; the cap only refuses a job, it
# never changes the counts of one that runs.
MAX_SHOTS = 1_000_000


# --------------------------------------------------------------------------- #
# QASM parsing
# --------------------------------------------------------------------------- #
_ANGLE = {"pi": math.pi}

# Angle expressions are tiny ('pi/2', '-3*pi/4', '0.785398...'); anything longer
# is not a real circuit parameter and evaluates to 0.0 like any malformed angle.
MAX_ANGLE_EXPR_LEN = 128

# Whitelisted arithmetic: numbers, + - * /, unary +/- and parentheses. No
# exponentiation, so evaluation cost stays proportional to the expression size.
_ANGLE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}
_ANGLE_UNARYOPS = {ast.USub: operator.neg, ast.UAdd: operator.pos}


def _eval_angle_node(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval_angle_node(node.body)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _ANGLE_BINOPS:
        return _ANGLE_BINOPS[type(node.op)](
            _eval_angle_node(node.left), _eval_angle_node(node.right)
        )
    if isinstance(node, ast.UnaryOp) and type(node.op) in _ANGLE_UNARYOPS:
        return _ANGLE_UNARYOPS[type(node.op)](_eval_angle_node(node.operand))
    raise ValueError(f"unsupported angle expression: {type(node).__name__}")


def _angle(expr: str) -> float:
    """Evaluate a simple QASM angle expression like 'pi/2', '-pi/4', '0.5'.

    Parsed with Python's own expression grammar (so precedence and float results
    match plain arithmetic) and evaluated over a small whitelist of nodes; any
    other construct, a malformed/oversized expression, or a result that is not a
    finite number ('1e999', 'inf - inf'), yields 0.0.
    """
    if len(expr) > MAX_ANGLE_EXPR_LEN:
        return 0.0
    e = expr.strip().replace("pi", str(math.pi))
    # only digits, operators, dot, spaces, parens
    if not re.fullmatch(r"[-+*/(). 0-9eE]*", e):
        return 0.0
    try:
        value = float(_eval_angle_node(ast.parse(e, mode="eval")))
    except Exception:
        return 0.0
    # An expression that overflows ('1e999', '1e308*10') or has no value ('inf - inf') is as
    # unusable as a malformed one: a non-finite angle would make a rotation raise or poison
    # the whole statevector.
    return value if math.isfinite(value) else 0.0


def _qubits(qasm: str) -> int:
    n = 0
    for line in qasm.splitlines():
        m = re.match(r"\s*qreg\s+\w+\[(\d+)\]", line)
        if m:
            n += int(m.group(1))
    return n or 1


def _idxs(operand: str) -> list[int]:
    return [int(i) for i in re.findall(r"\[(\d+)\]", operand)]


# --------------------------------------------------------------------------- #
# Gate application on a flat statevector
# --------------------------------------------------------------------------- #
def _apply_1q(state: list[complex], n: int, q: int, m: tuple[complex, complex, complex, complex]) -> None:
    a, b, c, d = m
    step = 1 << q
    for base in range(0, 1 << n, step << 1):
        for off in range(step):
            i0 = base + off
            i1 = i0 + step
            x0, x1 = state[i0], state[i1]
            state[i0] = a * x0 + b * x1
            state[i1] = c * x0 + d * x1


def _apply_cx(state: list[complex], n: int, ctrl: int, tgt: int) -> None:
    for i in range(1 << n):
        if (i >> ctrl) & 1 and not (i >> tgt) & 1:
            j = i | (1 << tgt)
            state[i], state[j] = state[j], state[i]


def _apply_cz(state: list[complex], n: int, a: int, b: int) -> None:
    for i in range(1 << n):
        if (i >> a) & 1 and (i >> b) & 1:
            state[i] = -state[i]


def _apply_cphase(state: list[complex], n: int, a: int, b: int, theta: float) -> None:
    ph = cmath.exp(1j * theta)
    for i in range(1 << n):
        if (i >> a) & 1 and (i >> b) & 1:
            state[i] *= ph


def _apply_swap(state: list[complex], n: int, a: int, b: int) -> None:
    for i in range(1 << n):
        bit_a, bit_b = (i >> a) & 1, (i >> b) & 1
        if bit_a != bit_b:
            j = i ^ (1 << a) ^ (1 << b)
            if i < j:
                state[i], state[j] = state[j], state[i]


def _apply_ccx(state: list[complex], n: int, c1: int, c2: int, tgt: int) -> None:
    for i in range(1 << n):
        if (i >> c1) & 1 and (i >> c2) & 1 and not (i >> tgt) & 1:
            j = i | (1 << tgt)
            state[i], state[j] = state[j], state[i]


_INV_SQRT2 = 1.0 / math.sqrt(2.0)
_SINGLE = {
    "h": (_INV_SQRT2, _INV_SQRT2, _INV_SQRT2, -_INV_SQRT2),
    "x": (0, 1, 1, 0),
    "y": (0, -1j, 1j, 0),
    "z": (1, 0, 0, -1),
    "s": (1, 0, 0, 1j),
    "sdg": (1, 0, 0, -1j),
    "t": (1, 0, 0, cmath.exp(1j * math.pi / 4)),
    "tdg": (1, 0, 0, cmath.exp(-1j * math.pi / 4)),
}

# Operands each gate reads. A gate line that names fewer operands, or a qubit outside the
# register, is ignored like any other instruction the simulator does not run, so a circuit
# can never make it raise (an out-of-range index used to surface as an IndexError).
_ARITY = {
    **dict.fromkeys(_SINGLE, 1), **dict.fromkeys(("rx", "ry", "rz"), 1),
    **dict.fromkeys(("cx", "cnot", "cz", "cp", "cu1", "cphase", "swap"), 2),
    **dict.fromkeys(("ccx", "toffoli", "cswap", "fredkin"), 3),
}


def _rot(name: str, theta: float) -> tuple[complex, complex, complex, complex]:
    c, s = math.cos(theta / 2), math.sin(theta / 2)
    if name == "rx":
        return (c, -1j * s, -1j * s, c)
    if name == "ry":
        return (c, -s, s, c)
    # rz
    return (cmath.exp(-1j * theta / 2), 0, 0, cmath.exp(1j * theta / 2))


# --------------------------------------------------------------------------- #
# Public: simulate a circuit to a measurement histogram
# --------------------------------------------------------------------------- #
def simulate_counts(
    qasm: str, shots: int, seed: int, *, max_shots: int | None = None
) -> dict[str, int]:
    """Run *qasm* for *shots* shots seeded by *seed*; return a counts histogram.

    Bitstrings are big-endian over qubit index (q[0] is the leftmost bit), so the
    format matches the built-in library's convention. Deterministic: identical
    (qasm, shots, seed) always yields identical counts. Raises ``ValueError`` for more than
    ``max_shots`` shots (default :data:`MAX_SHOTS`), as for a non-positive count or too many qubits.
    """
    n = _qubits(qasm)
    if n > MAX_QUBITS:
        raise ValueError(f"circuit has {n} qubits; simulator caps at {MAX_QUBITS}")
    if not isinstance(shots, int) or isinstance(shots, bool):
        raise ValueError("shots must be an integer")
    if shots <= 0:
        raise ValueError("shots must be positive")
    limit = MAX_SHOTS if max_shots is None else max_shots
    if shots > limit:
        raise ValueError(f"{shots} shots exceeds the limit of {limit}")

    state = [0j] * (1 << n)
    state[0] = 1 + 0j

    for raw in qasm.splitlines():
        line = raw.strip().rstrip(";")
        if not line or line.startswith(("//", "OPENQASM", "include", "qreg", "creg", "measure", "barrier", "if")):
            continue
        m = re.match(r"([a-z]+)(\(([^)]*)\))?\s+(.*)", line)
        if not m:
            continue
        gate, _, arg, operands = m.groups()
        idx = _idxs(operands)
        arity = _ARITY.get(gate)
        if arity is None or len(idx) < arity or max(idx[:arity]) >= n:
            continue
        if gate in _SINGLE:
            _apply_1q(state, n, idx[0], _SINGLE[gate])
        elif gate in ("rx", "ry", "rz"):
            _apply_1q(state, n, idx[0], _rot(gate, _angle(arg or "0")))
        elif gate in ("cx", "cnot"):
            _apply_cx(state, n, idx[0], idx[1])
        elif gate == "cz":
            _apply_cz(state, n, idx[0], idx[1])
        elif gate in ("cp", "cu1", "cphase"):
            _apply_cphase(state, n, idx[0], idx[1], _angle(arg or "0"))
        elif gate == "swap":
            _apply_swap(state, n, idx[0], idx[1])
        elif gate in ("ccx", "toffoli"):
            _apply_ccx(state, n, idx[0], idx[1], idx[2])
        elif gate in ("cswap", "fredkin"):
            # controlled swap: swap idx[1],idx[2] where idx[0]=1
            for i in range(1 << n):
                if (i >> idx[0]) & 1:
                    ba, bb = (i >> idx[1]) & 1, (i >> idx[2]) & 1
                    if ba and not bb:
                        j = i ^ (1 << idx[1]) ^ (1 << idx[2])
                        state[i], state[j] = state[j], state[i]
        # unknown gate → ignored deterministically

    # Probability distribution over basis states.
    probs = [abs(a) ** 2 for a in state]
    total = sum(probs) or 1.0
    # Deterministic cumulative sampling with a seeded Mersenne-Twister PRNG.
    rng = random.Random(seed)
    cum = []
    running = 0.0
    for p in probs:
        running += p / total
        cum.append(running)
    counts: dict[str, int] = {}
    for _ in range(shots):
        r = rng.random()
        # The first index with ``r <= cum[k]``, the last one if rounding left ``r`` above the
        # total: what a linear scan finds, in O(log) per shot instead of O(2^n).
        k = min(bisect.bisect_left(cum, r), len(cum) - 1)
        bits = format(k, f"0{n}b")            # little-endian index -> string
        key = bits[::-1]                       # q[0] as leftmost bit (big-endian label)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))
