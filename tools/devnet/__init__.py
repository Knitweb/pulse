"""Local multi-process devnet and chaos harness for pulse (see docs/DEVNET.md).

``python -m tools.devnet up|down|status`` from the repository root; in Python::

    from tools.devnet import Devnet, assert_invariants

    with Devnet() as devnet:
        devnet.partition(["n1", "n2"])
        ...
        devnet.heal()
        assert_invariants(devnet)
"""

from .config import DevnetConfig
from .harness import Devnet, DevnetError
from .invariants import INVARIANTS, assert_invariants, check, invariant

__all__ = ["Devnet", "DevnetConfig", "DevnetError", "INVARIANTS", "assert_invariants",
           "check", "invariant"]
