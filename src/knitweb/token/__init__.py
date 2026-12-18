"""Native PLS token economics — demand-gated, bounded issuance via PoUW.

No premine: native PLS comes into existence as a bounded reward for verified useful work
(see :mod:`knitweb.token.mint`). The one other source is the bootstrap allowance of
:mod:`knitweb.token.bootstrap`: a capped, sunset issuance that a configured authority signs, so
that a web with zero supply can start. It is off unless a web configures it, and it gives no
founder a balance.
"""

from .mint import NATIVE, EmissionPolicy, Issuance, Treasury

__all__ = ["NATIVE", "EmissionPolicy", "Issuance", "Treasury"]
