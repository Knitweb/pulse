"""Hypothesis profiles for the fuzz suite (see ``docs/FUZZING.md``).

``ci`` (default)  derandomised and bounded, so the same commit always runs the same
                  examples and a red run is a real finding, not a flake. Part of ``pytest``.
``nightly``       randomised and much larger; ``.github/workflows/fuzz-nightly.yml`` selects it
                  with ``KNITWEB_FUZZ_PROFILE=nightly`` and keeps the example database between
                  runs, so a failing input is replayed first on the next run.

The wall-clock deadline is off on purpose: a slow shared runner must not turn a correct case
into a failure. The no-hang property is enforced by an explicit cap per call instead
(``fuzzsupport.time_cap``), which is far above the cost of any bounded input.
"""

import os
import sys
from pathlib import Path

# Test modules here share ``fuzzsupport``; pytest's importlib mode does not put this directory
# on ``sys.path`` for us.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    import hypothesis  # noqa: F401
except ImportError:  # a checkout without the dev extras: skip the suite instead of erroring
    collect_ignore_glob = ["test_*.py"]
else:
    from hypothesis import HealthCheck, settings
    from hypothesis.database import DirectoryBasedExampleDatabase

    _COMMON = dict(
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
        print_blob=True,
    )

    settings.register_profile("ci", max_examples=300, derandomize=True, database=None, **_COMMON)
    settings.register_profile(
        "nightly",
        max_examples=int(os.environ.get("KNITWEB_FUZZ_EXAMPLES", "10000")),
        derandomize=False,
        database=DirectoryBasedExampleDatabase(
            os.environ.get("KNITWEB_FUZZ_DB", ".hypothesis/examples")
        ),
        **_COMMON,
    )
    settings.load_profile(os.environ.get("KNITWEB_FUZZ_PROFILE", "ci"))
