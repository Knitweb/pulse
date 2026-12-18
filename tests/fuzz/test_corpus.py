"""Replay the regression corpus: every input that ever broke a decoder or verifier.

Seeds live in ``corpus/<target>/<name>.hex``; ``fuzzsupport.CHECKS`` maps ``<target>`` to the
property checked. See ``docs/FUZZING.md`` for how a failing input becomes a seed.
"""

import pytest


import fuzzsupport as fz

pytestmark = pytest.mark.fuzz

CORPUS = fz.load_corpus()


def test_every_corpus_directory_has_a_check():
    unknown = {target for target, _, _ in CORPUS} - set(fz.CHECKS)
    assert not unknown, f"corpus directories without a check: {sorted(unknown)}"


@pytest.mark.parametrize("target,name,data", CORPUS, ids=[f"{t}/{n}" for t, n, _ in CORPUS])
def test_seed(target, name, data):
    fz.CHECKS[target](data)
