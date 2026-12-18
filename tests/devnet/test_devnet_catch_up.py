"""Devnet scenario: a killed witness node catches up on finality and votes again (#447).

The devnet runs with ``checkpoints`` on, so every node's wallet key is a witness of the finality
gadget and the nodes vote through the chaos proxy. One node is killed (SIGKILL: no final save),
the others finalise three more epochs without it, and the node is started again. It pulls the
finalised chain from a peer, checks every vote, and rejoins as a voter: the other nodes count
its votes in links that justify new checkpoints, and no evidence names it. It runs with the
chaos scenarios (``PULSE_DEVNET_CHAOS=1``).
"""

from __future__ import annotations

import os

import pytest

from tools.devnet import Devnet, DevnetConfig

pytestmark = [
    pytest.mark.devnet,
    pytest.mark.skipif(os.environ.get("PULSE_DEVNET_CHAOS") != "1",
                       reason="long devnet scenario: set PULSE_DEVNET_CHAOS=1"),
]

EPOCH_MS = int(os.environ.get("PULSE_DEVNET_EPOCH_MS", "1000"))


def test_a_killed_node_rejoins_as_a_voter(tmp_path):
    config = DevnetConfig(nodes=5, relays=0, autosave_s=0.5, checkpoints=True, epoch_ms=EPOCH_MS)
    with Devnet(config, tmp_path / "devnet") as d:
        def finality(names):
            return {n: d.node(n)["checkpoints"] for n in names}

        names = d.names
        victim, others = names[-1], names[:-1]
        pub = d.pub(victim)
        d.wait_until(lambda: all(c["finalised"] >= 2 for c in finality(names).values()),
                     timeout=60, what="finality on every node")

        d.crash(victim)
        start = max(c["finalised"] for c in finality(others).values())
        # Four of five witnesses are still a quorum (4 of 5).
        d.wait_until(lambda: all(c["finalised"] >= start + 3
                                 for c in finality(others).values()),
                     timeout=60, what="three epochs finalised without the killed node")
        missed = min(c["finalised"] for c in finality(others).values())

        d.restart(victim)
        d.wait_until(lambda: finality([victim])[victim]["finalised"] >= missed,
                     timeout=60, what="the restarted node caught up")
        back = finality([victim])[victim]["finalised"]
        d.wait_until(lambda: all(c["voted"].get(pub, 0) > back + 1
                                 for c in finality(others).values()),
                     timeout=60, what="the restarted node's votes justify new checkpoints")
        status = finality(names)
        assert all(not c["evidence"] for c in status.values())
        # One finalised chain: every node's last finalised epoch is close to the others'.
        epochs = [c["finalised"] for c in status.values()]
        assert max(epochs) - min(epochs) <= 3
