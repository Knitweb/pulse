"""Cooperative verification between live fabric nodes over TCP (#430).

Five fabric nodes with a ``CoopVerifier`` each weave records. Each node checks the signatures
of its share only; the epoch tick sends the batches to the peers, and then every node holds
every record (the same state root), while a forged record is woven nowhere.
"""

import asyncio

from knitweb.core import canonical, crypto
from knitweb.fabric.coop import BEACON_DELAY, CoopVerifier
from knitweb.fabric.items import web_state_root
from knitweb.fabric.node import FabricNode


def test_live_fabrics_share_verification():
    async def scenario():
        privs = [crypto.generate_keypair()[0] for _ in range(5)]
        pubs = [crypto.public_from_private(p) for p in privs]
        nodes = [FabricNode(priv=p, coop=CoopVerifier(p, pubs)) for p in privs]
        for node in nodes:
            await node.start()
        try:
            for i, node in enumerate(nodes):
                for j, other in enumerate(nodes):
                    if i != j:
                        node.add_peer(f"n{j}", other.address)
            cids = [await node.weave({"kind": "note", "by": i, "n": n})
                    for i, node in enumerate(nodes) for n in range(8)]
            forger = FabricNode()
            honest = {"kind": "note", "forged": True}
            env = forger._signed_record_msg(honest)
            tampered = dict(honest, forged=False)    # the signature covers other bytes
            for node in nodes:
                try:
                    node._route("fabric-record", {**env, "record": tampered})
                except Exception:
                    pass                             # an assigned or spot-checking node
            for _ in range(3):                       # three epochs: batches, then windows close
                await asyncio.gather(*(node.coop_tick() for node in nodes))
                await asyncio.gather(*(node.reconcile_tick() for node in nodes))
            roots = {web_state_root(node.web) for node in nodes}
            assert len(roots) == 1
            for node in nodes:
                assert set(cids) <= set(node.web.nodes)
                assert canonical.cid(tampered) not in node.web.nodes
                assert not node._parked
            checks = [node.coop.stats["record_checks"] for node in nodes]
            assert max(checks) < len(cids)           # nobody checked everything
        finally:
            for node in nodes:
                await node.stop()

    asyncio.run(scenario())


def test_live_fabrics_share_verification_with_the_beacon_and_one_silent_member():
    """#440: the same with a beacon committee of all five, one of which never sends a share.
    Epochs follow one (here simulated) wall clock, so every node stamps a record with the same
    epoch; the beacon is made at the reveal deadline from four of five secrets."""
    async def scenario():
        privs = [crypto.generate_keypair()[0] for _ in range(5)]
        pubs = [crypto.public_from_private(p) for p in privs]
        nodes = [FabricNode(priv=p, coop=CoopVerifier(p, pubs, committee=pubs)) for p in privs]
        clock = [1_000_000.0]
        for node in nodes:
            node._coop_clock = lambda: clock[0]
            await node.start()
        nodes[4].coop.share = lambda: None                    # silent: no commits, no reveals

        async def epoch():
            clock[0] += nodes[0].coop_epoch_s
            await asyncio.gather(*(node.coop_tick() for node in nodes))
            await asyncio.gather(*(node.reconcile_tick() for node in nodes))

        try:
            for i, node in enumerate(nodes):
                for j, other in enumerate(nodes):
                    if i != j:
                        node.add_peer(f"n{j}", other.address)
            await epoch()
            await epoch()                                    # committed to in the last one
            woven_in = int(clock[0]) // nodes[0].coop_epoch_s
            cids = [await node.weave({"kind": "note", "by": i, "n": n})
                    for i, node in enumerate(nodes) for n in range(8)]
            for _ in range(2 + BEACON_DELAY):                # reveal, deadline, batches
                await epoch()
            for node in nodes:
                assert woven_in in node.coop.beacons         # made at the deadline, 4 of 5
                assert set(cids) <= set(node.web.nodes)
                assert not node._parked
            assert len({web_state_root(node.web) for node in nodes}) == 1
            checks = [node.coop.stats["record_checks"] for node in nodes]
            # Checking every record of the others would be 4 x 40.
            assert sum(checks) < len(cids) * (len(nodes) - 1)
        finally:
            for node in nodes:
                await node.stop()

    asyncio.run(scenario())
