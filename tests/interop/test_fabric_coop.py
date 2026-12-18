"""Cooperative verification between live fabric nodes over TCP (#430).

Five fabric nodes with a ``CoopVerifier`` each weave records. Each node checks the signatures
of its share only; the epoch tick sends the batches to the peers, and then every node holds
every record (the same state root), while a forged record is woven nowhere.
"""

import asyncio

from knitweb.core import canonical, crypto
from knitweb.fabric.coop import CoopVerifier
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
