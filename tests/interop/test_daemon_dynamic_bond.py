"""The dynamic attester bond across ``pulse node`` daemons (KIP-0004).

The same four-daemon web as ``test_daemon_witnessed_issuance``, with ``--dynamic-bond-epoch 1`` and
small constants. The attester daemon locks the bond that the folded terms require instead of the
static amount; the witnesses check the lock against their own copy of the terms; a bond without
``terms_epoch`` is refused once the dynamic bond is active; a ``node-status`` request shows the
terms; and the daemons agree on them.
"""

import asyncio
import dataclasses

import pytest

from knitweb.core import canonical
from knitweb.p2p.node import BOND_MARGIN
from knitweb.token.mint import NATIVE, attest_useful_work

from .test_daemon_witnessed_issuance import NAMES, Web, _job, _until

PARAMS = ("floor=6", "cap=40", "lock_min=10", "lock_max=12", "max_step_bps=2500")


class DynamicWeb(Web):
    def config(self, n):
        return dataclasses.replace(super().config(n), dynamic_bond_epoch=1, bond_params=PARAMS)


async def _status(node, peer):
    reply = await node._roundtrip(peer, {"kind": "node-status"})
    assert reply["kind"] == "node-status-reply"
    canonical.encode(reply)
    return reply


@pytest.mark.interop
def test_the_attester_locks_the_required_bond_and_the_witnesses_agree_on_the_terms(tmp_path):
    web = DynamicWeb(tmp_path, att_funds=50, bond=10)
    job, proof = _job(3)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        hub, att = web["hub"], web["att"]
        try:
            assert all(web[n].bond_schedule is not None for n in NAMES)
            # Before the activation the daemon locked its static bond (10), cut short so that it
            # ends when the grandfathering does. From finalised epoch 1 it locks what the folded
            # terms require (floor 6 + 20% = 7) under them, as soon as the static bond is spent.
            def dynamic_bond():
                return next((o.lock for o in att.own_locks.values()
                             if o.proven and o.lock.terms_epoch is not None), None)
            await _until(lambda: dynamic_bond() is not None, timeout=30)
            lock = dynamic_bond()
            assert lock.amount == 7
            assert lock.until == lock.terms_epoch + 10 + BOND_MARGIN
            assert att.bonded(att.account.pub)
            await _until(lambda: lock.cid in web["hub"].lock_book.locks)

            # One job through the bonded attester: the stats of the epoch it settles in.
            iss = web.complete(job, proof)
            work = attest_useful_work(job, proof, iss, att.account.priv)
            assert await att.send_attestation(hub.address, work) == "released"
            await _until(lambda: not hub.treasury.awaiting_witness)
            await _until(lambda: all(web[n].bond_stats is not None and any(
                s.reward_at_risk for s in web[n].bond_stats.stats_through(10**6))
                for n in NAMES))

            # A static bond (no terms_epoch) is refused once the dynamic bond is active: the
            # witnesses never debit it, so the bond never proves.
            old = await att.lock_bond(5, until=1_000)
            await asyncio.sleep(1.0)
            assert not att.own_locks[old.cid].proven
            assert all(web[n].lock_book.state.get(old.cid) is None for n in NAMES)

            # node-status over the wire, and every daemon folded the same epochs the same way.
            status = await _status(att, hub.address)
            assert status["bond"]["mode"] == "dynamic" and status["bond"]["active"]
            assert status["bond"]["required_bond"] >= 6
            await _until(lambda: len({web[n].bond_schedule.as_of for n in NAMES}) == 1
                         and web["hub"].bond_schedule.as_of >= 3, timeout=30)
            epoch = min(web[n].bond_schedule.as_of for n in NAMES)
            cids = {canonical.cid(web[n].bond_schedule.terms_at(epoch).to_record())
                    for n in NAMES}
            assert len(cids) == 1
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_daemon_without_the_flag_answers_node_status_with_the_static_rules(tmp_path):
    web = Web(tmp_path, bond=0)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        try:
            status = await _status(web["hub"], web["att"].address)
            assert status["bond"]["mode"] == "static" and not status["bond"]["active"]
            assert status["bond"]["required_bond"] == 1 and status["bond"]["lock_epochs"] == 100
            assert web["hub"].bond_schedule is None
        finally:
            await web.stop()

    asyncio.run(scenario())
