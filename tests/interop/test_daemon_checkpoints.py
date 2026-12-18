"""The finality gadget in running ``pulse node`` daemons (#417).

Four witness daemons and a receiving daemon run ``run_node`` with ``--checkpoints``. Epochs
finalise on all of them. A witness then signs two ``knit-debit`` attestations for one sender
nonce; the receiver catches the double debit, gossips the evidence, and the witness leaves the
set at the next finalised checkpoint, after which its debit attestations no longer count.
"""

import asyncio
import time

import pytest

from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import canonical, crypto
from knitweb.fabric.equivocation import DOUBLE_DEBIT
from knitweb.ledger import knit as K
from knitweb.ledger.finality import DebitAttestation, debit_record
from knitweb.ledger.node import AccountNode
from knitweb.p2p import AsyncioP2PNode, P2PError

EPOCH_MS = 150


async def _start(path, config, **kw):
    """Start a daemon on an OS-assigned port; return (live node, stop event, task)."""
    ready, stop, live = asyncio.Event(), asyncio.Event(), []
    task = asyncio.create_task(cli.run_node(
        path, ("127.0.0.1", 0), ready=ready, stop=stop, autosave_poll_s=0.01,
        config=config, on_start=live.append, **kw,
    ))
    await asyncio.wait_for(ready.wait(), timeout=5)
    return live[0], stop, task


async def _until(predicate, timeout=20.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


def _debit(priv: str, knit) -> DebitAttestation:
    """A witness's signed debit attestation, without the honest witness's checks."""
    pub = crypto.public_from_private(priv)
    record = debit_record(knit, crypto.address(pub))
    return DebitAttestation(record, pub, crypto.sign(priv, canonical.encode(record)))


@pytest.mark.interop
def test_daemons_finalise_epochs_and_remove_a_double_debit_witness(tmp_path):
    wallets = [str(tmp_path / f"witness{i}.cbor") for i in range(4)]
    witnesses = [cli.cmd_wallet_new(p, genesis=0) for p in wallets]
    pubs = [w.pub for w in witnesses]
    cheat = witnesses[3]
    payer_path, payee_path = str(tmp_path / "payer.cbor"), str(tmp_path / "payee.cbor")
    payer = cli.cmd_wallet_new(payer_path, genesis=100)
    cli.cmd_wallet_new(payee_path, genesis=0)
    config = NodeConfig(witnesses=tuple(pubs), checkpoints=True, epoch_ms=EPOCH_MS,
                        checkpoint_genesis_ms=time.time_ns() // 1_000_000)
    slashed = []

    async def scenario():
        daemons = [await _start(p, config) for p in wallets]
        daemons.append(await _start(payee_path, config, on_slash=slashed.append))
        nodes = [d[0] for d in daemons]
        receiver = nodes[-1]
        try:
            for node in nodes:   # ports are known only now
                node.checkpoint_peers = [o.address for o in nodes if o is not node]

            # Epochs finalise, and every daemon finalises the same checkpoint.
            await _until(lambda: all(n.gadget.last_finalised.epoch >= 2 for n in nodes))
            first = [{c for c in n.gadget.finalised if n.gadget.checkpoints[c].epoch == 1}
                     for n in nodes]
            assert len(first[0]) == 1 and all(f == first[0] for f in first)
            assert all(n.account.finality.witnesses == frozenset(pubs) for n in nodes)

            # A payment leaves a Knit pending at the receiver.
            knit_id = await cli.cmd_pay(payer_path, (receiver.host, receiver.port),
                                        receiver.account.pub, 30, timestamp=1)
            k1 = receiver.account.pending[knit_id]
            other = AccountNode()
            k2 = K.sign_to(K.sign_from(K.build(payer.pub, other.pub, "PLS", 40, 0, 2,
                                               network=payer.network), payer.priv), other.priv)
            assert (k2.from_pub, k2.from_nonce) == (k1.from_pub, k1.from_nonce)

            # The cheating witness attests both. The twin arrives first and is refused,
            # but its slot is held here, so the second attestation proves the double debit.
            relay = AsyncioP2PNode()
            with pytest.raises(P2PError, match="unknown-subject"):
                await relay.send_attestation(receiver.address, _debit(cheat.priv, k2))
            assert await relay.send_attestation(receiver.address,
                                                _debit(cheat.priv, k1)) == "slashable"
            assert [(ev.author_pub, ev.offence) for ev in slashed] == [(cheat.pub, DOUBLE_DEBIT)]
            assert receiver.account.pending_balance("PLS") == 30

            # Gossip spreads the evidence; the key leaves the set at the next finalised
            # checkpoint on every daemon.
            honest = frozenset(pubs[:3])
            await _until(lambda: all(n.account.finality.witnesses == honest for n in nodes))
            assert all(cheat.pub in n.gadget.evidence for n in nodes)
            assert len(slashed) == 1
            for n in nodes:
                final = n.gadget.last_finalised
                assert n.gadget.policy().witnesses == honest
                assert final.epoch > 2

            # The honest set confirms the pending Knit; the removed key no longer counts.
            assert await relay.send_attestation(receiver.address,
                                                _debit(witnesses[0].priv, k1)) == "pending"
            assert await relay.send_attestation(receiver.address,
                                                _debit(witnesses[1].priv, k1)) == "pending"
            assert await relay.send_attestation(receiver.address,
                                                _debit(witnesses[2].priv, k1)) == "confirmed"
            assert receiver.account.balance("PLS") == 30
            knit_id = await cli.cmd_pay(payer_path, (receiver.host, receiver.port),
                                        receiver.account.pub, 5, timestamp=3)
            k3 = receiver.account.pending[knit_id]
            with pytest.raises(P2PError, match="not a trusted witness"):
                await relay.send_attestation(receiver.address, _debit(cheat.priv, k3))
        finally:
            for _, stop, _task in daemons:
                stop.set()
            await asyncio.gather(*(task for _, _, task in daemons))

    asyncio.run(scenario())
