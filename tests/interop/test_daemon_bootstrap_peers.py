"""``pulse node --bootstrap-peers``: initial-peer discovery from a flat, unsigned file (#481).

Before this, a node joining a web it was not manually configured for had no flag at all for
"where do I find my first peers" (the gap found while building the testnet kit, #478) — an
operator had to read a bootstrap-peers file by hand and translate its entries into
``--witness-peer``/``--checkpoint-peer``/``--relay`` one at a time (``testnet/README.md``).

``--bootstrap-peers FILE`` automates exactly that translation for the two roles that map onto an
existing flag cleanly (``witness``, ``checkpoint`` — see ``_resolve_bootstrap_peers`` in
``knitweb/app/cli.py`` for why ``relay`` does not: its address is a bare peer endpoint, not the
http(s) mailbox URL ``--relay``/``RelayPool`` need), additively with any ``--witness-peer``/
``--checkpoint-peer`` already given, and dials every entry once at start as a peer-exchange seed
regardless of role. The witness **keys** themselves (``--witness``) are never taken from the
file: a ``peer_id`` here is format-checked only, never authenticated, and the witness set must
already be identical on every daemon of the web before any of them starts.

These tests never feed the *shipped* ``testnet/bootstrap_peers.example.json`` to a running
daemon — its ``*.example`` hosts are placeholders on purpose and must never be resolved; every
file built here uses real ``127.0.0.1`` addresses the test itself controls.
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.ledger.node import AccountNode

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


# -- format/schema errors are clean, not a crash -----------------------------


def test_bootstrap_peers_file_must_be_a_local_path_not_a_url():
    with pytest.raises(ValueError, match="local file path"):
        NodeConfig(bootstrap_peers_file="https://example.com/bootstrap_peers.json")


def test_bootstrap_peers_file_missing_is_a_clean_valueerror(tmp_path):
    missing = str(tmp_path / "nope.json")
    with pytest.raises(ValueError, match="cannot read bootstrap peers file"):
        NodeConfig(bootstrap_peers_file=missing)


def test_bootstrap_peers_file_bad_json_is_a_clean_valueerror(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        NodeConfig(bootstrap_peers_file=str(path))


def test_bootstrap_peers_file_schema_violation_is_a_clean_valueerror(tmp_path):
    path = tmp_path / "bad_schema.json"
    path.write_text(json.dumps({"version": 1, "network": 1, "peers": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid bootstrap-peers file"):
        NodeConfig(bootstrap_peers_file=str(path))


def test_pulse_node_cli_rejects_a_malformed_bootstrap_peers_file_cleanly(tmp_path):
    """The real CLI entry point: a bad ``--bootstrap-peers`` file exits cleanly, never a traceback."""
    bad = tmp_path / "bad.json"
    bad.write_text("not json at all", encoding="utf-8")
    with pytest.raises(SystemExit, match="not valid JSON"):
        cli.main([
            "node", "--wallet", str(tmp_path / "w.cbor"),
            "--bootstrap-peers", str(bad),
        ])


def test_pulse_node_cli_rejects_a_url_bootstrap_peers_argument_cleanly(tmp_path):
    with pytest.raises(SystemExit, match="local file path"):
        cli.main([
            "node", "--wallet", str(tmp_path / "w.cbor"),
            "--bootstrap-peers", "https://bootstrap.example/peers.json",
        ])


# -- joining a running web from a bootstrap-peers file alone -----------------


@pytest.mark.interop
def test_new_node_joins_and_votes_from_a_bootstrap_peers_file_with_one_dead_entry(tmp_path, capsys):
    """A fourth witness, given only ``--bootstrap-peers``, votes into unanimous finality.

    Three witnesses (w0..w2) are already running. A bootstrap-peers file lists their real,
    now-known addresses as ``witness``+``checkpoint`` roles, plus one entry nobody listens on
    (partial failure: a real bootstrap list routinely has a dead entry). The new node (``new``)
    starts with *only* ``bootstrap_peers_file`` set — no ``--witness-peer``/``--checkpoint-peer``
    of its own — and must still end up pushing its checkpoint votes to w0..w2.

    The witness quorum is set to unanimity (4 of 4): finality can only advance past epoch 0 if
    every one of the four daemons' votes, including ``new``'s, is counted by every daemon — the
    strongest check available that ``new`` is not just listening, but voting like any other peer.

    This only tests ``new``'s half of the join (discovering its own initial peers). The other
    half — long-running w0..w2 learning ``new``'s address so *their* votes reach it too — is
    ordinary operational churn, not something ``--bootstrap-peers`` is responsible for, so the
    test does that part itself (appending ``new``'s address once its port is known), exactly as
    ``test_daemon_checkpoints.py`` already does for peers configured by flag.
    """
    wallets = [str(tmp_path / f"w{i}.cbor") for i in range(3)]
    existing = [cli.cmd_wallet_new(p, genesis=0) for p in wallets]
    new_path = str(tmp_path / "new.cbor")
    new_wallet = cli.cmd_wallet_new(new_path, genesis=0)
    all_pubs = tuple(w.pub for w in existing) + (new_wallet.pub,)
    genesis_ms = time.time_ns() // 1_000_000

    def base_config(**extra):
        return NodeConfig(witnesses=all_pubs, witness_quorum=4, checkpoints=True,
                          epoch_ms=EPOCH_MS, checkpoint_genesis_ms=genesis_ms, **extra)

    async def scenario():
        daemons = [await _start(p, base_config()) for p in wallets]
        nodes = [d[0] for d in daemons]
        for node in nodes:  # mutual, like test_daemon_checkpoints.py — ports known only now
            node.checkpoint_peers = [o.address for o in nodes if o is not node]

        # A dead entry: a well-formed, unowned key and a address nothing listens on.
        dead_pub = AccountNode().pub
        bootstrap = {
            "version": 1,
            "network": existing[0].network,
            "peers": [
                {
                    "peer_id": w.pub,
                    "address": f"{n.host}:{n.port}",
                    "roles": ["witness", "checkpoint"],
                }
                for w, n in zip(existing, nodes)
            ] + [
                {"peer_id": dead_pub, "address": "127.0.0.1:1", "roles": ["witness", "checkpoint"]},
                # A relay-role entry on a node started without --relay: no carrier is
                # registered for "relay" here, so dialing it raises ValueError rather than
                # a carrier-level error. It must be skipped exactly like the dead tcp entry
                # above, never aborting the whole peer-exchange round (#481).
                {"peer_id": AccountNode().pub, "address": "relay://mailbox@https://nope.example",
                 "roles": ["relay"]},
            ],
        }
        bootstrap_path = tmp_path / "bootstrap_peers.json"
        bootstrap_path.write_text(json.dumps(bootstrap), encoding="utf-8")

        new_live, new_stop, new_task = await _start(
            new_path, base_config(bootstrap_peers_file=str(bootstrap_path))
        )
        daemons.append((new_live, new_stop, new_task))
        nodes.append(new_live)
        try:
            # ``new`` got its checkpoint/witness peers entirely from the file: nothing was
            # passed by flag, and the dead entry did not stop it from starting or from picking
            # up the two reachable ones.
            assert {p.uri() for p in new_live.checkpoint_peers} == {
                n.address.uri() for n in nodes[:3]
            } | {"tcp://127.0.0.1:1"}
            assert new_live.witness_peers == new_live.checkpoint_peers

            # The other half of the join: w0..w2 learn about ``new`` the ordinary way.
            for node in nodes[:3]:
                node.checkpoint_peers = [o.address for o in nodes if o is not node]

            # Unanimous quorum: this cannot pass epoch 0 unless every one of the four daemons'
            # votes is both sent and counted everywhere — including ``new``'s.
            await _until(lambda: all(n.gadget.last_finalised.epoch >= 2 for n in nodes),
                         timeout=30.0)

            out = capsys.readouterr().out
            assert "bootstrap peers (" in out
            assert "reached 3/5" in out  # 3 real + 1 dead tcp + 1 undialable relay entry
        finally:
            for _, stop, _task in daemons:
                stop.set()
            await asyncio.gather(*(task for _, _, task in daemons))

    asyncio.run(scenario())
