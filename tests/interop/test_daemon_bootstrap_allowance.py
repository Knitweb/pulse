"""The bootstrap allowance across ``pulse node`` daemons (G9, #410).

Four daemons form one PLS web with zero supply; their wallet keys are its witnesses. One
synthetic authority signs ``bootstrap-issuance`` records offline (``allowance sign``), and a
recipient wallet that is not a daemon redeems them through the witnesses (``allowance redeem``).
Only synthetic keys and test amounts are used.
"""

import asyncio
import json
import socket
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from knitweb import store
from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.ledger.finality import FinalityError
from knitweb.token.bootstrap import authority_did
from knitweb.token.mint import NATIVE

EPOCH_MS = 150
NAMES = ["hub", "att", "payee", "w4"]
CAP = 1_000


def _free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


async def _until(cond, timeout=15.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.02)


class Web:
    """Four witness daemons with checkpoints and no supply, and one authority."""

    def __init__(self, tmp_path, *, authorities=True, sunset=10_000, cap=CAP):
        self.tmp_path = tmp_path
        self.paths = {n: str(tmp_path / f"{n}.cbor") for n in NAMES + ["rcpt"]}
        for n in NAMES + ["rcpt"]:
            cli.cmd_wallet_new(self.paths[n])
        self.pubs = {n: store.load_node(self.paths[n]).pub for n in NAMES + ["rcpt"]}
        self.ports = dict(zip(NAMES, _free_ports(len(NAMES))))
        self.key = Ed25519PrivateKey.generate()
        self.did = authority_did(self.key)
        self.key_path = tmp_path / "authority.pem"
        self.key_path.write_bytes(self.key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.authorities = (self.did,) if authorities else ()
        self.sunset, self.cap = sunset, cap
        self.genesis_ms = time.time_ns() // 1_000_000
        self.nodes = {}

    @property
    def witnesses(self):
        return tuple(self.pubs[n] for n in NAMES)

    @property
    def peers(self):
        return tuple(f"127.0.0.1:{self.ports[n]}" for n in NAMES)

    def config(self, n):
        return NodeConfig(
            witnesses=self.witnesses, witness_peers=self.peers, checkpoints=True,
            epoch_ms=EPOCH_MS, checkpoint_genesis_ms=self.genesis_ms,
            checkpoint_peers=tuple(p for m, p in zip(NAMES, self.peers) if m != n),
            allowance_cap=self.cap, allowance_sunset_epoch=self.sunset,
            allowance_authorities=self.authorities)

    async def start(self, n):
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            self.paths[n], ("127.0.0.1", self.ports[n]), ready=ready, stop=stop,
            autosave_poll_s=0.05, config=self.config(n), on_start=live.append,
            witness_poll_s=0.1))
        await asyncio.wait_for(ready.wait(), timeout=5)
        self.nodes[n] = (live[0], stop, task)
        return live[0]

    def __getitem__(self, n):
        return self.nodes[n][0]

    async def stop(self):
        for n in self.nodes:
            self.nodes[n][1].set()
        for n in self.nodes:
            await self.nodes[n][2]
        self.nodes = {}

    def sign(self, amount, nonce, name="rec.json"):
        out = str(self.tmp_path / name)
        cli.cmd_allowance_sign(str(self.key_path), self.pubs["rcpt"], amount, nonce, out,
                               timestamp=1_700_000_000, insecure_unencrypted=True)
        return out

    async def redeem(self, record):
        return await cli.cmd_allowance_redeem(
            self.paths["rcpt"], record, self.witnesses, None, self.peers, self.authorities
            or (self.did,))

    def minted(self):
        return [self[n].lock_book.supply().bootstrap_minted for n in NAMES]


@pytest.mark.interop
def test_an_allowance_is_credited_by_the_witnesses_and_survives_a_restart(tmp_path):
    web = Web(tmp_path)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        try:
            assert all(web[n].allowance_check.closed_reason is None for n in NAMES)
            assert web.minted() == [0, 0, 0, 0]
            # an authority record, signed offline, redeemed by a wallet that is not a daemon
            assert await web.redeem(web.sign(600, 0)) is True
            assert store.load_node(web.paths["rcpt"]).balance(NATIVE) == 600
            assert web.minted() == [600] * 4
            for s in (web[n].lock_book.supply() for n in NAMES):
                assert s.conserved and (s.minted, s.circulating) == (0, 600)
            # once per record, however often it is sent
            assert await web.redeem(web.sign(600, 0)) is False
            assert store.load_node(web.paths["rcpt"]).balance(NATIVE) == 600
            # the cap holds in total: no witness credits it, so there is no quorum
            with pytest.raises(FinalityError, match="witness credits"):
                await web.redeem(web.sign(401, 1, "over.json"))
            assert web.minted() == [600] * 4
        finally:
            await web.stop()
        # the supply line, the nonce and the cap are on disk
        for n in NAMES:
            await web.start(n)
        try:
            assert web.minted() == [600] * 4
            assert web["hub"].debit_witness.bootstrap_next(web.did) == 1
            with pytest.raises(FinalityError):
                await web.redeem(web.sign(401, 1, "over.json"))
            assert await web.redeem(web.sign(400, 1, "rest.json")) is True
            assert store.load_node(web.paths["rcpt"]).balance(NATIVE) == 1000
            assert web.minted() == [CAP] * 4
            assert all(web[n].lock_book.supply().conserved for n in NAMES)
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_web_without_a_trusted_authority_credits_nothing(tmp_path):
    web = Web(tmp_path, authorities=False)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        try:
            assert all(web[n].allowance_check.closed_reason == "no trusted authority is configured"
                       for n in NAMES)
            with pytest.raises(FinalityError):
                await web.redeem(web.sign(10, 0))
            assert web.minted() == [0] * 4
            assert store.load_node(web.paths["rcpt"]).balance(NATIVE) == 0
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_nothing_is_credited_from_the_sunset_epoch(tmp_path):
    web = Web(tmp_path, sunset=1)

    async def scenario():
        for n in NAMES:
            await web.start(n)
        try:
            await _until(lambda: all(web[n]._finalised_epoch() >= 1 for n in NAMES))
            with pytest.raises(FinalityError):
                await web.redeem(web.sign(10, 0))
            assert web.minted() == [0] * 4
        finally:
            await web.stop()

    asyncio.run(scenario())


@pytest.mark.interop
def test_a_daemon_that_is_not_a_witness_refuses_to_start_with_an_allowance(tmp_path):
    web = Web(tmp_path)
    cfg = NodeConfig(witnesses=(web.pubs["hub"],), checkpoints=True,
                     checkpoint_genesis_ms=web.genesis_ms, allowance_cap=5,
                     allowance_sunset_epoch=9, allowance_authorities=(web.did,))
    with pytest.raises(ValueError, match="checked by witnesses"):
        asyncio.run(cli.run_node(web.paths["rcpt"], ("127.0.0.1", web.ports["hub"]), config=cfg))


@pytest.mark.interop
def test_the_default_daemon_has_no_allowance(tmp_path):
    web = Web(tmp_path)

    async def scenario():
        cfg = NodeConfig(witnesses=web.witnesses, checkpoints=True, epoch_ms=EPOCH_MS,
                         checkpoint_genesis_ms=web.genesis_ms)
        ready, stop, live = asyncio.Event(), asyncio.Event(), []
        task = asyncio.create_task(cli.run_node(
            web.paths["hub"], ("127.0.0.1", web.ports["hub"]), ready=ready, stop=stop,
            config=cfg, on_start=live.append))
        await asyncio.wait_for(ready.wait(), timeout=5)
        try:
            assert live[0].allowance_check is None
            assert "bootstrap" not in live[0].debit_witness.to_record()
        finally:
            stop.set()
            await task

    asyncio.run(scenario())


@pytest.mark.interop
def test_signing_reads_the_authority_key_as_vank_does(tmp_path, monkeypatch):
    web = Web(tmp_path)
    out = tmp_path / "rec.json"
    # an unencrypted key is refused without the flag; a passphrase is asked, never an argument
    with pytest.raises(ValueError, match="not encrypted"):
        cli.cmd_allowance_sign(str(web.key_path), web.pubs["rcpt"], 5, 0, str(out))
    enc = tmp_path / "authority-enc.pem"
    enc.write_bytes(web.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                          BestAvailableEncryption(b"synthetic")))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "synthetic")
    info = cli.cmd_allowance_sign(str(enc), web.pubs["rcpt"], 5, 0, str(out))
    assert info["authority"] == web.did and info["nonce"] == 0
    shown = cli.cmd_allowance_show(str(out), environ={"VANK_TRUSTED_AUTHORITIES": web.did})
    assert shown["signature_valid"] is True and shown["authority_trusted"] is True
    assert shown["amount"] == 5 and shown["cid"] == info["cid"]
    assert cli.cmd_allowance_show(str(out), environ={})["authority_trusted"] is False
    # a record that was edited after signing does not verify
    rec = json.loads(out.read_text())
    rec["record"]["amount"] = 6
    out.write_text(json.dumps(rec))
    assert cli.cmd_allowance_show(str(out), environ={})["signature_valid"] is False
    # a secp256k1 authority key as a hex file works too
    from knitweb.core import crypto

    priv, _ = crypto.generate_keypair()
    hexkey = tmp_path / "authority.hex"
    hexkey.write_text(priv + "\n")
    info2 = cli.cmd_allowance_sign(str(hexkey), web.pubs["rcpt"], 5, 0, str(out))
    assert info2["authority"].startswith("did:key:zQ3s")
    # a key of another type is refused
    from cryptography.hazmat.primitives.asymmetric import ec

    other = ec.generate_private_key(ec.SECP256R1())
    bad = tmp_path / "p256.pem"
    bad.write_bytes(other.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    with pytest.raises(ValueError, match="not an Ed25519"):
        cli.cmd_allowance_sign(str(bad), web.pubs["rcpt"], 5, 0, str(out),
                               insecure_unencrypted=True)
