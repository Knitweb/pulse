"""KIP-0004 (dynamic attester bond): the document, the constants it lists and the flags that set them.

The behaviour is pinned in ``tests/property/test_bond_policy.py`` and
``tests/interop/test_daemon_dynamic_bond.py``. These tests keep the text, the code defaults and the
documented flags from drifting apart.
"""

from __future__ import annotations

import re
from dataclasses import fields
from pathlib import Path

import pytest

from knitweb.app import cli
from knitweb.app.cli import NodeConfig
from knitweb.core import crypto
from knitweb.token.bond_policy import BondParams

ROOT = Path(__file__).resolve().parents[1]
KIP = (ROOT / "docs" / "kip" / "KIP-0004-dynamic-attester-bond.md").read_text(encoding="utf-8")
FINALITY = (ROOT / "docs" / "FINALITY.md").read_text(encoding="utf-8")
ECON = (ROOT / "docs" / "PLS_ECONOMICS.md").read_text(encoding="utf-8")
QUOTE = "kies zelf een activatiepunt en groote en looptijd dynamisch afhankelijk vraag en gebruik"


def _normal(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_kip_quotes_the_owner_as_stated_with_its_date_and_marks_what_is_open():
    text = _normal(KIP)
    assert QUOTE in text and "2026-12-18" in text
    assert "(OPEN)" in text and "not** committed in a finalised checkpoint" in text
    assert "placeholders" in text and "no statement about prices or value" in text
    assert "loom" not in KIP.lower() and "loom" not in ECON.lower()


def test_every_constant_in_the_kip_table_is_a_param_with_that_default():
    table = {}
    for line in KIP.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 3 and cells[0].startswith("`") and cells[1] != "default":
            table[cells[0]] = cells[1]
    names = {f.name for f in fields(BondParams)}
    listed = set()
    for key, default in table.items():
        parts = re.findall(r"`(\w+)`", key)
        values = [v.strip().replace(",", "") for v in default.split(",")] if len(parts) > 1 else \
            [default.replace(",", "")]
        if len(parts) > 1 and len(values) != len(parts):
            values = default.replace(", ", ",").split(",")
        for name, value in zip(parts, values):
            listed.add(name)
            if value.isdigit():
                assert getattr(BondParams(), name) == int(value), name
    assert listed <= names
    assert names - listed == {"activation_epoch"}      # set with --dynamic-bond-epoch instead


def test_the_flags_are_documented_and_parsed():
    for flag in ("--dynamic-bond-epoch", "--bond-param", "PULSE_DYNAMIC_BOND_EPOCH",
                 "PULSE_BOND_PARAMS"):
        assert flag in FINALITY
    for name in (f.name for f in fields(BondParams) if f.name != "activation_epoch"):
        assert f"`{name}`" in FINALITY, name
    assert "KIP-0004" in ECON and "10.1 Dynamic attester bond" in ECON
    assert ECON.index("### 10.1 Dynamic attester bond") < ECON.index("## 11. Query fees")


def _config(**kw):
    key = crypto.generate_keypair()[1]
    base = dict(witnesses=(key,), checkpoints=True, checkpoint_genesis_ms=0,
                witness_peers=("127.0.0.1:1",))
    return NodeConfig(**{**base, **kw})


def test_the_dynamic_bond_is_off_by_default_and_its_constants_need_the_epoch():
    assert NodeConfig().bond_policy() is None
    assert _config().bond_policy() is None
    with pytest.raises(ValueError, match="dynamic-bond-epoch"):
        NodeConfig(bond_params=("floor=5",))


def test_the_flags_build_the_params_and_a_bad_one_is_refused():
    config = _config(dynamic_bond_epoch=7,
                     bond_params=("floor=50", "cap=900", "c_num=3", "lock_max=40"))
    p = config.bond_policy()
    assert (p.activation_epoch, p.floor, p.cap, p.c_num, p.lock_max) == (7, 50, 900, 3, 40)
    assert p.max_step_bps == BondParams().max_step_bps          # the rest keep their defaults
    for bad in (("nonsense=1",), ("floor",), ("floor=x",), ("activation_epoch=3",), ("floor=0",),
                ("floor=5", "cap=4")):
        with pytest.raises(ValueError):
            _config(dynamic_bond_epoch=7, bond_params=bad)
    with pytest.raises(ValueError, match="checkpoints"):
        NodeConfig(dynamic_bond_epoch=7)
    with pytest.raises(ValueError, match="floor"):
        _config(dynamic_bond_epoch=7, attester_bond=2_000)       # a static rule above the floor
    with pytest.raises(ValueError, match="ceiling"):
        _config(dynamic_bond_epoch=7, lock_bond=10)              # a ceiling below the floor


def test_the_environment_and_the_command_line_set_the_same_config():
    key = crypto.generate_keypair()[1]
    env = {"PULSE_WITNESSES": key, "PULSE_CHECKPOINTS": "1", "PULSE_CHECKPOINT_GENESIS_MS": "0",
           "PULSE_DYNAMIC_BOND_EPOCH": "12", "PULSE_BOND_PARAMS": "floor=20, cap=300"}
    config = NodeConfig.from_env(env)
    assert config.dynamic_bond_epoch == 12 and config.bond_params == ("floor=20", "cap=300")
    assert (config.bond_policy().floor, config.bond_policy().cap) == (20, 300)
    assert NodeConfig.from_env({"PULSE_WITNESSES": key, "PULSE_CHECKPOINTS": "1",
                                "PULSE_CHECKPOINT_GENESIS_MS": "0"}).dynamic_bond_epoch is None
    assert hasattr(cli, "main")


def _main_config(monkeypatch, *flags):
    """The NodeConfig that ``pulse node`` builds from ``flags``, without running a node."""
    seen = {}

    async def fake_run_node(wallet, listen, config=None, **kw):
        seen["config"] = config

    monkeypatch.setattr(cli, "run_node", fake_run_node)
    key = crypto.generate_keypair()[1]
    argv = ["node", "--wallet", "w.cbor", "--listen", "127.0.0.1:0", "--witness", key, "--checkpoints",
            "--checkpoint-genesis-ms", "0", *flags]
    cli.main(argv)
    return seen["config"]


def test_pulse_node_flags_reach_the_config_and_absent_flags_leave_it_off(monkeypatch):
    off = _main_config(monkeypatch)
    assert off.dynamic_bond_epoch is None and off.bond_params == () and off.bond_policy() is None
    on = _main_config(monkeypatch, "--dynamic-bond-epoch", "9",
                      "--bond-param", "floor=10", "--bond-param", "cap=100")
    assert on.dynamic_bond_epoch == 9 and on.bond_params == ("floor=10", "cap=100")
    assert (on.bond_policy().floor, on.bond_policy().cap) == (10, 100)
    with pytest.raises(SystemExit, match="floor"):
        _main_config(monkeypatch, "--dynamic-bond-epoch", "9", "--attester-bond", "50",
                     "--bond-param", "floor=10")
