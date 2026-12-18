"""``testnet/genesis.example.toml`` must parse against the daemon's real config schema.

The daemon has no genesis-file format: its schema is ``pulse node``'s CLI flags / ``PULSE_*``
environment variables, which ``knitweb.app.cli`` turns into a ``NodeConfig`` (see the mapping
in ``cmd`` dispatch for ``args.cmd == "node"``). The genesis template documents every field a
testnet genesis needs as a TOML table whose keys are spelled exactly like the CLI flags (minus
the leading ``--``, dashes as underscores). This test replays that same mapping into a real
``NodeConfig`` so the template cannot silently drift from the format the daemon actually reads:
a renamed, retyped or removed flag fails this test, not a human reviewer's memory of the CLI.

Part of #400 ("Public testnet with an explorer" — bootstrap kit, deployment-readiness only).
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from knitweb.app.cli import NodeConfig, _parse_addr
from knitweb.token.bootstrap import parse_authority

ROOT = Path(__file__).resolve().parent.parent
GENESIS = ROOT / "testnet" / "genesis.example.toml"

# TOML [node] keys that are plural in NodeConfig (repeatable CLI flags collect into a tuple
# field named after the flag's plural). Keys not listed here keep their TOML name unchanged.
_PLURAL = {
    "witness": "witnesses",
    "witness_peer": "witness_peers",
    "personhood_verifier": "personhood_verifiers",
    "relay": "relays",
    "checkpoint_peer": "checkpoint_peers",
    "bond_param": "bond_params",
    "allowance_authority": "allowance_authorities",
}

# Fields that are a list of values in the CLI (repeatable flags) and so need a tuple, even when
# the template supplies only one value (TOML lists already come back as lists from tomllib).
_LIST_FIELDS = set(_PLURAL)

_NOT_NODE_CONFIG_FIELDS = {"listen"}  # handled by `_parse_addr`, not NodeConfig


def _load_node_table() -> dict:
    with open(GENESIS, "rb") as fh:
        data = tomllib.load(fh)
    assert "node" in data, "genesis.example.toml must have a [node] table"
    assert "wallet" in data, "genesis.example.toml must have a [wallet] table"
    return data


def test_genesis_template_is_valid_toml_with_required_tables():
    data = _load_node_table()
    assert isinstance(data["wallet"].get("network"), int)
    assert data["wallet"]["network"] > 0


def test_genesis_node_table_builds_a_real_node_config():
    """Every `[node]` key, mapped the way `cli.py` maps CLI flags, builds a real ``NodeConfig``."""
    data = _load_node_table()
    node = dict(data["node"])

    listen = node.pop("listen", None)
    assert listen is not None, "genesis.example.toml [node] must set 'listen'"
    _parse_addr(listen)  # raises ValueError if not HOST:PORT — never resolves it

    kwargs = {}
    for key, value in node.items():
        assert key not in _NOT_NODE_CONFIG_FIELDS
        field = _PLURAL.get(key, key)
        kwargs[field] = tuple(value) if key in _LIST_FIELDS else value

    config = NodeConfig.from_env(environ={}, **kwargs)  # raises ValueError on any bad field

    # Spot-check a few fields round-tripped rather than being silently dropped or coerced.
    assert config.checkpoints is True
    assert config.witnesses == tuple(node["witness"])
    assert config.witness_quorum == node["witness_quorum"]
    assert config.checkpoint_genesis_ms == node["checkpoint_genesis_ms"]
    assert config.allowance_cap == 0


def test_genesis_template_keeps_the_allowance_closed():
    """The shipped template must not accidentally open the bootstrap allowance (#472)."""
    data = _load_node_table()
    node = data["node"]
    assert node.get("allowance_cap", 0) == 0
    assert "allowance_sunset_epoch" not in node
    assert "allowance_authority" not in node


def test_genesis_template_witness_keys_are_well_formed_but_unusable_placeholders():
    """The placeholder witness keys parse as PLS public keys but sign nothing real."""
    from knitweb.core import crypto

    data = _load_node_table()
    witnesses = data["node"]["witness"]
    assert len(witnesses) >= 2
    for key in witnesses:
        crypto.address(key)  # well-formed: lowercase 33-byte compressed hex
    assert len(set(witnesses)) == len(witnesses), "witness keys must be distinct"


def test_commented_allowance_authority_placeholder_fails_closed():
    """The commented-out allowance-authority example in the file is not a usable did:key.

    Guards against someone uncommenting it verbatim and getting a "valid-looking" authority:
    the placeholder must fail `parse_authority`, not silently parse as a real trusted key.
    """
    text = GENESIS.read_text(encoding="utf-8")
    assert "did:key:z6Mk_REPLACE_WITH_OWNER_ROOT_DID" in text
    with pytest.raises(ValueError):
        parse_authority("did:key:z6Mk_REPLACE_WITH_OWNER_ROOT_DID")


def test_genesis_template_documents_but_does_not_set_activation_epoch():
    """KIP-0002 activation (#473, merged) is left unset here: *when* to flip it is an owner call."""
    data = _load_node_table()
    assert "activation" not in data["node"]
    assert "released_ms" not in data["node"]
    text = GENESIS.read_text(encoding="utf-8")
    assert "#473" in text


def test_genesis_template_commented_activation_example_is_valid_if_uncommented():
    """The commented `activation`/`released_ms` example lines, if an operator uncommented them,
    must actually build a valid `NodeConfig` — so the template's own advice stays true."""
    data = _load_node_table()
    node = dict(data["node"])
    node.pop("listen")
    kwargs = {_PLURAL.get(k, k): (tuple(v) if k in _LIST_FIELDS else v) for k, v in node.items()}
    kwargs["activation"] = ("protocol_v2=10080",)
    kwargs["released_ms"] = 0
    NodeConfig.from_env(environ={}, **kwargs)  # raises ValueError if the example would not work
