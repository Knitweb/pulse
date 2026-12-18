"""``knitweb`` — the command-line node + wallet, the runnable face of the MVP (M2).

Turns the proven library into something a user can actually run:

  * ``knitweb wallet --out w.cbor``        create a persisted wallet
  * ``knitweb address --wallet w.cbor``    show its PLS address + public key
  * ``knitweb balance --wallet w.cbor``    show its balance
  * ``knitweb node --wallet w.cbor --listen 127.0.0.1:9100``
                                            run a node daemon (serves feed sync,
                                            accepts incoming Knits and attestations
                                            over the wire; see :class:`NodeConfig`)
  * ``knitweb pay --wallet w.cbor --peer 127.0.0.1:9100 --to <pubhex> --amount 5``
                                            send PLS to a running peer

Wallet state is persisted with :mod:`knitweb.store` (canonical-CBOR snapshot of the
account key + ledger braid), so balances and nonces survive between invocations and
across restarts. Networking is the merged stdlib-asyncio P2P node
(:class:`knitweb.p2p.node.AsyncioP2PNode`) — no heavy dependencies.

The command bodies are plain functions (``cmd_*``) so they are unit-testable without
spawning a subprocess; ``main`` is just argparse wiring over them.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, fields
from datetime import datetime, timezone
import json
import os
import re
import time
from urllib.error import URLError
from urllib.request import urlopen

from .. import sdk, store
from ..core import canonical, crypto
from ..core.activation import (
    PROTOCOL_V2, Activation, near_warning, release_activation,
)
from ..edge.runtime import EdgeBundle
from ..fabric.web import Web, Edge
from ..core.pulse import Pulse, Beat
from ..lens import KnitwebLensAdapter
from ..fabric.checkpoint import CheckpointWitness, FinalityGadget
from ..fabric.coop import CoopConfig, CoopVerifier
from ..ledger.finality import DebitWitness, FinalityPolicy
from ..ledger.lock import BondView, LockBook
from ..ledger.node import AccountNode
from ..p2p.checkpoint_duty import CheckpointDuty, genesis_checkpoint
from ..p2p.fastsync import SnapshotKeeper
from ..p2p.node import BOND_MARGIN, AsyncioP2PNode, PeerAddress
from ..p2p.bootstrap import check_region, order_relays, verify_registry
from ..p2p.bootstrap_peers import BootstrapPeersError, check_bootstrap_peers, peer_address_of
from ..p2p.owner import did_key, profile_record
from ..p2p.relay import HttpPoster, RelayPool
from ..p2p.transport import parse_addr, parse_peer_address
from ..token.bond_policy import BondParams
from ..token.bootstrap import AllowanceCheck, authorities_from_env, parse_authorities
from ..token.issuance import ClaimCheck
from ..pouw.job import job_record_contradicts
from ..token.mint import EmissionPolicy, Treasury

__all__ = [
    "main", "cmd_wallet_new", "cmd_address", "cmd_balance", "cmd_pay", "run_node", "NodeConfig",
    "complete_job",
    "cmd_identity_create", "cmd_page_publish", "cmd_peer_status", "cmd_host_status",
    "cmd_compile", "cmd_verify_bundle", "cmd_edge_load", "cmd_lens_digest",
]


def _read_key(key_arg: str) -> str:
    """A private key given inline as hex, or as a path to a wallet/hex file."""
    import os
    if os.path.isfile(key_arg):
        try:
            return store.load_node(key_arg).priv      # a persisted wallet
        except Exception:
            return open(key_arg).read().strip()        # a raw hex file
    return key_arg.strip()


def _parse_addr(s: str) -> tuple[str, int]:
    return parse_addr(s)


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _pulse_home() -> str:
    return os.environ.get("PULSE_HOME", os.path.join(os.path.expanduser("~"), ".pulse"))


def _default_identity_path() -> str:
    return os.path.join(_pulse_home(), "identity.cbor")


def _default_pages_path() -> str:
    return os.path.join(_pulse_home(), "pages")


def _identity_view(node: AccountNode, path: str, *, created: bool) -> dict:
    return {
        "kind": "identity",
        "version": 1,
        "createdAt": _iso_now() if created else None,
        "publicKey": node.pub,
        "address": node.address,
        "balance": node.balance("PLS"),
        "path": os.path.abspath(path),
        "created": created,
    }


def _slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "page"


def _print_record(record: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(record, indent=2, sort_keys=True))
        return
    kind = record.get("kind")
    if kind == "identity":
        print(f"{record['address']}\nidentity: {record['path']}")
    elif kind == "page":
        print(f"published {record['cid']}\npage: {record['path']}")
    elif kind == "host-status":
        print(f"{record['address']} {record.get('listen') or 'offline'} ({record['pages']} pages)")
    elif kind == "peer-status":
        print(f"{record['peer']}: {record['status']}")
    else:
        print(json.dumps(record, indent=2, sort_keys=True))


# ---------------------------------------------------------------------------
# Command bodies (testable)
# ---------------------------------------------------------------------------

def cmd_wallet_new(path: str, genesis: int = 0, network: int = 1) -> AccountNode:
    """Create a wallet and persist it to ``path``.

    ``genesis`` seeds a starting PLS balance for **local/dev/testing only** — the
    native PLS base layer has no premine; real balances come from PoUW rewards.
    """
    balances = {"PLS": genesis} if genesis else None
    node = AccountNode(genesis_balances=balances, network=network)
    store.save_node(node, path)
    return node


def cmd_address(path: str) -> tuple[str, str]:
    """Return (address, public_key_hex) for the wallet at ``path``."""
    node = store.load_node(path)
    return node.address, node.pub


def cmd_balance(path: str, symbol: str = "PLS") -> int:
    """Return the wallet's integer balance for ``symbol``."""
    return store.load_node(path).balance(symbol)


def cmd_identity_create(
    path: str | None = None,
    *,
    genesis: int = 0,
    network: int = 1,
    force: bool = False,
) -> dict:
    """Create or reuse the default Pulse identity wallet.

    This is the pure-Python compatibility surface for ``pulse identity create``.
    It persists a real :class:`AccountNode` wallet but returns only public fields,
    so subprocess callers never receive a private key on stdout.
    """
    out = os.path.abspath(path or _default_identity_path())
    if os.path.exists(out) and not force:
        return _identity_view(store.load_node(out), out, created=False)
    node = cmd_wallet_new(out, genesis=genesis, network=network)
    return _identity_view(node, out, created=True)


def cmd_page_publish(
    *,
    title: str,
    body: str,
    identity_path: str | None = None,
    out_dir: str | None = None,
) -> dict:
    """Publish a small local Pulse page and return its content id + path."""
    identity = store.load_node(os.path.abspath(identity_path or _default_identity_path()))
    published_at = _iso_now()
    record = {
        "kind": "page",
        "version": 1,
        "title": title,
        "body": body,
        "author": identity.address,
        "publishedAt": published_at,
    }
    cid = canonical.cid(record)
    record["cid"] = cid
    directory = os.path.abspath(out_dir or _default_pages_path())
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{_slugify(title)}-{cid[-10:]}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.chmod(path, 0o600)
    return {**record, "path": path}


def cmd_peer_status(peer: str | None = None) -> dict:
    """Return a best-effort status for a peer identifier or URL."""
    peer_id = peer or "local"
    if peer_id.startswith(("http://", "https://")):
        try:
            with urlopen(peer_id, timeout=3) as res:
                return {
                    "kind": "peer-status",
                    "peer": peer_id,
                    "status": "reachable",
                    "httpStatus": res.status,
                }
        except URLError as exc:
            return {
                "kind": "peer-status",
                "peer": peer_id,
                "status": "unreachable",
                "error": str(exc.reason),
            }
        except OSError as exc:
            return {
                "kind": "peer-status",
                "peer": peer_id,
                "status": "unreachable",
                "error": str(exc),
            }
    return {
        "kind": "peer-status",
        "peer": peer_id,
        "status": "unknown",
        "note": "no peer transport configured for this identifier",
    }


def cmd_host_status(
    *,
    identity_path: str | None = None,
    listen: str | None = None,
    pages_dir: str | None = None,
) -> dict:
    """Return local host status for the Pulse CLI compatibility surface."""
    wallet = os.path.abspath(identity_path or _default_identity_path())
    if not os.path.exists(wallet):
        identity = cmd_identity_create(wallet, genesis=0)
    else:
        identity = _identity_view(store.load_node(wallet), wallet, created=False)
    pages_path = os.path.abspath(pages_dir or _default_pages_path())
    pages = 0
    if os.path.isdir(pages_path):
        pages = len([name for name in os.listdir(pages_path) if name.endswith(".json")])
    return {
        "kind": "host-status",
        "address": identity["address"],
        "identity": wallet,
        "listen": listen,
        "balance": identity["balance"],
        "pages": pages,
    }


async def cmd_pay(
    path: str,
    peer: tuple[str, int],
    to_pub: str,
    amount: int,
    symbol: str = "PLS",
    timestamp: int | None = None,
) -> str:
    """Send ``amount`` ``symbol`` to ``to_pub`` via a running peer; persist; return knit id."""
    node = store.load_node(path)
    p2p = AsyncioP2PNode(account=node)
    ts = int(time.time()) if timestamp is None else timestamp
    knit = await p2p.send_knit(PeerAddress(*peer), to_pub, symbol, amount, ts)
    store.save_node(node, path)  # apply_sent mutated the braid — persist it
    return knit.id


def _load_authority_key(path: str, *, insecure_unencrypted: bool = False):
    """An allowance authority key from a file: an Ed25519 key in PEM (PKCS#8) or OpenSSH form,
    as ``vank grant sign`` reads it (the passphrase is asked, never echoed or stored), or a
    secp256k1 private key as hex."""
    import getpass

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key, load_ssh_private_key)

    with open(path, "rb") as fh:
        data = fh.read()
    if not data.lstrip().startswith(b"-----BEGIN"):
        return data.decode().strip()          # a secp256k1 key as hex (see ``_read_key``)
    loader = load_ssh_private_key if b"OPENSSH PRIVATE KEY" in data else load_pem_private_key
    try:
        key = loader(data, password=None)
        if not insecure_unencrypted:
            raise ValueError("the key file is not encrypted: use --insecure-unencrypted "
                             "for a test key only")
    except TypeError:                         # encrypted: ask for the passphrase
        key = loader(data, password=getpass.getpass(f"passphrase for {path}: ").encode())
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"the key is {type(key).__name__}, not an Ed25519 private key")
    return key


def cmd_allowance_sign(key_path: str, to_pub: str, amount: int, nonce: int, out_path: str,
                       *, network: int = 1, timestamp: int | None = None,
                       insecure_unencrypted: bool = False) -> dict:
    """Sign a ``bootstrap-issuance`` record with an authority key and write it to ``out_path``.

    The file holds the envelope a witness is sent (``{record, author_pub, sig}``). Returns the
    record's CID and the authority's ``did:key``. See ``docs/PLS_ECONOMICS.md``, section 12.
    """
    from ..p2p.wire import attestation_to_record
    from ..token.bootstrap import sign_allowance

    key = _load_authority_key(key_path, insecure_unencrypted=insecure_unencrypted)
    ts = int(time.time()) if timestamp is None else timestamp
    att = sign_allowance(key, to_pub, amount, nonce, network, ts)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(attestation_to_record(att), fh, indent=1, sort_keys=True)
    return {"authority": att.author_pub, "cid": att.cid, "to": to_pub, "amount": amount,
            "nonce": nonce, "network": network, "out": out_path}


def _read_allowance(path: str):
    from ..p2p.wire import attestation_from_record

    with open(path, encoding="utf-8") as fh:
        return attestation_from_record(json.load(fh))


def cmd_allowance_show(record_path: str, environ=None) -> dict:
    """What a signed allowance record says, whether its signature holds, and whether its
    authority is in the configured trusted list. Offline; it changes nothing."""
    from ..token.bootstrap import signature_valid

    att = _read_allowance(record_path)
    trusted = parse_authorities(authorities_from_env(environ))
    return {**att.record, "cid": att.cid, "signature_valid": signature_valid(att),
            "authority_trusted": att.author_pub in trusted}


async def cmd_allowance_redeem(
    path: str, record_path: str, witnesses, witness_quorum: int | None, peers, authorities,
) -> bool:
    """Credit an allowance record to the wallet at ``path`` through the witness daemons ``peers``.

    The wallet must be the record's recipient. It is credited once a quorum of ``witnesses``
    (the web's witness keys) has credited the record in its view, and persisted.
    """
    att = _read_allowance(record_path)
    node = store.load_node(path)
    node.finality = FinalityPolicy(frozenset(witnesses), witness_quorum)
    p2p = AsyncioP2PNode(account=node)
    p2p.witness_peers = [_checkpoint_peer(peer) for peer in peers]
    check = AllowanceCheck(network=node.network, authorities=authorities)
    credited = await p2p.redeem_allowance(att, check)
    store.save_node(node, path)
    return credited


def _escrow_path(wallet_path: str) -> str:
    """Where a daemon keeps the escrowed rewards of the wallet at ``wallet_path``."""
    return wallet_path + ".escrow"


def _witness_path(wallet_path: str) -> str:
    """Where a daemon keeps its checkpoint witness's last vote (slashing protection)."""
    return wallet_path + ".checkpoint"


def _debit_witness_path(wallet_path: str) -> str:
    """Where a witness daemon keeps its view of balances, nonces and issuance (#410)."""
    return wallet_path + ".witness"


def _bonds_path(wallet_path: str) -> str:
    """Where a daemon keeps the attester bonds it knows and its own locks (#439)."""
    return wallet_path + ".bonds"


def _snapshots_path(wallet_path: str) -> str:
    """The directory where a daemon keeps the state snapshots it cut (#460)."""
    return wallet_path + ".snapshots"


def _escrow_state(p2p: "AsyncioP2PNode | None") -> dict | None:
    """The daemon's escrow snapshot body, or ``None`` while its treasury is unused."""
    treasury = getattr(p2p, "treasury", None)
    if treasury is None:
        return None
    record = treasury.escrow_record()
    if not record["escrow"] and not record["rewarded"]:
        return None
    return {**record, "owners": [list(pair) for pair in p2p.owner_records.values()]}


def _save_state(node: AccountNode, path: str, p2p: "AsyncioP2PNode | None" = None) -> None:
    """Save the wallet, then (once its treasury was used) the daemon's escrow file, then the
    witness view of a witness daemon."""
    store.save_node(node, path)
    if _escrow_state(p2p) is not None:
        store.save_escrow(p2p.treasury, _escrow_path(path), p2p.owner_records.values())
    witness = getattr(p2p, "debit_witness", None)
    if witness is not None:
        store.save_debit_witness(witness, _debit_witness_path(path), p2p.lock_book)
    if getattr(p2p, "bonds", None) is not None or getattr(p2p, "own_locks", None):
        store.save_bond_state(_bonds_path(path), p2p.bond_state())


def _autosave_once(
    node: AccountNode, path: str, last_cid: str | None, p2p: "AsyncioP2PNode | None" = None
) -> str:
    """Persist ``node`` iff its state changed since ``last_cid``; return the new state key.

    The key is the braid head CID, which advances whenever a Knit is applied (sent or
    confirmed), plus the ids of pending received Knits when there are any, plus the CID of
    the daemon's escrow state once ``p2p``'s treasury was used. So this snapshots exactly
    when state changed and is a no-op otherwise. Pure + deterministic — the daemon's
    autosave loop is just this called on a timer.
    """
    key = node.braid.head.cid
    if node.pending:
        key += "+" + ",".join(sorted(node.pending))
    escrow = _escrow_state(p2p)
    if escrow is not None:
        key += "#" + canonical.cid(escrow)
    if key != last_cid:
        _save_state(node, path, p2p)
    return key


async def _autosave_loop(
    node: AccountNode,
    path: str,
    stop: "asyncio.Event",
    poll_s: float,
    p2p: "AsyncioP2PNode | None" = None,
) -> None:
    """Snapshot the node whenever its state changes, until ``stop`` is set."""
    last = node.braid.head.cid
    while not stop.is_set():
        last = _autosave_once(node, path, last, p2p)
        try:
            await asyncio.wait_for(stop.wait(), timeout=poll_s)
        except asyncio.TimeoutError:
            pass


async def _chase_loop(p2p: AsyncioP2PNode, stop: "asyncio.Event", poll_s: float) -> None:
    """Ask the witness peers for what the daemon waits on, every ``poll_s``, until ``stop``.

    Each round first renews this daemon's attester bond when it runs out (``--lock-bond``).
    """
    while not stop.is_set():
        try:
            await p2p.keep_bond()
            await p2p.chase_witnesses()
        except Exception as exc:  # noqa: BLE001 - one bad round must not stop the loop
            print(f"  witness round failed: {exc}")
        try:
            await asyncio.wait_for(stop.wait(), timeout=poll_s)
        except asyncio.TimeoutError:
            pass


def _env_bool(environ, name: str) -> bool | None:
    value = environ.get(name, "").strip().lower()
    if not value:
        return None
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be 1/0, true/false, yes/no or on/off, got {value!r}")


def _checkpoint_peer(value: str) -> PeerAddress:
    """A checkpoint peer: ``HOST:PORT`` or a peer URI (``tcp://…``, ``relay://…``)."""
    return parse_peer_address(value)


def _dedupe_peers(peers: list[PeerAddress]) -> list[PeerAddress]:
    """``peers`` with later duplicates (by :meth:`PeerAddress.uri`) dropped, order kept.

    ``CheckpointDuty`` keys its per-peer ack/sent tracking by ``uri()``, so a peer configured
    twice (e.g. once by ``--checkpoint-peer`` and once by ``--bootstrap-peers``) must collapse
    to one entry rather than being dialed and tracked twice.
    """
    seen: set[str] = set()
    out = []
    for peer in peers:
        uri = peer.uri()
        if uri not in seen:
            seen.add(uri)
            out.append(peer)
    return out


def _load_bootstrap_peers_file(path: str) -> dict:
    """Read and schema-validate a bootstrap-peers file (``testnet/bootstrap_peers.example.json``).

    File paths only — the schema (``tools/check_bootstrap_peers.py``) has no signature field,
    so there is nothing to verify a fetched URL against (contrast
    ``NodeConfig.bootstrap``/``verify_registry``, a *different*, signed record type). Raises
    ``ValueError`` with a clear message on a bad URL, an unreadable file, invalid JSON, or a
    file that fails the schema check — never a raw traceback.
    """
    if path.startswith(("http://", "https://")):
        raise ValueError(
            f"--bootstrap-peers is a local file path, not a URL ({path!r}): the bootstrap-peers "
            "schema has no signature field to verify a fetched list against, so this daemon "
            "never fetches one over the network"
        )
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise ValueError(f"{path}: cannot read bootstrap peers file: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON: {exc}") from None
    try:
        check_bootstrap_peers(data)
    except BootstrapPeersError as exc:
        raise ValueError(f"{path}: invalid bootstrap-peers file: {exc}") from None
    return data


def _resolve_bootstrap_peers(
    config: "NodeConfig", node: AccountNode
) -> tuple[list[PeerAddress], list[PeerAddress], list[PeerAddress], list[str]]:
    """``config.bootstrap_peers_file``'s entries, split for :func:`run_node`.

    Returns ``(checkpoint_peers, witness_peers, pex_seeds, notes)`` — the first three already
    dialable :class:`PeerAddress` lists, ``notes`` lines to print once at start. ``()`` empty
    lists and no notes when ``bootstrap_peers_file`` is unset.

    Every entry's address feeds ``pex_seeds`` (a one-shot peer-exchange dial, any role,
    including ``relay`` — this daemon has no way to turn a bare peer address into the http(s)
    mailbox URL ``--relay``/``RelayPool`` need, so a relay-role entry is a PEX seed only).
    An entry whose ``roles`` include ``witness`` or ``checkpoint`` also feeds the matching list,
    but only while ``config.checkpoints`` is on — with it off there is nothing for those roles to
    do, so they are skipped (with a note), not an error: a shared testnet-wide file must not
    refuse to start a plain observer. An entry naming this node's own ``peer_id`` is dropped
    everywhere a node never dials itself. A ``peer_id`` is format-checked only (never signed, the
    schema has no signature field) — used here for self-exclusion and nothing more; it is never
    folded into ``config.witnesses``, which stays the operator's own, explicit, out-of-band
    decision (the witness set decides the genesis checkpoint — every daemon of the web must
    already agree on it before any of them starts).
    """
    if config.bootstrap_peers_file is None:
        return [], [], [], []
    data = _load_bootstrap_peers_file(config.bootstrap_peers_file)
    if data["network"] != node.network:
        raise ValueError(
            f"{config.bootstrap_peers_file}: network {data['network']} does not match this "
            f"wallet's network {node.network}"
        )
    checkpoint_peers: list[PeerAddress] = []
    witness_peers: list[PeerAddress] = []
    pex_seeds: list[PeerAddress] = []
    skipped_roles = False
    for entry in data["peers"]:
        if entry["peer_id"] == node.pub:
            continue
        addr = peer_address_of(entry)
        pex_seeds.append(addr)
        roles = entry["roles"]
        if config.checkpoints:
            if "checkpoint" in roles:
                checkpoint_peers.append(addr)
            if "witness" in roles:
                witness_peers.append(addr)
        elif "checkpoint" in roles or "witness" in roles:
            skipped_roles = True
    notes = []
    if skipped_roles:
        notes.append(
            f"  bootstrap peers: {config.bootstrap_peers_file} lists witness/checkpoint peers, "
            "but --checkpoints is off here, so they are used only for general peer discovery"
        )
    return checkpoint_peers, witness_peers, pex_seeds, notes


async def _bootstrap_dial(p2p: AsyncioP2PNode, seeds: list[PeerAddress], source: str) -> None:
    """Dial ``seeds`` once for peer exchange, in the background, and report what was reached.

    Runs after the daemon already listens and is marked ready, so an unreachable entry in a
    bootstrap-peers file — normal for a real network — can never delay or block startup.
    ``AsyncioP2PNode.bootstrap_peers`` already skips a seed that errors or times out without
    aborting the round; this only adds the operator-facing log line.
    """
    reached: list[PeerAddress] = []
    learned = await p2p.bootstrap_peers(seeds, reached=reached)
    where = ", ".join(p.uri() for p in reached) if reached else "none"
    print(f"  bootstrap peers ({source}): reached {len(reached)}/{len(seeds)} ({where}), "
          f"learned {learned} more peer(s) for the directory")


def _env_int(environ, name: str) -> int | None:
    value = environ.get(name, "").strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {value!r}") from None


def _parse_activation(value) -> tuple:
    """Normalise ``NodeConfig.activation`` to a sorted tuple of ``(feature, epoch or None)``.

    Accepts a mapping, or an iterable of ``"feature=epoch"`` strings (``none`` clears the entry)
    or ``(feature, epoch)`` pairs. Unknown features and bad epochs raise ``ValueError``.
    """
    items = value.items() if isinstance(value, dict) else value
    table: dict[str, int | None] = {}
    for item in items or ():
        if isinstance(item, str):
            feature, sep, text = item.partition("=")
            feature, text = feature.strip(), text.strip().lower()
            if not sep or not feature:
                raise ValueError(f"activation must be FEATURE=EPOCH, got {item!r}")
            if text == "none":
                epoch = None
            else:
                try:
                    epoch = int(text)
                except ValueError:
                    raise ValueError(f"activation epoch must be an integer or none, got {item!r}") from None
        else:
            feature, epoch = item
        table[feature] = epoch
    Activation(table)   # validates the features and the epochs
    return tuple(sorted(table.items()))


def activation_start_lines(
    activation: Activation, *, checkpoints_genesis_ms: int, epoch_ms: int, witness_role: bool,
    witness_peers: bool, now_ms: int,
) -> list[str]:
    """What a daemon prints at start about protocol v2: the epoch, and every loud warning.

    A node that is neither a witness nor has ``--witness-peer`` would credit nothing from the
    epoch on (its released rewards wait for witnesses it cannot ask), and a near epoch is
    announced with ``near_warning``. ``now_ms`` gives the epoch by the wall clock, which is at
    least the finalised epoch (the node has not caught up yet at start).
    """
    epoch = activation.epoch(PROTOCOL_V2)
    if epoch is None:
        return []
    lines = [f"  protocol v2: activates at finalised epoch {epoch} "
             "(new signatures must be low-s; rewards are credited only through the witnesses)"]
    if not (witness_role or witness_peers):
        lines.append(f"  WARNING: this node is neither a witness nor has --witness-peer: from "
                     f"epoch {epoch} its released rewards are not credited. Add --witness-peer.")
    clock_epoch = max(0, (now_ms - checkpoints_genesis_ms) // epoch_ms)
    near = near_warning(PROTOCOL_V2, epoch, clock_epoch, epoch_ms)
    if near is not None:
        lines.append(f"  {near}")
    elif clock_epoch >= epoch:
        lines.append(f"  WARNING: protocol v2 is active by the wall clock (epoch {clock_epoch} >= "
                     f"{epoch}); it is in force here as soon as this node has finalised epoch {epoch}")
    return lines


# PLS-wei of mint base per byte of verified job output in ``pulse node`` (NodeConfig). The
# smallest non-zero price: the mint of a job is then at most ``rate * output_bytes``. A PLS web
# that wants a larger work subsidy raises it, keeping ``rate * unit_price * (1 + standing bonus)``
# below the compute cost of producing one byte (docs/PLS_ECONOMICS.md, R1).
DEFAULT_MINT_UNIT_PRICE = 1

# Share of a released reward, in basis points, that ``pulse node`` owes the k counted attesters
# (#412). In tools/pls_sim.py a 10% fee releases all honest rewards without altruism when
# attesters re-execute 5% of a job; a full recompilation (``attest_useful_work`` today) costs
# more than the whole mint, so this fee rewards attesters but does not yet cover them.
DEFAULT_ATTESTER_FEE_BPS = 1_000


@dataclass(frozen=True)
class NodeConfig:
    """Settlement settings of the node daemon. Flags override ``PULSE_*`` env vars.

    * ``witnesses`` (``--witness``, ``PULSE_WITNESSES`` comma-separated): trusted witness
      public keys. A received Knit is confirmed once ``witness_quorum``
      (``--witness-quorum``, ``PULSE_WITNESS_QUORUM``; default ⌊2n/3⌋+1) of them attest the
      sender's debit. With no witnesses, received credit stays pending. Every daemon of one
      PLS web uses the same set and quorum (docs/FINALITY.md); the daemon prints its id.
      A daemon whose wallet key is one of them is a witness: it attests debits and credits
      checked release claims (``debit-request``, ``issuance-claim``), and keeps its view in
      ``<wallet>.witness``.
    * ``witness_peers`` (``--witness-peer``, ``PULSE_WITNESS_PEERS`` comma-separated;
      ``HOST:PORT`` or a peer URI): the witness daemons this daemon asks. With them, a
      released reward is credited only once a witness quorum has checked its release claim
      (``Treasury(witnessed=True)``, #410), and the daemon asks them to attest the debits of
      the Knits it receives. Without them, a released reward is credited at once, as before,
      and is spendable here but never final at a remote receiver. Witnessed issuance needs
      ``checkpoints``: only attesters with a live bond count toward k (#439), and a bond is
      released at a finalised epoch.
    * ``attester_bond`` (``--attester-bond``, ``PULSE_ATTESTER_BOND``; default 1): the least
      PLS-wei an attester must hold locked as its bond for its work attestations to count
      under witnessed issuance. Every daemon of a PLS web uses the same value.
    * ``lock_bond`` (``--lock-bond``, ``PULSE_LOCK_BOND``; default 0, off) and ``bond_epochs``
      (``--bond-epochs``, ``PULSE_BOND_EPOCHS``; default 100): this daemon keeps that many
      PLS-wei locked as its own attester bond, each bond running ``bond_epochs`` checkpoint
      epochs (at least 4), and renews it before workers stop counting it. It needs
      ``witness_peers``.
    * ``dynamic_bond_epoch`` (``--dynamic-bond-epoch``, ``PULSE_DYNAMIC_BOND_EPOCH``; default
      off): the finalised epoch from which attester bonds follow demand (KIP-0004,
      ``docs/kip/KIP-0004-dynamic-attester-bond.md``). From it a bond needs ``terms_epoch`` and
      must meet the requirement folded for that epoch, for the duration folded for it; a daemon
      with ``lock_bond`` then locks the requirement (``lock_bond`` is its ceiling) and
      ``bond_epochs`` is not used. Locks made before it keep the static ``attester_bond``. It
      needs ``checkpoints``, and every daemon of the web must set the same epoch and constants.
      ``bond_params`` (``--bond-param NAME=VALUE``, repeatable; ``PULSE_BOND_PARAMS``
      comma-separated) sets the constants of :class:`~knitweb.token.bond_policy.BondParams`:
      ``c_num``, ``c_den`` (default 2/1), ``demand_window``, ``risk_window``, ``latency_window``
      (8 epochs each), ``floor`` (1000), ``cap`` (100000000), ``max_step_bps`` (1000),
      ``lock_min`` (4), ``lock_max`` (100), ``sample_size`` (2), ``attesters`` (3), ``ref_units``
      (64), ``ref_bad`` (1) and ``terms_tolerance`` (2). They are placeholders chosen so that
      ``tools/pls_sim.py`` is stable; with ``dynamic_bond_epoch`` unset, nothing changes.
    * ``attestations_required`` (``--attestations-required``,
      ``PULSE_ATTESTATIONS_REQUIRED``; default 1): independent owners whose work attestations
      release a reward escrowed in this daemon's treasury.
    * ``mint_unit_price`` (``--mint-unit-price``, ``PULSE_MINT_UNIT_PRICE``; default
      :data:`DEFAULT_MINT_UNIT_PRICE`): PLS-wei of mint base per byte of verified job output
      (:attr:`~knitweb.token.mint.EmissionPolicy.unit_price`). The treasury mints
      ``rate * min(escrow, output_bytes * mint_unit_price)``, so the mint follows the work done,
      not the escrow. ``0`` mints nothing.
    * ``delegation`` (``--delegation``, ``PULSE_DELEGATION``): path to an owner-signed
      ``node-delegation`` (JSON) for the wallet's key. The daemon then signs its node
      profile, so its work attestations carry its owner.
    * ``attester_fee_bps`` (``--attester-fee-bps``, ``PULSE_ATTESTER_FEE_BPS``; default
      :data:`DEFAULT_ATTESTER_FEE_BPS`): share of each released reward owed to the k counted
      attesters, one equal fee each. The daemon pays them as PLS Knits to the ``pay_to``
      address their attestations carry (``AsyncioP2PNode.pay_attester_fees``). ``0`` pays none.
    * ``attester_committee`` (``--attester-committee``, ``PULSE_ATTESTER_COMMITTEE``; default
      off): m owners drawn per escrowed reward (``Treasury(committee_size=m)``). Only their
      attestations count, so the worker no longer picks its attesters. m must be at least
      ``attestations_required``; m above it keeps a reward payable when a member is offline.
    * ``personhood_scope`` (``--personhood-scope``, ``PULSE_PERSONHOOD_SCOPE``; default off):
      owner = person. Owners then resolve only through a co-signed ``personhood-anchor`` for
      this one scope (``p2p.owner.resolve_person``), for consumers, workers and attesters
      alike; nodes without one keep running, but their owner stays unknown.
      ``personhood_verifiers`` (``--personhood-verifier``, ``PULSE_PERSONHOOD_VERIFIERS``
      comma-separated) are the trusted RP verifier addresses; at least one is required.
      ``anchor`` (``--anchor``, ``PULSE_ANCHOR``) is this node's own anchor (JSON, the
      ``p2p.owner.anchor_to_record`` map), sent along with its attestations.
    * ``relays`` (``--relay``, ``PULSE_RELAYS`` comma-separated): mailbox relay base URLs,
      e.g. ``https://5mart.ml``. The daemon is then also reachable through them (a
      :class:`~knitweb.p2p.relay.RelayPool`: fanout, failover, backoff) and dials
      ``relay://`` peers through them. One URL works like a single relay.
    * ``bootstrap`` (``--bootstrap``, ``PULSE_BOOTSTRAP``): path to a signed
      ``bootstrap-registry`` record (JSON, :mod:`knitweb.p2p.bootstrap`). Its relays join
      the pool after the ``--relay`` URLs. ``bootstrap_publisher``
      (``--bootstrap-publisher``, ``PULSE_BOOTSTRAP_PUBLISHER``) is the public key the
      record must be signed by; it is required with ``bootstrap``.
    * ``region`` (``--region``, ``PULSE_REGION``): this node's self-declared coarse
      region, ``EU`` or ``EU-NL``. Registry relays in the same country, then the same
      continent, are tried first. Optional; never looked up from an IP address.
    * ``activation`` (``--activation FEATURE=EPOCH``, repeatable, ``PULSE_ACTIVATION``
      comma-separated) and ``released_ms`` (``--released-ms``, ``PULSE_RELEASED_MS``): the
      finalised checkpoint epoch at which ``protocol_v2`` switches on (KIP-0002), and the time of
      the release that sets it. It replaces the release's own table, which is empty (inactive)
      by default; ``FEATURE=none`` clears an entry. At that epoch two rules start together: a new
      signature that a message introduces must be low-s, and a released reward is credited only
      through the witnesses. It needs ``checkpoints``, and the epoch must lie at least a week of
      epochs after ``released_ms`` (``core.activation``). The daemon warns loudly when it is near.
    * ``checkpoints`` (``--checkpoints``, ``PULSE_CHECKPOINTS``; default off): run the
      finality gadget (``docs/FINALITY.md``). Its witness set is ``witnesses`` with
      ``witness_quorum``, and received Knits are then counted against the set of the latest
      finalised checkpoint. It needs ``checkpoint_genesis_ms``
      (``--checkpoint-genesis-ms``, ``PULSE_CHECKPOINT_GENESIS_MS``), the genesis time in ms
      that all daemons of the web share. ``epoch_ms`` (``--epoch-ms``, ``PULSE_EPOCH_MS``;
      default 60000) is the epoch length. ``checkpoint_peers`` (``--checkpoint-peer``,
      ``PULSE_CHECKPOINT_PEERS`` comma-separated; ``HOST:PORT`` or a peer URI) receive this
      daemon's votes and slashing evidence. A daemon whose wallet key is a witness votes.
    * ``bootstrap_peers_file`` (``--bootstrap-peers``, ``PULSE_BOOTSTRAP_PEERS``): a local file
      path (never a URL — the schema has no signature field to check a fetched one against) to
      a bootstrap-peers file (``testnet/bootstrap_peers.example.json``'s schema, checked by
      ``knitweb.p2p.bootstrap_peers.check_bootstrap_peers``). ``run_node`` folds every entry
      whose ``roles`` include ``witness`` or ``checkpoint`` into ``witness_peers`` /
      ``checkpoint_peers`` respectively (after dropping this node's own ``peer_id``, if the file
      lists it — ``peer_id`` is format-checked only, never authenticated, so it is trusted for
      self-exclusion and as a dial target and nothing more), **additive** to ``--witness-peer``/
      ``--checkpoint-peer`` already given; a peer named by both collapses to one (``pulse node``
      has no general ``--peer`` flag to be additive with). With ``checkpoints`` off, a file with
      witness/checkpoint entries is still accepted — it just has nothing to add there, and the
      daemon says so once at start. Every address in the file (any role, including ``relay``,
      which this daemon cannot turn into a ``--relay`` mailbox URL) is also used as a one-shot
      peer-exchange seed at start, to grow the general peer directory (``AsyncioP2PNode.
      bootstrap_peers``); an unreachable entry there is skipped, never fatal, and never blocks
      startup — this still needs the witness **keys** themselves from ``--witness`` (never from
      the file: the witness set decides the genesis checkpoint, and must already be the same on
      every daemon before any of them starts). A ``witness``-role entry turns on witnessed
      issuance (``Treasury(witnessed=True)``) exactly as an explicit ``--witness-peer`` does.
    * ``coop`` (``--coop``, ``PULSE_COOP``; default off, needs ``checkpoints``): verify records
      cooperatively (``docs/COOPERATIVE_VERIFICATION.md``) over the witness keys, with
      ``coop_replication`` (``--coop-replication``, ``PULSE_COOP_REPLICATION``; default 3),
      ``coop_quorum`` (``--coop-quorum``, ``PULSE_COOP_QUORUM``; default 2) and
      ``coop_spot_bps`` (``--coop-spot-bps``, ``PULSE_COOP_SPOT_BPS``; default 500). The node
      answers ``record-state`` and sends each epoch's batch to the checkpoint peers. The
      witnesses are also the beacon committee (#431): each sends a beacon share per epoch,
      and a record's verifiers follow from the beacon of the epoch it arrived in.

    * ``snapshot_every`` (``--snapshot-every``, ``PULSE_SNAPSHOT_EVERY``; default 0, off, needs
      ``checkpoints``): a witness daemon cuts a snapshot of its state at every N-th checkpoint
      epoch into ``<wallet>.snapshots/``, vouches for its root, and serves the last two that
      are committed to a finalised checkpoint (``docs/FAST_SYNC.md``, #460).
    * ``fast_sync`` (``--fast-sync``, ``PULSE_FAST_SYNC``; default off, needs ``checkpoints``
      and ``checkpoint_peers``): a daemon that starts from genesis first restores a finalised
      state snapshot from the checkpoint peers, which it verifies itself, and then catches up
      above it. It falls back to the plain catch-up of #447 when no peer offers one.
    * ``allowance_cap`` (``--allowance-cap``, ``PULSE_ALLOWANCE_CAP``; default 0, no allowance),
      ``allowance_sunset_epoch`` (``--allowance-sunset-epoch``, ``PULSE_ALLOWANCE_SUNSET_EPOCH``)
      and ``allowance_authorities`` (``--allowance-authority``, repeatable; else
      ``PULSE_ALLOWANCE_AUTHORITIES``, else ``VANK_TRUSTED_AUTHORITIES``, comma-separated
      ``did:key``): the bootstrap allowance (``token.bootstrap``, G9). A witness credits an
      authority-signed ``bootstrap-issuance`` record only while the last finalised epoch is below
      the sunset epoch and the web's total stays within the cap. With no authority listed, or
      a cap of 0, nothing can be minted. It needs the witness role and ``checkpoints``, and
      every witness of a web uses the same three values.

    Invalid values raise ``ValueError`` here, so the daemon does not start with them.
    """

    witnesses: tuple[str, ...] = ()
    witness_quorum: int | None = None
    witness_peers: tuple[str, ...] = ()
    attestations_required: int = 1
    mint_unit_price: int = DEFAULT_MINT_UNIT_PRICE
    delegation: str | None = None
    attester_fee_bps: int = DEFAULT_ATTESTER_FEE_BPS
    attester_committee: int | None = None
    personhood_scope: str | None = None
    personhood_verifiers: tuple[str, ...] = ()
    anchor: str | None = None
    relays: tuple[str, ...] = ()
    bootstrap: str | None = None
    bootstrap_publisher: str | None = None
    region: str | None = None
    activation: tuple = ()
    released_ms: int | None = None
    checkpoints: bool = False
    epoch_ms: int | None = None
    checkpoint_genesis_ms: int | None = None
    checkpoint_peers: tuple[str, ...] = ()
    bootstrap_peers_file: str | None = None
    coop: bool = False
    coop_replication: int | None = None
    coop_quorum: int | None = None
    coop_spot_bps: int | None = None
    attester_bond: int = 1
    lock_bond: int = 0
    bond_epochs: int = 100
    dynamic_bond_epoch: int | None = None
    bond_params: tuple[str, ...] = ()
    snapshot_every: int = 0
    fast_sync: bool = False
    allowance_cap: int = 0
    allowance_sunset_epoch: int | None = None
    allowance_authorities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "witnesses", tuple(self.witnesses))
        object.__setattr__(self, "relays", tuple(self.relays))
        object.__setattr__(self, "personhood_verifiers", tuple(self.personhood_verifiers))
        for url in self.relays:
            if not url.startswith(("https://", "http://")):
                raise ValueError(f"relay must be an http(s) base URL, got {url!r}")
        if self.region is not None:
            object.__setattr__(self, "region", check_region(self.region))
        object.__setattr__(self, "activation", _parse_activation(self.activation))
        if self.bootstrap is not None and self.bootstrap_publisher is None:
            raise ValueError("a bootstrap registry needs the publisher key it must be signed by")
        if self.bootstrap_publisher is not None:
            crypto.address(self.bootstrap_publisher)  # raises unless canonical key hex
        for key in self.witnesses:
            crypto.address(key)  # raises unless lowercase 33-byte compressed hex
        if self.witness_quorum is not None and not self.witnesses:
            raise ValueError("a witness quorum needs witness keys")
        object.__setattr__(self, "witness_peers", tuple(self.witness_peers))
        if self.witness_peers and not self.witnesses:
            raise ValueError("witness peers need the witness keys (--witness)")
        for peer in self.witness_peers:
            _checkpoint_peer(peer)  # raises unless HOST:PORT or a peer URI
        self.finality()  # checks the quorum bounds
        k = self.attestations_required
        if not isinstance(k, int) or isinstance(k, bool) or k < 1:
            raise ValueError("attestations_required must be an integer >= 1")
        price = self.mint_unit_price
        if not isinstance(price, int) or isinstance(price, bool) or price < 0:
            raise ValueError("mint_unit_price must be an integer >= 0")
        fee = self.attester_fee_bps
        if not isinstance(fee, int) or isinstance(fee, bool) or not 0 <= fee <= 10_000:
            raise ValueError("attester_fee_bps must be an integer in [0, 10000]")
        m = self.attester_committee
        if m is not None and (not isinstance(m, int) or isinstance(m, bool) or m < k):
            raise ValueError("attester_committee must be an integer >= attestations_required")
        if self.personhood_scope is not None:
            if not isinstance(self.personhood_scope, str) or not self.personhood_scope:
                raise ValueError("personhood_scope must be a non-empty string")
            if not self.personhood_verifiers:
                raise ValueError("personhood_scope needs at least one trusted verifier")
        elif self.personhood_verifiers or self.anchor is not None:
            raise ValueError("personhood verifiers and an anchor need a personhood_scope")
        if self.anchor is not None and self.delegation is None:
            raise ValueError("an anchor needs a delegation")
        self._check_allowance()
        self._check_checkpoints()
        self._check_activation()
        self.coop_config()  # checks the cooperative verification settings
        self._check_bonds()
        self._check_snapshots()
        self._check_bootstrap_peers_file()

    def _check_bootstrap_peers_file(self) -> None:
        """Format-check ``bootstrap_peers_file`` eagerly, so a bad file fails at start, not later.

        This only checks the file parses and matches the schema (:func:`_load_bootstrap_peers_file`).
        Which of its entries actually apply (self-exclusion, the network id, the role split into
        witness/checkpoint peers) needs the loaded wallet's network and key, which are not known
        yet here — that merge happens once in :func:`run_node`.
        """
        if self.bootstrap_peers_file is not None:
            _load_bootstrap_peers_file(self.bootstrap_peers_file)

    def activation_table(self, network: int) -> Activation:
        """The activation table in force for ``network``: the release's, then this config's."""
        return release_activation(network, dict(self.activation), self.released_ms)

    def _check_activation(self) -> None:
        """Refuse an activation epoch that cannot work: no checkpoints, or too soon (KIP-0002)."""
        if self.released_ms is not None and (
                not isinstance(self.released_ms, int) or isinstance(self.released_ms, bool)
                or self.released_ms < 0):
            raise ValueError("released_ms must be an integer >= 0")
        table = Activation(dict(self.activation), self.released_ms)
        problems = table.problems(checkpoints=self.checkpoints,
                                  genesis_ms=self.checkpoint_genesis_ms,
                                  epoch_ms=self.epoch_length_ms)
        if problems:
            raise ValueError("; ".join(problems))

    def _check_snapshots(self) -> None:
        n = self.snapshot_every
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise ValueError("snapshot_every must be an integer >= 0 (0: off)")
        if not isinstance(self.fast_sync, bool):
            raise ValueError("fast_sync must be a bool")
        if (n or self.fast_sync) and not self.checkpoints:
            raise ValueError("state snapshots and fast sync need --checkpoints")
        if self.fast_sync and not (self.checkpoint_peers or self.bootstrap_peers_file):
            raise ValueError(
                "fast sync needs checkpoint peers (--checkpoint-peer or --bootstrap-peers)"
            )

    def _check_allowance(self) -> None:
        cap, sunset = self.allowance_cap, self.allowance_sunset_epoch
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 0:
            raise ValueError("allowance_cap must be an integer >= 0 (0: no allowance)")
        if sunset is not None and (not isinstance(sunset, int) or isinstance(sunset, bool)
                                   or sunset < 0):
            raise ValueError("allowance_sunset_epoch must be an integer >= 0")
        object.__setattr__(self, "allowance_authorities", tuple(self.allowance_authorities))
        if not cap:
            if sunset is not None or self.allowance_authorities:
                raise ValueError("an allowance sunset epoch and authorities need an allowance cap")
            return
        if sunset is None:
            raise ValueError("an allowance cap needs a sunset epoch (--allowance-sunset-epoch)")
        if not self.witnesses or not self.checkpoints:
            raise ValueError("the allowance is checked by witnesses against finalised epochs: "
                             "it needs --witness and --checkpoints")
        # An empty list is allowed: the allowance is then closed (fail-closed).
        object.__setattr__(self, "allowance_authorities",
                           parse_authorities(self.allowance_authorities))

    def _check_bonds(self) -> None:
        for name, low in (("attester_bond", 1), ("lock_bond", 0),
                          ("bond_epochs", BOND_MARGIN + 2)):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v < low:
                raise ValueError(f"{name} must be an integer >= {low}")
        if self.witness_peers and not self.checkpoints:
            raise ValueError("witnessed issuance needs --checkpoints: attester bonds are "
                             "released at finalised epochs")
        if self.lock_bond and not (self.witness_peers or self.bootstrap_peers_file):
            raise ValueError("a bond (--lock-bond) is locked with the witness peers "
                             "(--witness-peer or --bootstrap-peers)")
        if 0 < self.lock_bond < self.attester_bond:
            raise ValueError("--lock-bond is below the web's --attester-bond")
        self._check_dynamic_bond()

    def _check_dynamic_bond(self) -> None:
        object.__setattr__(self, "bond_params", tuple(self.bond_params))
        params = self.bond_policy()   # raises for a bad constant
        if params is None:
            return
        if not self.checkpoints:
            raise ValueError("the dynamic bond needs --checkpoints: its terms follow finalised "
                             "epochs")
        if self.attester_bond > params.floor:
            raise ValueError("--attester-bond (the rule for locks made without terms) is above "
                             "the dynamic bond's floor")
        if 0 < self.lock_bond < params.floor:
            raise ValueError("--lock-bond is the ceiling of a dynamic bond: below its floor it "
                             "could never bond")

    def bond_policy(self) -> BondParams | None:
        """The dynamic bond constants (KIP-0004), or ``None`` when ``dynamic_bond_epoch`` is unset."""
        if self.dynamic_bond_epoch is None:
            if self.bond_params:
                raise ValueError("bond parameters need --dynamic-bond-epoch")
            return None
        names = {f.name for f in fields(BondParams)} - {"activation_epoch"}
        values: dict[str, int] = {}
        for item in self.bond_params:
            name, sep, raw = item.partition("=")
            if not sep or name not in names:
                raise ValueError(f"bond parameter must be NAME=VALUE with NAME one of "
                                 f"{sorted(names)}, got {item!r}")
            try:
                values[name] = int(raw)
            except ValueError:
                raise ValueError(f"bond parameter {name} must be an integer, got {raw!r}") from None
        return BondParams(**values, activation_epoch=self.dynamic_bond_epoch)

    def coop_config(self) -> CoopConfig | None:
        """The cooperative verification settings, or None when ``coop`` is off."""
        tuning = {"replication": self.coop_replication, "quorum": self.coop_quorum,
                  "spot_bps": self.coop_spot_bps}
        if not isinstance(self.coop, bool):
            raise ValueError("coop must be a bool")
        if not self.coop:
            if any(v is not None for v in tuning.values()):
                raise ValueError("coop replication, quorum and spot rate need --coop")
            return None
        if not self.checkpoints:
            raise ValueError("cooperative verification needs --checkpoints")
        return CoopConfig(**{k: v for k, v in tuning.items() if v is not None})

    def _check_checkpoints(self) -> None:
        object.__setattr__(self, "checkpoint_peers", tuple(self.checkpoint_peers))
        if not isinstance(self.checkpoints, bool):
            raise ValueError("checkpoints must be a bool")
        if not self.checkpoints:
            if (self.epoch_ms is not None or self.checkpoint_genesis_ms is not None
                    or self.checkpoint_peers):
                raise ValueError("epoch, genesis and checkpoint peers need --checkpoints")
            return
        if not self.witnesses:
            raise ValueError("checkpoints need witness keys (--witness)")
        g = self.checkpoint_genesis_ms
        if not isinstance(g, int) or isinstance(g, bool) or g < 0:
            raise ValueError("checkpoints need a shared genesis time in ms (>= 0)")
        e = self.epoch_ms
        if e is not None and (not isinstance(e, int) or isinstance(e, bool) or e < 1):
            raise ValueError("epoch_ms must be an integer >= 1")
        for peer in self.checkpoint_peers:
            _checkpoint_peer(peer)  # raises unless HOST:PORT or a peer URI

    @property
    def epoch_length_ms(self) -> int:
        return 60_000 if self.epoch_ms is None else self.epoch_ms

    @classmethod
    def from_env(cls, environ=None, **flags) -> "NodeConfig":
        """Read ``PULSE_*`` from ``environ`` (default ``os.environ``); non-None ``flags`` win."""
        environ = os.environ if environ is None else environ
        values = {
            "witnesses": tuple(
                k.strip() for k in environ.get("PULSE_WITNESSES", "").split(",") if k.strip()
            ),
            "witness_quorum": _env_int(environ, "PULSE_WITNESS_QUORUM"),
            "witness_peers": tuple(
                u.strip() for u in environ.get("PULSE_WITNESS_PEERS", "").split(",") if u.strip()
            ),
            "attestations_required": _env_int(environ, "PULSE_ATTESTATIONS_REQUIRED"),
            "mint_unit_price": _env_int(environ, "PULSE_MINT_UNIT_PRICE"),
            "delegation": environ.get("PULSE_DELEGATION") or None,
            "attester_fee_bps": _env_int(environ, "PULSE_ATTESTER_FEE_BPS"),
            "attester_committee": _env_int(environ, "PULSE_ATTESTER_COMMITTEE"),
            "personhood_scope": environ.get("PULSE_PERSONHOOD_SCOPE") or None,
            "personhood_verifiers": tuple(
                v.strip() for v in environ.get("PULSE_PERSONHOOD_VERIFIERS", "").split(",")
                if v.strip()
            ),
            "anchor": environ.get("PULSE_ANCHOR") or None,
            "relays": tuple(
                u.strip() for u in environ.get("PULSE_RELAYS", "").split(",") if u.strip()
            ),
            "bootstrap": environ.get("PULSE_BOOTSTRAP") or None,
            "bootstrap_publisher": environ.get("PULSE_BOOTSTRAP_PUBLISHER") or None,
            "region": environ.get("PULSE_REGION") or None,
            "activation": tuple(
                a.strip() for a in environ.get("PULSE_ACTIVATION", "").split(",") if a.strip()
            ),
            "released_ms": _env_int(environ, "PULSE_RELEASED_MS"),
            "checkpoints": _env_bool(environ, "PULSE_CHECKPOINTS"),
            "epoch_ms": _env_int(environ, "PULSE_EPOCH_MS"),
            "checkpoint_genesis_ms": _env_int(environ, "PULSE_CHECKPOINT_GENESIS_MS"),
            "checkpoint_peers": tuple(
                u.strip() for u in environ.get("PULSE_CHECKPOINT_PEERS", "").split(",")
                if u.strip()
            ),
            "bootstrap_peers_file": environ.get("PULSE_BOOTSTRAP_PEERS") or None,
            "coop": _env_bool(environ, "PULSE_COOP"),
            "coop_replication": _env_int(environ, "PULSE_COOP_REPLICATION"),
            "coop_quorum": _env_int(environ, "PULSE_COOP_QUORUM"),
            "coop_spot_bps": _env_int(environ, "PULSE_COOP_SPOT_BPS"),
            "attester_bond": _env_int(environ, "PULSE_ATTESTER_BOND"),
            "lock_bond": _env_int(environ, "PULSE_LOCK_BOND"),
            "bond_epochs": _env_int(environ, "PULSE_BOND_EPOCHS"),
            "dynamic_bond_epoch": _env_int(environ, "PULSE_DYNAMIC_BOND_EPOCH"),
            "bond_params": tuple(
                v.strip() for v in environ.get("PULSE_BOND_PARAMS", "").split(",") if v.strip()
            ),
            "snapshot_every": _env_int(environ, "PULSE_SNAPSHOT_EVERY"),
            "fast_sync": _env_bool(environ, "PULSE_FAST_SYNC"),
            "allowance_cap": _env_int(environ, "PULSE_ALLOWANCE_CAP"),
            "allowance_sunset_epoch": _env_int(environ, "PULSE_ALLOWANCE_SUNSET_EPOCH"),
        }
        values.update({k: v for k, v in flags.items() if v is not None})
        # The authority list is read only for a web that has an allowance, so a daemon without
        # one never fails on the content of VANK_TRUSTED_AUTHORITIES.
        if (values.get("allowance_cap") or 0) > 0 and not values.get("allowance_authorities"):
            values["allowance_authorities"] = authorities_from_env(environ)
        return cls(**{k: v for k, v in values.items() if v is not None})

    def relay_urls(self) -> list[str]:
        """The ``--relay`` URLs, then the bootstrap registry's relays nearest ``region`` first.

        Reads and verifies the registry file; raises ``ValueError`` if it is not signed by
        ``bootstrap_publisher`` (``OSError`` if it cannot be read). Duplicates are dropped.
        """
        urls = [u.rstrip("/") for u in self.relays]
        if self.bootstrap is not None:
            with open(self.bootstrap, encoding="utf-8") as fh:
                record = json.load(fh)
            if not verify_registry(record, self.bootstrap_publisher):
                raise ValueError(
                    f"{self.bootstrap}: not a bootstrap registry signed by the given publisher"
                )
            urls += order_relays(record, self.region)
        return list(dict.fromkeys(urls))

    def finality(self) -> FinalityPolicy | None:
        """The witness policy, or ``None`` when no witnesses are configured."""
        if not self.witnesses:
            return None
        return FinalityPolicy(frozenset(self.witnesses), self.witness_quorum)


def _attach_owner(
    p2p: AsyncioP2PNode, delegation_path: str, anchor_path: str | None = None
) -> str:
    """Sign this node's profile naming the delegation; return the owner id. Raises if invalid."""
    with open(delegation_path, encoding="utf-8") as fh:
        delegation = json.load(fh)
    anchor = None
    if anchor_path is not None:
        with open(anchor_path, encoding="utf-8") as fh:
            anchor = json.load(fh)
    now_ms = time.time_ns() // 1_000_000
    profile = profile_record(p2p.account.priv, delegation, created_at=now_ms)
    owner = p2p.learn_owner(profile, delegation, anchor=anchor, now_ms=now_ms)
    if owner is None and p2p.personhood_scope is None:
        raise ValueError(
            f"{delegation_path}: not a valid owner delegation for this wallet's key right now"
        )
    if owner is None:
        raise ValueError(
            f"{delegation_path}, {anchor_path}: no valid owner delegation and personhood anchor "
            "for this wallet's key, scope and trusted verifiers right now"
        )
    p2p.profile, p2p.delegation, p2p.anchor = profile, delegation, anchor
    return owner


def complete_job(
    p2p: AsyncioP2PNode,
    consumer: AccountNode,
    job,
    proof,
    *,
    escrow: int,
    timestamp: int,
    consumer_owner: tuple | None = None,
):
    """Record a finished PoUW job in a running daemon's treasury; return its ``Issuance``.

    This is how ``Marketplace.run_job`` completes a job: ``reward_verified_work`` re-verifies
    the work, settles ``escrow`` from the local ``consumer`` to the daemon's wallet, and
    escrows the bounded reward. Work attestations from other owners release it
    (``AsyncioP2PNode.send_attestation``). ``consumer_owner`` is the consumer's
    ``(profile, delegation)``, plus its anchor in personhood mode; without a known consumer
    owner nothing pays out. With an attester committee, it is drawn here, from the owners
    the daemon knows now (``Treasury.draw_committee``); both owners must then be known, or
    nothing settles (``ValueError``). The daemon's wallet and escrow, with the committee, are
    saved before this returns (``p2p.save_state``); persisting ``consumer`` is up to the caller.
    """
    if consumer_owner is not None:
        profile, delegation, *rest = consumer_owner
        anchor = rest[0] if rest else None
        if (profile.get("node_id") != did_key(consumer.pub)
                or p2p.learn_owner(profile, delegation, anchor=anchor) is None):
            raise ValueError("consumer profile and delegation do not resolve to the consumer")
    if p2p.treasury.committee_size is not None and not (
        p2p.owner_of.get(consumer.address) and p2p.owner_of.get(p2p.account.address)
    ):
        # Without both owners no committee can be drawn, and the reward would never pay out.
        raise ValueError("an attester committee needs the consumer's and this node's owner")
    issuance = p2p.treasury.reward_verified_work(
        consumer, p2p.account, escrow, job, proof, timestamp
    )
    if issuance is None:
        raise ValueError("the work does not verify or was already rewarded")
    p2p.treasury.draw_committee(issuance.cid, p2p.owner_of)
    p2p.save_state()  # the escrow, its committee and its settlement are on disk before we return
    return issuance


async def run_node(
    path: str,
    listen: tuple[str, int],
    *,
    ready: "asyncio.Event | None" = None,
    stop: "asyncio.Event | None" = None,
    autosave_poll_s: float = 2.0,
    config: NodeConfig | None = None,
    on_start=None,
    relay_poster: HttpPoster | None = None,
    on_slash=None,
    checkpoint_state=None,
    witness_genesis: "dict[str, int] | None" = None,
    witness_poll_s: float = 5.0,
) -> AsyncioP2PNode:
    """Run a node daemon: serve feed sync + accept incoming Knits until ``stop``.

    ``ready``/``stop`` events make the daemon drivable from tests; the CLI passes a
    never-set ``stop`` so it runs until interrupted. Anything acknowledged to another
    party is on disk **before** the acknowledgement: a received Knit before
    ``knit-finalized`` (with its sender nonce, so a duplicate is still refused after a
    restart), a confirmation, a released reward, and an escrowed job
    (:func:`complete_job`). An autosave loop snapshots everything else whenever state
    changes, so a crash loses at most ``autosave_poll_s`` of unacknowledged activity,
    plus a final snapshot on clean shutdown.

    Settlement follows ``config`` (default: :meth:`NodeConfig.from_env`): the witness set
    that confirms received Knits, and the treasury that releases escrowed rewards on
    work attestations. Escrowed rewards persist in ``<wallet>.escrow`` and are loaded at
    start. ``on_start(p2p)`` is called once the node listens, before ``ready``; record a
    finished job with :func:`complete_job`. With relays (``config.relays`` and the
    bootstrap registry, see :meth:`NodeConfig.relay_urls`) the daemon also listens
    on a relay pool next to TCP (``relay_poster`` lets tests use an in-process relay).

    With ``config.checkpoints`` the daemon runs a finality gadget and an epoch loop
    (:class:`~knitweb.p2p.checkpoint_duty.CheckpointDuty`). ``on_slash(evidence)`` is the
    gadget's hook for verified slashing evidence (a ``VoteSlashing``), and
    ``checkpoint_state(epoch)`` gives each epoch's state CID (default: a marker without payload).
    The witness's last vote persists in ``<wallet>.checkpoint``.

    A daemon whose wallet key is in ``config.witnesses`` is a witness of the web (#410). Its
    view of balances starts from ``witness_genesis`` (``{public key: PLS-wei}``, development
    only) and persists in ``<wallet>.witness``. With ``config.witness_peers`` the daemon asks
    those witnesses every ``witness_poll_s`` seconds, and at once on a release or a received
    Knit, for what it waits on (``AsyncioP2PNode.chase_witnesses``).
    """
    config = NodeConfig.from_env() if config is None else config
    relay_urls = config.relay_urls()  # a bad bootstrap registry stops the start here
    node = store.load_node(path)
    (bootstrap_checkpoint_peers, bootstrap_witness_peers, bootstrap_pex_seeds,
     bootstrap_notes) = _resolve_bootstrap_peers(config, node)
    effective_witness_peers = _dedupe_peers(
        [_checkpoint_peer(peer) for peer in config.witness_peers] + bootstrap_witness_peers
    )
    effective_checkpoint_peers = _dedupe_peers(
        [_checkpoint_peer(peer) for peer in config.checkpoint_peers] + bootstrap_checkpoint_peers
    )
    if effective_witness_peers and not config.witnesses:
        raise ValueError("witness peers (from --witness-peer or --bootstrap-peers) need the "
                          "witness keys (--witness)")
    node.finality = config.finality()
    activation = config.activation_table(node.network)   # the release's table, then the config's
    problems = activation.problems(checkpoints=config.checkpoints,
                                   genesis_ms=config.checkpoint_genesis_ms,
                                   epoch_ms=config.epoch_length_ms)
    if problems:   # for example an epoch in the release's own table and no --checkpoints
        raise ValueError("; ".join(problems))
    treasury = Treasury(
        EmissionPolicy(unit_price=config.mint_unit_price),
        attestations_required=config.attestations_required,
        committee_size=config.attester_committee,
        attester_fee_bps=config.attester_fee_bps,
        witnessed=bool(effective_witness_peers),
    )
    gadget = None
    if config.checkpoints:
        def slash(evidence):   # every slashable offence burns the offender's locks (#439)
            p2p.on_slash(evidence)
            if on_slash is not None:
                on_slash(evidence)

        genesis = genesis_checkpoint(node.network, config.witnesses, config.witness_quorum,
                                     config.checkpoint_genesis_ms, config.epoch_length_ms)
        gadget = FinalityGadget(genesis, config.witnesses, config.witness_quorum,
                                network=node.network, on_slash=slash,
                                work_check=job_record_contradicts,
                                min_attester_bond=config.attester_bond)
    p2p = AsyncioP2PNode(account=node, host=listen[0], port=listen[1], treasury=treasury,
                         gadget=gadget)
    p2p.persist = lambda: _save_state(node, path, p2p)  # before every acknowledgement
    if activation.configured:   # protocol v2 (KIP-0002): low-s at ingest, witnessed issuance
        p2p.activation = activation
        treasury.witnessed_when = p2p.protocol_v2_active
    p2p.checkpoint_peers = effective_checkpoint_peers
    if config.snapshot_every:
        p2p.snapshots = SnapshotKeeper(_snapshots_path(path), every=config.snapshot_every)
        p2p.snapshots.load()
    if config.coop:   # the verifiers are the witness keys, so this key must be one
        if node.pub not in config.witnesses:
            raise ValueError("cooperative verification needs the wallet key in the witness set")
        p2p.coop = CoopVerifier(node.priv, config.witnesses, config.coop_config(), gadget=gadget,
                                committee=config.witnesses)   # the beacon of #431
    p2p.personhood_scope = config.personhood_scope
    p2p.personhood_verifiers = frozenset(config.personhood_verifiers)
    p2p.witness_peers = effective_witness_peers
    is_witness = node.pub in config.witnesses
    if effective_witness_peers or is_witness or p2p.activation is not None:
        # witnessed issuance counts bonded attesters only
        p2p.bonds = BondView(node.network, min_bond=config.attester_bond)
        p2p.bond_amount, p2p.bond_epochs = config.lock_bond, config.bond_epochs
        dynamic = config.bond_policy()
        if dynamic is not None:   # KIP-0004: terms folded from what this node witnesses
            p2p.enable_dynamic_bond(
                dynamic, epoch_of_ms=lambda ms: (ms - config.checkpoint_genesis_ms)
                // config.epoch_length_ms)
        p2p.restore_bond_state(store.load_bond_state(_bonds_path(path)) or {})
        if effective_witness_peers:
            treasury.bonded = p2p.bonded
        elif p2p.activation is not None:   # only from the activation epoch on
            treasury.bonded = lambda pub: not treasury.witnessed or p2p.bonded(pub)
    if is_witness:
        dpath = _debit_witness_path(path)
        p2p.debit_witness = store.load_debit_witness(dpath, node.priv) or \
            DebitWitness(node.priv, network=node.network, genesis={
                pub: {"PLS": amount} for pub, amount in (witness_genesis or {}).items()})
        if gadget is not None:   # a lock is released at a finalised epoch
            p2p.lock_book = (store.load_lock_book(dpath, p2p.debit_witness)
                             or LockBook(p2p.debit_witness))
            p2p._link_bond_schedule()   # a no-op unless the dynamic bond is on
        p2p.claim_check = ClaimCheck(
            network=node.network, attestations_required=config.attestations_required,
            policy=EmissionPolicy(unit_price=config.mint_unit_price),
            personhood_scope=config.personhood_scope,
            personhood_verifiers=frozenset(config.personhood_verifiers),
            bonds=p2p.bonds, witnesses=node.finality, epoch=p2p._finalised_epoch,
        )
        if config.allowance_cap:   # the bootstrap allowance (G9) is checked by witnesses
            p2p.allowance_check = AllowanceCheck(
                network=node.network, authorities=config.allowance_authorities,
                cap=config.allowance_cap, sunset_epoch=config.allowance_sunset_epoch,
                epoch=p2p._finalised_epoch)
    elif config.allowance_cap:
        raise ValueError("the bootstrap allowance is checked by witnesses: this wallet key "
                         "is not in the witness set (--witness)")
    duty = None
    if gadget is not None:
        witness = CheckpointWitness(node.priv, network=node.network)
        witness.last = store.load_witness_memory(_witness_path(path))
        duty = CheckpointDuty(
            p2p, genesis_ms=config.checkpoint_genesis_ms, epoch_ms=config.epoch_length_ms,
            witness=witness, state=checkpoint_state,
            persist=lambda last: store.save_witness_memory(_witness_path(path), last),
            fast_sync=config.fast_sync,
        )
    for profile, delegation, *rest in store.load_escrow(_escrow_path(path), treasury, node):
        # re-verified; expired records drop out
        p2p.learn_owner(profile, delegation, anchor=rest[0] if rest else None)
    owner = (_attach_owner(p2p, config.delegation, config.anchor)
             if config.delegation else None)
    for cid in treasury.pending_rewards:  # escrow from before --attester-committee
        treasury.draw_committee(cid, p2p.owner_of)
    await p2p.start()
    print(f"knitweb node {node.address} listening on {p2p.host}:{p2p.port}")
    for note in bootstrap_notes:
        print(note)
    relays = None
    if relay_urls:
        relays = RelayPool.from_urls(relay_urls, poster=relay_poster)
        p2p.add_transport(relays)  # relay:// peers are dialed through the pool
        await relays.listen(p2p._dispatch, p2p._on_frame_fault)
        region = f", region {config.region}" if config.region else ""
        print(f"  relay: {relays.local_address().uri()} ({len(relay_urls)} relay(s){region})")
    if node.finality is None:
        print("  received credit stays pending: no witnesses configured")
    else:
        role = ", this daemon is one" if p2p.debit_witness is not None else ""
        print(f"  witnesses: {len(config.witnesses)}, quorum {node.finality.required}{role}, "
              f"set {node.finality.set_id(node.network)}")
    if p2p.witness_peers:
        bond = f", keeps a bond of {config.lock_bond}" if config.lock_bond else ""
        print(f"  witnessed issuance: {len(p2p.witness_peers)} witness peer(s), attesters "
              f"need a bond of {config.attester_bond}{bond}")
    if p2p.bond_schedule is not None:
        prm = p2p.bond_schedule.params
        print(f"  dynamic attester bond from epoch {prm.activation_epoch}: floor {prm.floor}, "
              f"cap {prm.cap}, at most {prm.max_step_bps} bps per epoch")
    if p2p.allowance_check is not None:
        c = p2p.allowance_check
        state = (f"closed, {c.closed_reason}" if c.closed_reason else
                 f"open, {len(c.authorities)} trusted authority(ies), cap {c.cap}, "
                 f"ends at epoch {c.sunset_epoch}")
        print(f"  bootstrap allowance: {state}")
    if duty is not None:
        role = "witness" if node.pub in config.witnesses else "observer"
        print(f"  checkpoints: epoch {config.epoch_length_ms} ms from "
              f"{config.checkpoint_genesis_ms}, {role}, {len(p2p.checkpoint_peers)} peer(s)")
    if p2p.snapshots is not None:
        role = ("cuts one" if p2p.debit_witness is not None
                else "cuts none (not a witness); holds")
        print(f"  snapshots: {role} every {config.snapshot_every} epoch(s), "
              f"{len(p2p.snapshots.snapshots)} on disk")
    if config.fast_sync:
        print("  fast sync: on, restores a finalised snapshot before catching up")
    if p2p.coop is not None:
        c = p2p.coop.config
        print(f"  coop: r={c.replication}, k={c.quorum}, s={c.spot_bps} bps over "
              f"{len(config.witnesses)} witness keys")
    print(f"  owner: {owner or 'unknown (no delegation)'}")
    if p2p.activation is not None:
        for line in activation_start_lines(
                p2p.activation, checkpoints_genesis_ms=config.checkpoint_genesis_ms,
                epoch_ms=config.epoch_length_ms, witness_role=is_witness,
                witness_peers=bool(p2p.witness_peers), now_ms=time.time_ns() // 1_000_000):
            print(line)
    if on_start is not None:
        on_start(p2p)
    if ready is not None:
        ready.set()
    stop = stop or asyncio.Event()
    saver = asyncio.create_task(_autosave_loop(node, path, stop, autosave_poll_s, p2p))
    chaser = (asyncio.create_task(_chase_loop(p2p, stop, witness_poll_s))
              if p2p.witness_peers else None)
    epochs = asyncio.create_task(duty.run(stop)) if duty is not None else None
    # Run after the daemon is already listening, ready, and serving: a bootstrap-peers file is
    # for a real network, where some entries are routinely unreachable, and the daemon must
    # never delay (or refuse) its own start waiting on them.
    bootstrapper = (asyncio.create_task(
        _bootstrap_dial(p2p, bootstrap_pex_seeds, config.bootstrap_peers_file)
    ) if bootstrap_pex_seeds else None)
    try:
        await stop.wait()
    finally:
        saver.cancel()
        if chaser is not None:
            chaser.cancel()
        if epochs is not None:
            epochs.cancel()
        if bootstrapper is not None:
            bootstrapper.cancel()
        _save_state(node, path, p2p)  # final snapshot on clean shutdown
        await p2p.stop()
        if relays is not None:
            await relays.close()
    return p2p


def _load_web_from_json(path: str) -> Web:
    """Load a Web from a simple JSON snapshot (nodes + edges)."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    web = Web()
    for record in data.get("nodes", []):
        web.weave(record)
    for edge in data.get("edges", []):
        web.link(
            src=edge["src"],
            dst=edge["dst"],
            rel=edge["rel"],
            weight=int(edge.get("weight", 1)),
        )
    return web


def _load_pulse_from_json(path: str) -> Pulse:
    """Load a Pulse from a JSON snapshot of its constructor and beats."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    pulse = Pulse(
        interval_s=int(data["interval_s"]),
        genesis_ts=int(data["genesis_ts"]),
    )
    for beat in data.get("beats", []):
        pulse.beats.append(
            Beat(
                epoch=int(beat["epoch"]),
                timestamp=int(beat["timestamp"]),
                state_root=str(beat["state_root"]),
                prev_beat=beat.get("prev_beat"),
                epoch_mint_cap=beat.get("epoch_mint_cap"),
            )
        )
    if pulse.beats:
        pulse._last = pulse.beats[-1]
    return pulse


def cmd_lens_digest(
    *,
    bundle_path: str | None = None,
    web_path: str | None = None,
    pulse_path: str | None = None,
    max_atoms: int = 64,
) -> str:
    """Build a Knitweb Lens digest from a bundle, Web snapshot, or Pulse snapshot.

    Exactly one of ``bundle_path``, ``web_path``, or ``pulse_path`` must be given.
    Returns the rendered digest string, ready for an LLM context window or for
    virtualpc agent ingestion.
    """
    sources = [bundle_path, web_path, pulse_path]
    if sum(s is not None for s in sources) != 1:
        raise SystemExit("lens digest requires exactly one of --bundle, --web, --pulse")

    adapter = KnitwebLensAdapter()
    if bundle_path is not None:
        with open(bundle_path, "rb") as fh:
            adapter.ingest_bundle(fh.read())
    elif web_path is not None:
        adapter.ingest_web(_load_web_from_json(web_path))
    elif pulse_path is not None:
        adapter.ingest_pulse(_load_pulse_from_json(pulse_path))

    return adapter.digest(max_atoms=max_atoms)


# ---------------------------------------------------------------------------
# argparse wiring
# ---------------------------------------------------------------------------

def cmd_compile(asset_path: str, originator_priv: str, out_path: str) -> tuple[str, str]:
    """Resolve an OriginTrail asset JSON and compile it to *signed* edge bytecode.

    Writes the bytecode to ``out_path`` and the originator signature to
    ``out_path + ".sig"``. Returns ``(digest_hex, signature_hex)``. This is the
    synaptic-compiler USP exposed for scripting: provenance-verified knowledge in,
    ultralight signed bytecode out for an edge device.
    """
    with open(asset_path) as fh:
        asset = json.load(fh)
    data, sig = sdk.compile_asset(asset, originator_priv)
    with open(out_path, "wb") as fh:
        fh.write(data)
    with open(out_path + ".sig", "w") as fh:
        fh.write(sig)
    return sdk.decode_bundle(data)["asset_cid"], sig


def cmd_verify_bundle(bundle_path: str, sig_hex: str, originator_pub: str) -> bool:
    """Verify a signed bytecode bundle against the claimed originator key (offline)."""
    with open(bundle_path, "rb") as fh:
        data = fh.read()
    return sdk.verify_bundle(originator_pub, data, sig_hex)


def cmd_edge_load(bundle_path: str, originator_pub: str | None = None,
                  sig_hex: str | None = None) -> dict:
    """Load a bytecode bundle on the edge (verify-before-trust) and summarise it.

    The AR/edge consume side: if ``originator_pub`` + ``sig_hex`` are given, the
    originator signature is checked first (a bad signature raises ``EdgeVerifyError``
    — the bundle is refused before any relation is trusted). Returns the verified
    relations as the compact ``subject -> {source_type: [objects]}`` feature view a
    humanoid's inner model / AR overlay consumes.
    """
    with open(bundle_path, "rb") as fh:
        data = fh.read()
    bundle = EdgeBundle.load(data, originator_pub, sig_hex)
    return {
        "asset_cid": bundle.asset_cid,
        "originator": bundle.originator,
        "verified": originator_pub is not None and sig_hex is not None,
        "relations": len(bundle),
        "features": bundle.to_feature_dict(),
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="knitweb", description="Knitweb node + PLS wallet")
    sub = p.add_subparsers(dest="cmd", required=True)

    identity = sub.add_parser("identity", help="manage a Pulse identity wallet")
    identity_sub = identity.add_subparsers(dest="identity_cmd", required=True)
    identity_create = identity_sub.add_parser("create", help="create or reuse an identity")
    identity_create.add_argument("--out", default=None)
    identity_create.add_argument("--genesis", type=int, default=0)
    identity_create.add_argument("--network", type=int, default=1)
    identity_create.add_argument("--force", action="store_true")
    identity_create.add_argument("--json", action="store_true")

    page = sub.add_parser("page", help="publish and inspect Pulse pages")
    page_sub = page.add_subparsers(dest="page_cmd", required=True)
    page_publish = page_sub.add_parser("publish", help="publish a local page")
    page_publish.add_argument("--title", required=True)
    page_publish.add_argument("--body")
    page_publish.add_argument("--file")
    page_publish.add_argument("--identity", default=None)
    page_publish.add_argument("--out", default=None)
    page_publish.add_argument("--json", action="store_true")

    peer = sub.add_parser("peer", help="inspect Pulse peers")
    peer_sub = peer.add_subparsers(dest="peer_cmd", required=True)
    peer_status = peer_sub.add_parser("status", help="show peer reachability")
    peer_status.add_argument("--peer", default=None)
    peer_status.add_argument("--json", action="store_true")

    host = sub.add_parser("host", help="inspect a Pulse host")
    host_sub = host.add_subparsers(dest="host_cmd", required=True)
    host_status = host_sub.add_parser("status", help="show local host status")
    host_status.add_argument("--identity", default=None)
    host_status.add_argument("--listen", default=None)
    host_status.add_argument("--pages", default=None)
    host_status.add_argument("--json", action="store_true")

    w = sub.add_parser("wallet", help="create a new persisted wallet")
    w.add_argument("--out", required=True)
    w.add_argument("--genesis", type=int, default=0, help="dev/test only: seed PLS")
    w.add_argument("--network", type=int, default=1)

    a = sub.add_parser("address", help="show a wallet's address + public key")
    a.add_argument("--wallet", required=True)

    b = sub.add_parser("balance", help="show a wallet's balance")
    b.add_argument("--wallet", required=True)
    b.add_argument("--symbol", default="PLS")

    n = sub.add_parser("node", help="run a node daemon")
    n.add_argument("--wallet", required=True)
    n.add_argument("--listen", default="127.0.0.1:9100")
    n.add_argument("--witness", action="append", default=None,
                   help="trusted witness public key (repeatable; env PULSE_WITNESSES)")
    n.add_argument("--witness-quorum", type=int, default=None,
                   help="witness attestations needed (default 2n/3+1; env PULSE_WITNESS_QUORUM)")
    n.add_argument("--witness-peer", action="append", default=None,
                   help="HOST:PORT or peer URI of a witness daemon: released rewards wait for "
                        "the witness quorum (repeatable; env PULSE_WITNESS_PEERS)")
    n.add_argument("--attestations-required", type=int, default=None,
                   help="independent owners to release an escrowed reward "
                        "(default 1; env PULSE_ATTESTATIONS_REQUIRED)")
    n.add_argument("--mint-unit-price", type=int, default=None,
                   help="PLS-wei of mint base per byte of verified job output "
                        "(default 1; env PULSE_MINT_UNIT_PRICE)")
    n.add_argument("--delegation", default=None,
                   help="owner-signed node-delegation JSON for this wallet (env PULSE_DELEGATION)")
    n.add_argument("--attester-fee-bps", type=int, default=None,
                   help="basis points of a released reward owed to the attesters "
                        "(default 1000; env PULSE_ATTESTER_FEE_BPS)")
    n.add_argument("--attester-committee", type=int, default=None,
                   help="owners drawn per escrowed reward; only they can release it "
                        "(default off; env PULSE_ATTESTER_COMMITTEE)")
    n.add_argument("--personhood-scope", default=None,
                   help="owner = person: resolve owners through personhood anchors for this "
                        "scope (default off; env PULSE_PERSONHOOD_SCOPE)")
    n.add_argument("--personhood-verifier", action="append", default=None,
                   help="trusted personhood verifier address (repeatable; "
                        "env PULSE_PERSONHOOD_VERIFIERS)")
    n.add_argument("--anchor", default=None,
                   help="this node's co-signed personhood anchor JSON (env PULSE_ANCHOR)")
    n.add_argument("--relay", action="append", default=None,
                   help="mailbox relay base URL to be reachable through "
                        "(repeatable; env PULSE_RELAYS)")
    n.add_argument("--bootstrap", default=None,
                   help="signed bootstrap-registry JSON whose relays join the pool "
                        "(env PULSE_BOOTSTRAP)")
    n.add_argument("--bootstrap-publisher", default=None,
                   help="public key the bootstrap registry must be signed by "
                        "(env PULSE_BOOTSTRAP_PUBLISHER)")
    n.add_argument("--region", default=None,
                   help="this node's coarse region, e.g. EU or EU-NL; same-region relays "
                        "first (optional; env PULSE_REGION)")
    n.add_argument("--activation", action="append", default=None, metavar="FEATURE=EPOCH",
                   help="finalised checkpoint epoch at which protocol_v2 (low-s signatures and "
                        "mandatory witnessed issuance) switches on; needs --checkpoints "
                        "(repeatable; default none = inactive; env PULSE_ACTIVATION)")
    n.add_argument("--released-ms", type=int, default=None,
                   help="Unix ms of the release that sets --activation; the epoch must be at least "
                        "a week of epochs later (env PULSE_RELEASED_MS)")
    n.add_argument("--checkpoints", action="store_true", default=None,
                   help="run the finality gadget over the --witness set "
                        "(default off; env PULSE_CHECKPOINTS)")
    n.add_argument("--epoch-ms", type=int, default=None,
                   help="checkpoint epoch length in ms (default 60000; env PULSE_EPOCH_MS)")
    n.add_argument("--checkpoint-genesis-ms", type=int, default=None,
                   help="genesis time in ms shared by all daemons of the web "
                        "(env PULSE_CHECKPOINT_GENESIS_MS)")
    n.add_argument("--checkpoint-peer", action="append", default=None,
                   help="HOST:PORT or peer URI that receives checkpoint votes and slashing "
                        "evidence (repeatable; env PULSE_CHECKPOINT_PEERS)")
    n.add_argument("--bootstrap-peers", default=None, metavar="FILE",
                   help="local JSON file of {peer_id, address, roles} entries "
                        "(testnet/bootstrap_peers.example.json's schema; never a URL) this node "
                        "dials at start; witness/checkpoint-role entries are added to "
                        "--witness-peer/--checkpoint-peer (needs --checkpoints), every entry is "
                        "also a one-shot peer-discovery seed (env PULSE_BOOTSTRAP_PEERS)")
    n.add_argument("--coop", action="store_true", default=None,
                   help="verify records cooperatively over the witness keys; needs "
                        "--checkpoints (default off; env PULSE_COOP)")
    n.add_argument("--coop-replication", type=int, default=None,
                   help="verifiers per record (default 3; env PULSE_COOP_REPLICATION)")
    n.add_argument("--coop-quorum", type=int, default=None,
                   help="attestations for 'sampled' (default 2; env PULSE_COOP_QUORUM)")
    n.add_argument("--coop-spot-bps", type=int, default=None,
                   help="spot-check rate in basis points (default 500; env PULSE_COOP_SPOT_BPS)")
    n.add_argument("--attester-bond", type=int, default=None,
                   help="least PLS-wei an attester holds locked for its work attestations to "
                        "count under witnessed issuance (default 1; env PULSE_ATTESTER_BOND)")
    n.add_argument("--lock-bond", type=int, default=None,
                   help="keep this many PLS-wei locked as this daemon's attester bond "
                        "(default 0, off; needs --witness-peer; env PULSE_LOCK_BOND)")
    n.add_argument("--bond-epochs", type=int, default=None,
                   help="checkpoint epochs one bond runs, at least 4 (default 100; "
                        "env PULSE_BOND_EPOCHS)")
    n.add_argument("--dynamic-bond-epoch", type=int, default=None,
                   help="finalised epoch from which attester bonds follow demand (KIP-0004; "
                        "needs --checkpoints; default off; env PULSE_DYNAMIC_BOND_EPOCH)")
    n.add_argument("--bond-param", action="append", default=None, metavar="NAME=VALUE",
                   help="a constant of the dynamic bond, repeatable: c_num, c_den, "
                        "demand_window, risk_window, latency_window, floor, cap, max_step_bps, "
                        "lock_min, lock_max, sample_size, attesters, ref_units, ref_bad, "
                        "terms_tolerance (env PULSE_BOND_PARAMS, comma-separated)")
    n.add_argument("--snapshot-every", type=int, default=None,
                   help="cut a state snapshot every N checkpoint epochs and serve the last "
                        "two finalised ones; needs --checkpoints (default 0, off; "
                        "env PULSE_SNAPSHOT_EVERY)")
    n.add_argument("--fast-sync", action="store_true", default=None,
                   help="restore a finalised state snapshot from the checkpoint peers before "
                        "catching up; needs --checkpoints and --checkpoint-peer (default off; "
                        "env PULSE_FAST_SYNC)")
    n.add_argument("--allowance-cap", type=int, default=None,
                   help="the most PLS-wei a witness credits in bootstrap allowances in all; "
                        "0: no allowance (default 0; env PULSE_ALLOWANCE_CAP)")
    n.add_argument("--allowance-sunset-epoch", type=int, default=None,
                   help="finalised epoch from which no allowance is credited; required with "
                        "--allowance-cap (env PULSE_ALLOWANCE_SUNSET_EPOCH)")
    n.add_argument("--allowance-authority", action="append", default=None,
                   help="a trusted did:key that may sign allowances (repeatable; default: "
                        "PULSE_ALLOWANCE_AUTHORITIES, else VANK_TRUSTED_AUTHORITIES)")

    pay = sub.add_parser("pay", help="send PLS to a running peer")
    pay.add_argument("--wallet", required=True)
    pay.add_argument("--peer", required=True)
    pay.add_argument("--to", required=True, help="recipient public-key hex")
    pay.add_argument("--amount", type=int, required=True)
    pay.add_argument("--symbol", default="PLS")

    allowance = sub.add_parser("allowance", help="bootstrap allowance records (docs/PLS_ECONOMICS.md §12)")
    allowance_sub = allowance.add_subparsers(dest="allowance_cmd", required=True)
    al_sign = allowance_sub.add_parser("sign", help="sign a bootstrap-issuance record as an authority")
    al_sign.add_argument("--key", required=True,
                         help="the authority key: an Ed25519 PEM or OpenSSH file (as vank grant "
                              "sign), or a secp256k1 private key as a hex file")
    al_sign.add_argument("--to", required=True, help="recipient public-key hex")
    al_sign.add_argument("--amount", type=int, required=True, help="PLS-wei")
    al_sign.add_argument("--nonce", type=int, required=True,
                         help="this authority's next record number, starting at 0")
    al_sign.add_argument("--network", type=int, default=1)
    al_sign.add_argument("--timestamp", type=int, default=None, help="Unix seconds (default: now)")
    al_sign.add_argument("--out", required=True, help="output path of the signed record (JSON)")
    al_sign.add_argument("--insecure-unencrypted", action="store_true",
                         help="accept an unencrypted key file (test keys only)")
    al_show = allowance_sub.add_parser("show", help="read a signed record, offline")
    al_show.add_argument("--record", required=True)
    al_redeem = allowance_sub.add_parser("redeem", help="credit a record to a wallet through the witnesses")
    al_redeem.add_argument("--wallet", required=True, help="the recipient's wallet")
    al_redeem.add_argument("--record", required=True)
    al_redeem.add_argument("--witness", action="append", required=True,
                           help="a witness public key of the web (repeatable)")
    al_redeem.add_argument("--witness-quorum", type=int, default=None)
    al_redeem.add_argument("--witness-peer", action="append", required=True,
                           help="HOST:PORT or peer URI of a witness daemon (repeatable)")
    al_redeem.add_argument("--allowance-authority", action="append", default=None,
                           help="a trusted did:key (default: PULSE_ALLOWANCE_AUTHORITIES, "
                                "else VANK_TRUSTED_AUTHORITIES)")

    c = sub.add_parser("compile", help="compile an OriginTrail asset to signed edge bytecode")
    c.add_argument("--asset", required=True, help="path to the OriginTrail asset JSON")
    c.add_argument("--key", required=True, help="originator private key (hex or wallet/hex file)")
    c.add_argument("--out", required=True, help="output path for the bytecode bundle")

    v = sub.add_parser("verify-bundle", help="verify a signed bytecode bundle offline")
    v.add_argument("--bundle", required=True)
    v.add_argument("--sig", required=True, help="originator signature hex")
    v.add_argument("--originator", required=True, help="originator public-key hex")

    el = sub.add_parser("edge-load", help="load + verify a bundle on the edge, show its relations")
    el.add_argument("--bundle", required=True)
    el.add_argument("--originator", help="originator public-key hex (omit to load unverified)")
    el.add_argument("--sig", help="originator signature hex (omit to load unverified)")

    lens = sub.add_parser("lens", help="LLM digest over Knitweb fabric state")
    lens_sub = lens.add_subparsers(dest="lens_cmd", required=True)
    lens_digest = lens_sub.add_parser("digest", help="render a digest from a bundle, web, or pulse snapshot")
    lens_digest.add_argument("--bundle", help="path to a signed bytecode bundle")
    lens_digest.add_argument("--web", help="path to a Web snapshot JSON")
    lens_digest.add_argument("--pulse", help="path to a Pulse snapshot JSON")
    lens_digest.add_argument("--max-atoms", type=int, default=64, help="context window cap")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "identity":
        if args.identity_cmd == "create":
            record = cmd_identity_create(
                args.out, genesis=args.genesis, network=args.network, force=args.force
            )
            _print_record(record, args.json)
    elif args.cmd == "page":
        if args.page_cmd == "publish":
            if bool(args.body) == bool(args.file):
                raise SystemExit("page publish requires exactly one of --body or --file")
            if args.file:
                with open(args.file, encoding="utf-8") as fh:
                    body = fh.read()
            else:
                body = args.body
            record = cmd_page_publish(
                title=args.title,
                body=body,
                identity_path=args.identity,
                out_dir=args.out,
            )
            _print_record(record, args.json)
    elif args.cmd == "peer":
        if args.peer_cmd == "status":
            _print_record(cmd_peer_status(args.peer), args.json)
    elif args.cmd == "host":
        if args.host_cmd == "status":
            record = cmd_host_status(
                identity_path=args.identity,
                listen=args.listen,
                pages_dir=args.pages,
            )
            _print_record(record, args.json)
    elif args.cmd == "wallet":
        node = cmd_wallet_new(args.out, genesis=args.genesis, network=args.network)
        print(f"created wallet {node.address}\n  public key: {node.pub}\n  saved to: {args.out}")
    elif args.cmd == "address":
        addr, pub = cmd_address(args.wallet)
        print(f"{addr}\n{pub}")
    elif args.cmd == "balance":
        pending = store.load_node(args.wallet).pending_balance(args.symbol)
        confirmed = cmd_balance(args.wallet, args.symbol)
        print(f"{confirmed} (+{pending} pending confirmation)" if pending else confirmed)
    elif args.cmd == "node":
        try:
            config = NodeConfig.from_env(
                witnesses=tuple(args.witness) if args.witness else None,
                witness_quorum=args.witness_quorum,
                witness_peers=tuple(args.witness_peer) if args.witness_peer else None,
                attestations_required=args.attestations_required,
                mint_unit_price=args.mint_unit_price,
                delegation=args.delegation,
                attester_fee_bps=args.attester_fee_bps,
                attester_committee=args.attester_committee,
                personhood_scope=args.personhood_scope,
                personhood_verifiers=(tuple(args.personhood_verifier)
                                      if args.personhood_verifier else None),
                anchor=args.anchor,
                relays=tuple(args.relay) if args.relay else None,
                bootstrap=args.bootstrap,
                bootstrap_publisher=args.bootstrap_publisher,
                region=args.region,
                activation=tuple(args.activation) if args.activation else None,
                released_ms=args.released_ms,
                checkpoints=args.checkpoints,
                epoch_ms=args.epoch_ms,
                checkpoint_genesis_ms=args.checkpoint_genesis_ms,
                checkpoint_peers=tuple(args.checkpoint_peer) if args.checkpoint_peer else None,
                bootstrap_peers_file=args.bootstrap_peers,
                coop=args.coop,
                coop_replication=args.coop_replication,
                coop_quorum=args.coop_quorum,
                coop_spot_bps=args.coop_spot_bps,
                attester_bond=args.attester_bond,
                lock_bond=args.lock_bond,
                bond_epochs=args.bond_epochs,
                dynamic_bond_epoch=args.dynamic_bond_epoch,
                bond_params=tuple(args.bond_param) if args.bond_param else None,
                snapshot_every=args.snapshot_every,
                fast_sync=args.fast_sync,
                allowance_cap=args.allowance_cap,
                allowance_sunset_epoch=args.allowance_sunset_epoch,
                allowance_authorities=(tuple(args.allowance_authority)
                                       if args.allowance_authority else None),
            )
            asyncio.run(run_node(args.wallet, _parse_addr(args.listen), config=config))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"node: {exc}") from None
    elif args.cmd == "pay":
        knit_id = asyncio.run(
            cmd_pay(args.wallet, _parse_addr(args.peer), args.to, args.amount, args.symbol)
        )
        print(f"paid; knit {knit_id}")
    elif args.cmd == "allowance":
        try:
            if args.allowance_cmd == "sign":
                info = cmd_allowance_sign(
                    args.key, args.to, args.amount, args.nonce, args.out, network=args.network,
                    timestamp=args.timestamp, insecure_unencrypted=args.insecure_unencrypted)
                print(f"signed allowance {info['cid']} nonce {info['nonce']} by "
                      f"{info['authority']}\n  saved to: {info['out']}")
            elif args.allowance_cmd == "show":
                print(json.dumps(cmd_allowance_show(args.record), indent=1, sort_keys=True))
            else:
                authorities = parse_authorities(
                    tuple(args.allowance_authority) if args.allowance_authority
                    else authorities_from_env())
                credited = asyncio.run(cmd_allowance_redeem(
                    args.wallet, args.record, tuple(args.witness), args.witness_quorum,
                    tuple(args.witness_peer), authorities))
                print("credited" if credited else "already credited")
        except (OSError, ValueError) as exc:
            raise SystemExit(f"allowance: {exc}") from None
    elif args.cmd == "compile":
        asset_cid, sig = cmd_compile(args.asset, _read_key(args.key), args.out)
        print(f"compiled asset {asset_cid}\n  bundle: {args.out}\n  signature: {args.out}.sig")
    elif args.cmd == "verify-bundle":
        ok = cmd_verify_bundle(args.bundle, args.sig, args.originator)
        print("valid" if ok else "INVALID")
        return 0 if ok else 1
    elif args.cmd == "edge-load":
        info = cmd_edge_load(args.bundle, args.originator, args.sig)
        tag = "verified" if info["verified"] else "UNVERIFIED"
        print(f"loaded {info['asset_cid']} from {info['originator']} [{tag}], "
              f"{info['relations']} relations")
        print(json.dumps(info["features"], indent=2, sort_keys=True))
    elif args.cmd == "lens":
        if args.lens_cmd == "digest":
            print(cmd_lens_digest(
                bundle_path=args.bundle,
                web_path=args.web,
                pulse_path=args.pulse,
                max_atoms=args.max_atoms,
            ))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
