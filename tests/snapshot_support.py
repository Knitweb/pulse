"""Shared fixtures of the snapshot tests: keys, a finalising witness set and a witness daemon's state."""
from __future__ import annotations

import copy
import hashlib

from knitweb.core import canonical, crypto
from knitweb.fabric.checkpoint import Checkpoint, CheckpointWitness, FinalityGadget
from knitweb.ledger.finality import DebitWitness, FinalityError
from knitweb.ledger.lock import ATTESTER_BOND, Lock, LockBook, exposure_record
from knitweb.p2p.checkpoint_duty import epoch_state, genesis_checkpoint

NET = 1
N = 4


def _priv(tag: str) -> str:
    return hashlib.sha256(f"state-snapshot-test:{tag}".encode()).hexdigest()


ACCOUNTS = [_priv(f"acct{i}") for i in range(4)]
PUBS = [crypto.public_from_private(p) for p in ACCOUNTS]
WPRIVS = [_priv(f"w{i}") for i in range(N)]
WKEYS = sorted(crypto.public_from_private(p) for p in WPRIVS)
GENESIS = {pub: {"PLS": 1_000} for pub in PUBS}




def _gadget() -> FinalityGadget:
    return FinalityGadget(genesis_checkpoint(NET, WKEYS, None, 0, 100), WKEYS, network=NET)


def _finalise(gadget: FinalityGadget, epochs: int, states=None) -> list[Checkpoint]:
    """Every witness votes each epoch; ``states[e]`` replaces the marker state of epoch e."""
    witnesses = [CheckpointWitness(p, network=NET) for p in WPRIVS]
    chain = [gadget.genesis]
    for epoch in range(1, epochs + 1):
        source = gadget.last_justified
        state = (states or {}).get(epoch) or epoch_state(NET, epoch)
        target = gadget.propose(source, state)
        gadget.add_checkpoint(target)
        for w in witnesses:
            gadget.add_vote(w.vote(source, target))
        chain.append(target)
    return chain




_LOCKS: dict[tuple, Lock] = {}


def _signed_lock(owner: int, amount: int, until: int, nonce: int) -> Lock:
    key = (owner, amount, until, nonce)
    if key not in _LOCKS:
        rec = Lock(PUBS[owner], amount, ATTESTER_BOND, until, nonce, 7, NET)
        _LOCKS[key] = Lock(**{**rec.__dict__, "sig": crypto.sign(
            ACCOUNTS[owner], canonical.encode(rec.to_record()))})
    return _LOCKS[key]


class _Node:
    """A witness daemon's state: its view and lock book, driven by simple operations."""

    def __init__(self, priv: str) -> None:
        self.witness = DebitWitness(priv, genesis=copy.deepcopy(GENESIS), network=NET)
        self.book = LockBook(self.witness)
        self.locks: list[Lock] = []

    def apply(self, op) -> None:
        name, *args = op
        w, book = self.witness, self.book
        try:
            if name == "fund":
                w.fund(PUBS[args[0]], "PLS", args[1])
            elif name == "debit":
                src, dst, amount = args
                nonce = w._nonces.get(PUBS[src], 0)
                w.debit(PUBS[src], NET, nonce, f"subject-{src}-{nonce}", "PLS", amount,
                        to_pub=PUBS[dst])
            elif name == "issue":
                dst, amount, n = args
                w.credit_issuance(f"iss{n}", f"digest{n}", PUBS[dst], amount)
            elif name == "lock":
                owner, amount, until = args
                nonce = w._nonces.get(PUBS[owner], 0)
                lock = _signed_lock(owner, amount, until, nonce)   # one signature, every node
                book.lock(lock)
                self.locks.append(lock)
            elif name == "release":
                if self.locks:
                    book.release(self.locks[args[0] % len(self.locks)].cid, finalised_epoch=99)
            elif name == "expose":
                book.expose(exposure_record(ACCOUNTS[args[0]]))
        except FinalityError:
            pass   # a refused operation is refused the same way at every node
