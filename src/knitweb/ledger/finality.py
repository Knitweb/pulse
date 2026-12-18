"""Finality — a received Knit is provisional until a witness quorum confirms the debit.

A receiver can check a Knit's two signatures, but not that the sender actually holds the
funds, nor that the sender did not sign another Knit with the same nonce. So a Knit that
arrives from a remote sender is credited as **pending**
(:meth:`~knitweb.ledger.node.AccountNode.apply_received`). It becomes spendable only after
:meth:`~knitweb.ledger.node.AccountNode.confirm_received` sees a quorum of **witness
attestations** of the sender's debit.

* A :class:`DebitWitness` keeps its own view of account balances and nonces. It attests a
  debit only if the Knit is validly signed, the nonce is the sender's next nonce, and the
  sender's balance covers the amount. It attests at most **one** Knit per
  ``(from, network, from_nonce)``.
* A :class:`FinalityPolicy` names the trusted witness keys and the quorum. The default quorum is
  the BFT supermajority ``⌊2n/3⌋ + 1`` (:func:`knitweb.pouw.quorum.default_threshold`). Any two
  quorums then share an honest witness, so two conflicting Knits for one nonce cannot both
  reach finality. That holds only inside one set, so a PLS web uses one witness set
  (:meth:`FinalityPolicy.set_id`).
* **Witnessed issuance (#410).** A witness also credits minted PLS in its view, once per
  issuance and once per piece of work (:meth:`DebitWitness.credit_issuance`), and signs an
  ``issuance-credit`` record. The minted reward becomes spendable at the worker only with a
  quorum of those (:func:`count_issuance_confirmations`). The checks that come before the credit
  (the attestations, the owners, the mint rule) live above the ledger
  (:mod:`knitweb.token.issuance`).
* **Bootstrap allowance.** A web with zero supply cannot mint from escrow. A witness also credits a
  capped, authority-signed allowance (:meth:`DebitWitness.credit_bootstrap`), once per
  ``(authority, nonce)`` and never beyond the cap, on its own supply line
  (:attr:`DebitWitness.bootstrap_minted`). The checks that come before the credit (the authority,
  its signature, the sunset epoch) live above the ledger (:mod:`knitweb.token.bootstrap`).

The attestation is a signed ``knit-debit`` record in the same envelope shape as
:class:`knitweb.fabric.attest.Attestation` (``record``, ``author_pub``, ``sig``; author field
``"witness"``), built from L0 primitives only so the ledger layer stays below the fabric. A
transfer between two local nodes needs no witnesses: the receiver sees the sender's debit
Fiber directly (``apply_received(knit, sender=...)``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from ..core import canonical, crypto
from . import blob
from . import knitweb as kw
from .knit import MAINNET, Knit

__all__ = [
    "DEBIT_KIND",
    "DebitAttestation",
    "FinalityError",
    "FinalityPolicy",
    "DebitWitness",
    "debit_record",
    "count_confirmations",
    "ISSUANCE_CREDIT_KIND",
    "issuance_credit_record",
    "count_issuance_confirmations",
]

DEBIT_KIND = "knit-debit"
ISSUANCE_CREDIT_KIND = "issuance-credit"


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class FinalityError(ValueError):
    """A received Knit cannot (yet) be confirmed, or a witness refuses to attest it."""


def debit_record(knit: Knit, witness_address: str) -> dict:
    """The record a witness signs to confirm ``knit``'s debit."""
    return {
        "kind": DEBIT_KIND,
        "knit": knit.id,
        "from": knit.from_pub,
        "network": knit.network,
        "from_nonce": knit.from_nonce,
        "witness": witness_address,
    }


def issuance_credit_record(
    issuance: str, to_pub: str, amount: int, network: int, witness_address: str
) -> dict:
    """The record a witness signs once it credited the minted ``amount`` of ``issuance``."""
    return {
        "kind": ISSUANCE_CREDIT_KIND,
        "issuance": issuance,
        "to": to_pub,
        "amount": amount,
        "network": network,
        "witness": witness_address,
    }


@dataclass(frozen=True)
class DebitAttestation:
    """A witness's signature over a ``knit-debit`` record (fabric ``Attestation`` shape)."""

    record: dict
    author_pub: str
    sig: str

    def verify(self) -> bool:
        """True iff the record's ``witness`` is ``author_pub``'s address and the sig checks."""
        try:
            if self.record.get("witness") != crypto.address(self.author_pub):
                return False
            return crypto.verify(self.author_pub, canonical.encode(self.record), self.sig)
        except (AttributeError, TypeError, ValueError):
            return False


@dataclass(frozen=True)
class FinalityPolicy:
    """Trusted witness public keys and the quorum needed to confirm a received Knit.

    ``quorum=None`` uses the BFT supermajority ``⌊2n/3⌋ + 1`` of the ``n`` witnesses.
    """

    witnesses: frozenset[str]
    quorum: int | None = None

    def __post_init__(self) -> None:
        keys = frozenset(self.witnesses)
        if not keys:
            raise ValueError("a finality policy needs at least one witness")
        if self.quorum is not None:
            if not isinstance(self.quorum, int) or isinstance(self.quorum, bool):
                raise TypeError("quorum must be int")
            if not 1 <= self.quorum <= len(keys):
                raise ValueError(f"quorum must be in 1..{len(keys)}")
        object.__setattr__(self, "witnesses", keys)

    @property
    def required(self) -> int:
        """The configured quorum, else ``⌊2n/3⌋ + 1`` (as ``pouw.quorum.default_threshold``)."""
        if self.quorum is not None:
            return self.quorum
        return (2 * len(self.witnesses)) // 3 + 1

    def set_id(self, network: int) -> str:
        """The CID of this witness set and quorum for the PLS web ``network``.

        Every daemon of one PLS web must use the same set (docs/FINALITY.md): quorum
        intersection, and so the cost of a double spend, holds only inside one set. Daemons
        compare this id; with checkpoints, the genesis checkpoint commits to the same set.
        """
        return canonical.cid({"kind": "witness-set", "network": network,
                              "witnesses": sorted(self.witnesses), "quorum": self.required})


def count_confirmations(knit: Knit, attestations: Iterable, policy: FinalityPolicy) -> int:
    """Number of distinct trusted witnesses whose valid attestation confirms ``knit``.

    Accepts :class:`DebitAttestation` or any object with the same ``record`` / ``author_pub`` /
    ``sig`` fields (such as a fabric ``Attestation``).
    """
    expected = debit_record(knit, "")
    confirmed: set[str] = set()
    for att in attestations:
        pub = getattr(att, "author_pub", None)
        record = getattr(att, "record", None)
        if not isinstance(pub, str) or pub not in policy.witnesses or not isinstance(record, dict):
            continue  # malformed or untrusted entries are skipped, never fatal
        if any(record.get(k) != v for k, v in expected.items() if k != "witness"):
            continue
        if DebitAttestation(record, pub, getattr(att, "sig", None)).verify():
            confirmed.add(pub)
    return len(confirmed)


def count_issuance_confirmations(
    issuance: str, to_pub: str, amount: int, network: int, attestations: Iterable,
    policy: FinalityPolicy,
) -> int:
    """Number of distinct trusted witnesses whose valid ``issuance-credit`` names this credit."""
    expected = issuance_credit_record(issuance, to_pub, amount, network, "")
    confirmed: set[str] = set()
    for att in attestations:
        pub = getattr(att, "author_pub", None)
        record = getattr(att, "record", None)
        if not isinstance(pub, str) or pub not in policy.witnesses or not isinstance(record, dict):
            continue
        if set(record) != set(expected):
            continue
        if any(record.get(k) != v for k, v in expected.items() if k != "witness"):
            continue
        if DebitAttestation(record, pub, getattr(att, "sig", None)).verify():
            confirmed.add(pub)
    return len(confirmed)


@dataclass
class DebitWitness:
    """A witness: tracks balances and nonces, and attests each sender nonce at most once.

    ``genesis`` seeds known balances ``{pub: {symbol: amount}}``; :meth:`fund` adds others the
    witness accepts. A Knit it attests also credits the receiver in its view, so received funds
    can be spent onward. :meth:`credit_issuance` credits minted PLS, at most once per issuance
    and once per piece of work, and counts it in :attr:`minted`.

    The view must survive a restart before any attestation leaves (:meth:`to_record`,
    :meth:`from_record`): a witness that forgets a sender nonce it attested could attest a
    second Knit for it, which is slashable as a double debit.
    """

    priv: str
    genesis: dict[str, dict[str, int]] | None = None
    network: int = MAINNET
    pub: str = field(init=False)
    address: str = field(init=False)
    # Keys whose PLS is burned on exposure (:mod:`knitweb.ledger.lock`): no debit from them is
    # attested, and what they hold counts as burned, not circulating.
    frozen: set = field(init=False, default_factory=set)
    funded: int = field(init=False, default=0)   # PLS-wei credited by :meth:`fund`

    def __post_init__(self) -> None:
        # The parsed key lives on the witness that holds ``priv``: every attestation is signed
        # with it, and the public key comes from the same derivation.
        self._signer = crypto.Signer(self.priv)
        self.pub = self._signer.public_hex
        self.address = crypto.address(self.pub)
        self._balances: dict[str, dict[str, int]] = {
            owner: blob.normalize(bal) for owner, bal in (self.genesis or {}).items()
        }
        self._nonces: dict[str, int] = {}
        self._attested: dict[tuple, DebitAttestation] = {}
        self._issued: dict[str, DebitAttestation] = {}   # issuance CID -> its credit
        self._issued_work: dict[str, str] = {}           # job digest -> issuance CID
        # issuance CID -> what a peer that missed the credit needs to check it (#447): the
        # issuance record and the settlement Knit, as the caller passed them.
        self._sources: dict[str, dict] = {}
        self.minted = 0                                  # PLS-wei credited by issuance
        # Bootstrap allowance (token.bootstrap): the credit signed for each record CID, the next
        # nonce accepted per authority, and the PLS-wei credited so far (its own supply line).
        self._bootstrapped: dict[str, DebitAttestation] = {}
        self._bootstrap_next: dict[str, int] = {}
        self.bootstrap_minted = 0

    def fund(self, pub: str, symbol: str, amount: int) -> None:
        """Credit ``pub`` in this witness's view (an allocation it accepts from elsewhere)."""
        self._balances[pub] = blob.credit(self._balances.get(pub, {}), symbol, amount)
        self.funded += amount

    def balance(self, pub: str, symbol: str = "PLS") -> int:
        return blob.balance_of(self._balances.get(pub, {}), symbol)

    def credit_issuance(
        self,
        issuance: str,
        job_digest: str,
        to_pub: str,
        amount: int,
        settlement: Knit | None = None,
        symbol: str = "PLS",
        source: dict | None = None,
    ) -> DebitAttestation:
        """Credit minted PLS to ``to_pub`` in this view and sign the ``issuance-credit``.

        Call it only for an issuance whose release was checked (``token.issuance.verify_claim``).
        ``settlement`` is the consumer's escrow Knit to ``to_pub``: it is attested as a debit
        first (:meth:`attest_debit`), and if this view cannot attest it, nothing is credited,
        because an escrow nobody can confirm proves no demand. Crediting the same issuance
        again returns the same attestation. A second issuance for a ``job_digest`` already
        credited is refused: one piece of work mints once across the PLS web, also when a
        worker replays it at several of its nodes. ``source`` (a canonical map) is kept with
        the credit, so this witness can serve it to a peer that missed it (:meth:`issued`).
        """
        previous = self._issued.get(issuance)
        if previous is not None:
            if previous.record["to"] != to_pub or previous.record["amount"] != amount:
                raise FinalityError("this issuance was credited with other terms")
            return previous
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            raise FinalityError("an issuance credit must be a positive int")
        if not isinstance(job_digest, str) or not job_digest:
            raise FinalityError("an issuance credit needs the job digest")
        if job_digest in self._issued_work:
            raise FinalityError("this work was already issued")
        if settlement is not None:
            if settlement.to_pub != to_pub:
                raise FinalityError("the settlement does not pay the issuance's worker")
            self.attest_debit(settlement)   # raises: then nothing is credited
        self.fund(to_pub, symbol, amount)
        self.minted += amount
        record = issuance_credit_record(issuance, to_pub, amount, self.network, self.address)
        att = DebitAttestation(record, self.pub, crypto.sign(self._signer, canonical.encode(record)))
        self._issued[issuance] = att
        self._issued_work[job_digest] = issuance
        if source is not None:
            self._sources[issuance] = source
        return att

    def credit_bootstrap(
        self,
        record_cid: str,
        authority: str,
        nonce: int,
        to_pub: str,
        amount: int,
        cap: int,
        symbol: str = "PLS",
    ) -> DebitAttestation:
        """Credit a bootstrap allowance to ``to_pub`` and sign the ``issuance-credit``.

        Call it only for a record whose authority and signature were checked
        (``token.bootstrap.verify_allowance``). The view takes each authority's records in order:
        ``nonce`` must be the authority's next one, so every witness that saw the same records
        holds the same prefix and applies the cap to the same running total. The credit is
        refused when ``bootstrap_minted + amount`` would pass ``cap``, and when ``to_pub`` is a
        frozen key. Crediting the same record again returns the same attestation. The credit is
        new supply, counted in :attr:`bootstrap_minted` and not in :attr:`minted`.
        """
        previous = self._bootstrapped.get(record_cid)
        if previous is not None:
            if previous.record["to"] != to_pub or previous.record["amount"] != amount:
                raise FinalityError("this allowance was credited with other terms")
            return previous
        if not _is_int(amount) or amount <= 0 or not _is_int(cap) or cap <= 0:
            raise FinalityError("an allowance and its cap must be positive ints")
        if not _is_int(nonce) or nonce < 0:
            raise FinalityError("an allowance nonce is a non-negative int")
        if to_pub in self.frozen:
            raise FinalityError("the recipient's key is exposed: its PLS is burned")
        expected = self._bootstrap_next.get(authority, 0)
        if nonce < expected:
            raise FinalityError("this authority nonce was already used")
        if nonce > expected:
            raise FinalityError(f"an earlier allowance of this authority is missing: "
                                f"next nonce is {expected}")
        if self.bootstrap_minted + amount > cap:
            raise FinalityError("the allowance would pass the cap")
        self.fund(to_pub, symbol, amount)
        self.bootstrap_minted += amount
        self._bootstrap_next[authority] = expected + 1
        record = issuance_credit_record(record_cid, to_pub, amount, self.network, self.address)
        att = DebitAttestation(record, self.pub, crypto.sign(self._signer, canonical.encode(record)))
        self._bootstrapped[record_cid] = att
        return att

    def bootstrap_next(self, authority: str) -> int:
        """The nonce this view takes next from ``authority``."""
        return self._bootstrap_next.get(authority, 0)

    def issued(self, issuance: str) -> "tuple[DebitAttestation, dict | None] | None":
        """This witness's credit for ``issuance`` and the source kept with it, or ``None``."""
        att = self._issued.get(issuance)
        return None if att is None else (att, self._sources.get(issuance))

    def debit_at(self, from_pub: str, network: int, from_nonce: int) -> "DebitAttestation | None":
        """This witness's ``knit-debit`` attestation for one sender nonce, if it signed one."""
        return self._attested.get((from_pub, network, from_nonce))

    def issued_for(self, pub: str, limit: int = 64) -> list[str]:
        """The newest ``limit`` issuance CIDs credited to ``pub`` or settled from it."""
        out: list[str] = []
        for cid in reversed(self._issued):
            settlement = (self._sources.get(cid) or {}).get("settlement")
            payer = settlement.get("from") if isinstance(settlement, dict) else None
            if self._issued[cid].record["to"] == pub or payer == pub:
                out.append(cid)
                if len(out) >= limit:
                    break
        return out

    def to_record(self) -> dict:
        """This view as a canonical record (no private key): balances, nonces, signed slots."""
        work_of = {cid: digest for digest, cid in self._issued_work.items()}
        return {
            "kind": "debit-witness",
            "pub": self.pub,
            "network": self.network,
            "balances": [[pub, blob.normalize(bal)] for pub, bal in sorted(self._balances.items())],
            "nonces": [[pub, n] for pub, n in sorted(self._nonces.items())],
            "debits": [[att.record, att.sig] for _, att in sorted(self._attested.items())],
            "issued": [[cid, work_of[cid], att.record, att.sig,
                        *([self._sources[cid]] if cid in self._sources else [])]
                       for cid, att in self._issued.items()],   # credit order
            "minted": self.minted,
            "genesis": [[pub, blob.normalize(bal)] for pub, bal in sorted((self.genesis or {}).items())],
            "funded": self.funded,
            "frozen": sorted(self.frozen),
            **self._adopted_work(),
            **self._bootstrap_record(),
        }

    def _bootstrap_record(self) -> dict:
        """The bootstrap allowance state, or nothing: the key is absent until a first allowance,
        so a view of a web without one keeps its record bytes."""
        if not self.bootstrap_minted and not self._bootstrap_next:
            return {}
        return {"bootstrap": {
            "minted": self.bootstrap_minted,
            "next": [[a, n] for a, n in sorted(self._bootstrap_next.items())],
            "credits": [[cid, att.record, att.sig] for cid, att in self._bootstrapped.items()],
        }}

    def _adopted_work(self) -> dict:
        """Issued work digests this view holds without a credit of its own (fast sync, #460).

        A witness that adopted a snapshot knows which work was issued, but did not sign those
        credits, so they are not in ``issued``. The key is absent when there are none, so a
        view that never adopted a snapshot keeps its record bytes.
        """
        own = {att_cid for att_cid in self._issued}
        extra = [[digest, cid] for digest, cid in sorted(self._issued_work.items())
                 if cid not in own]
        return {"issued_work": extra} if extra else {}

    @classmethod
    def from_record(cls, priv: str, record: dict) -> "DebitWitness":
        """Restore a view saved with :meth:`to_record`. Raises ``ValueError`` when it does not
        belong to ``priv`` or a signed entry does not verify."""
        if not isinstance(record, dict) or record.get("kind") != "debit-witness":
            raise ValueError("not a debit witness record")
        genesis = {pub: blob.normalize(bal) for pub, bal in record.get("genesis") or []}
        witness = cls(priv, genesis=genesis or None, network=record.get("network", MAINNET))
        if record.get("pub") != witness.pub:
            raise ValueError("the witness record belongs to another key")
        witness._balances = {}
        for pub, bal in record.get("balances") or []:
            witness._balances[pub] = blob.normalize(bal)
        for pub, nonce in record.get("nonces") or []:
            if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0:
                raise ValueError("a witness nonce must be a non-negative int")
            witness._nonces[pub] = nonce
        for rec, sig in record.get("debits") or []:
            att = DebitAttestation(rec, witness.pub, sig)
            if rec.get("kind") != DEBIT_KIND or not att.verify():
                raise ValueError("a saved debit attestation does not verify")
            witness._attested[(rec["from"], rec["network"], rec["from_nonce"])] = att
        for cid, digest, rec, sig, *source in record.get("issued") or []:
            att = DebitAttestation(rec, witness.pub, sig)
            if rec.get("kind") != ISSUANCE_CREDIT_KIND or rec.get("issuance") != cid \
                    or not att.verify():
                raise ValueError("a saved issuance credit does not verify")
            witness._issued[cid] = att
            witness._issued_work[digest] = cid
            if source and isinstance(source[0], dict):   # kept since #447
                witness._sources[cid] = source[0]
        minted = record.get("minted", 0)
        if not isinstance(minted, int) or isinstance(minted, bool) or minted < 0:
            raise ValueError("minted must be a non-negative int")
        witness.minted = minted
        boot = record.get("bootstrap") or {}
        if not isinstance(boot, dict):
            raise ValueError("bootstrap must be a map")
        bootstrap_minted = boot.get("minted", 0)
        if not _is_int(bootstrap_minted) or bootstrap_minted < 0:
            raise ValueError("bootstrap minted must be a non-negative int")
        witness.bootstrap_minted = bootstrap_minted
        for authority, nonce in boot.get("next") or []:
            if not isinstance(authority, str) or not _is_int(nonce) or nonce < 0:
                raise ValueError("a bootstrap nonce is a non-negative int per authority")
            witness._bootstrap_next[authority] = nonce
        for cid, rec, sig in boot.get("credits") or []:
            att = DebitAttestation(rec, witness.pub, sig)
            if rec.get("kind") != ISSUANCE_CREDIT_KIND or rec.get("issuance") != cid \
                    or not att.verify():
                raise ValueError("a saved bootstrap credit does not verify")
            witness._bootstrapped[cid] = att
        funded = record.get("funded", minted)   # before #439 only issuance was funded
        if not isinstance(funded, int) or isinstance(funded, bool) \
                or funded < minted + bootstrap_minted:
            raise ValueError("funded must be an int of at least minted and bootstrap minted")
        witness.funded = funded
        frozen = record.get("frozen") or []
        if not all(isinstance(pub, str) for pub in frozen):
            raise ValueError("frozen keys must be strings")
        witness.frozen = set(frozen)
        for entry in record.get("issued_work") or []:   # adopted from a snapshot (#460)
            if not (isinstance(entry, list) and len(entry) == 2
                    and all(isinstance(v, str) and v for v in entry)):
                raise ValueError("an adopted work entry is a [digest, issuance] pair")
            witness._issued_work.setdefault(entry[0], entry[1])
        return witness

    # -- snapshot (fast sync, #460) ---------------------------------------------------------

    def state_items(self) -> list[dict]:
        """The agreed part of this view as snapshot items (``fabric.state_snapshot``).

        Balances, nonces, supply counters, frozen keys and the issued work digests. Left out are
        this witness's own signatures (``debits``, ``issued``): another witness cannot sign for
        this key, and a restored view keeps its own.
        """
        items: list[dict] = []
        for pub in sorted(set(self._balances) | set(self._nonces)):
            balances, nonce = blob.normalize(self._balances.get(pub, {})), self._nonces.get(pub, 0)
            if balances or nonce:
                items.append({"kind": "snap-account", "pub": pub, "balances": balances,
                              "nonce": nonce})
        supply = {"kind": "snap-supply", "minted": self.minted, "funded": self.funded}
        if self.bootstrap_minted:   # absent when zero: the item of a web without one is unchanged
            supply["bootstrap_minted"] = self.bootstrap_minted
        items.append(supply)
        items += [{"kind": "snap-bootstrap", "authority": a, "next": n}
                  for a, n in sorted(self._bootstrap_next.items())]
        items += [{"kind": "snap-frozen", "pub": pub} for pub in sorted(self.frozen)]
        items += [{"kind": "snap-issued", "digest": digest, "issuance": cid}
                  for digest, cid in sorted(self._issued_work.items())]
        return items

    def adopt_items(self, items, *, check_only: bool = False) -> bool:
        """Replace this view by the snapshot ``items``; False (nothing changed) if this view is ahead.

        The view is ahead when it attested a sender nonce, or issued a piece of work, that the
        snapshot does not show. Adopting would then move it backwards, so it keeps its own state
        (the caller still anchors its checkpoints). Its own signed attestations are kept either
        way, so a restored witness never attests a second Knit for a nonce it signed.
        With ``check_only`` it only reports whether the snapshot can be adopted.
        Raises ``ValueError`` for a malformed snapshot; nothing changes then.
        """
        balances: dict[str, dict[str, int]] = {}
        nonces: dict[str, int] = {}
        frozen: set[str] = set()
        work: dict[str, str] = {}
        supply = None
        bootstrap_minted, bootstrap_next = 0, {}
        for item in items:
            kind = item.get("kind") if isinstance(item, dict) else None
            if kind == "snap-account":
                pub, bal, nonce = item.get("pub"), item.get("balances"), item.get("nonce")
                if (not isinstance(pub, str) or not isinstance(bal, dict) or pub in balances
                        or not _is_int(nonce) or nonce < 0):
                    raise ValueError("malformed snapshot account")
                balances[pub] = blob.normalize(bal)
                if nonce:
                    nonces[pub] = nonce
            elif kind == "snap-supply":
                supply = (item.get("minted"), item.get("funded"))
                bootstrap_minted = item.get("bootstrap_minted", 0)
            elif kind == "snap-bootstrap":
                authority, nxt = item.get("authority"), item.get("next")
                if not isinstance(authority, str) or authority in bootstrap_next \
                        or not _is_int(nxt) or nxt < 1:
                    raise ValueError("malformed snapshot bootstrap nonce")
                bootstrap_next[authority] = nxt
            elif kind == "snap-frozen" and isinstance(item.get("pub"), str):
                frozen.add(item["pub"])
            elif kind == "snap-issued":
                digest, cid = item.get("digest"), item.get("issuance")
                if not (isinstance(digest, str) and digest and isinstance(cid, str) and cid) \
                        or digest in work:
                    raise ValueError("malformed snapshot issued work")
                work[digest] = cid
        if supply is None or not all(_is_int(v) and v >= 0 for v in supply) \
                or not _is_int(bootstrap_minted) or bootstrap_minted < 0 \
                or supply[1] < supply[0] + bootstrap_minted:
            raise ValueError("malformed snapshot supply")
        ahead = any(nonces.get(from_pub, 0) <= nonce
                    for (from_pub, _network, nonce) in self._attested) \
            or any(work.get(digest) != cid for digest, cid in self._issued_work.items()) \
            or any(pub not in frozen for pub in self.frozen) \
            or any(bootstrap_next.get(a, 0) < n for a, n in self._bootstrap_next.items())
        if ahead:
            return False
        if check_only:
            return True
        self._balances, self._nonces = balances, nonces
        self.frozen, self.minted, self.funded = frozen, supply[0], supply[1]
        self.bootstrap_minted, self._bootstrap_next = bootstrap_minted, bootstrap_next
        self._issued_work = work
        return True

    def attest_debit(self, knit: Knit) -> DebitAttestation:
        """Check ``knit`` against this witness's view and sign its debit. Raises on refusal.

        Re-attesting the same Knit returns the same attestation; a different Knit for an
        already attested ``(from, network, from_nonce)`` is refused.
        """
        ok, reason = kw.validate_knit(knit, self.network)
        if not ok:
            raise FinalityError(f"invalid knit: {reason}")
        return self.debit(knit.from_pub, knit.network, knit.from_nonce, knit.id, knit.symbol,
                          knit.amount, to_pub=knit.to_pub)

    def debit(
        self,
        from_pub: str,
        network: int,
        from_nonce: int,
        subject: str,
        symbol: str,
        amount: int,
        *,
        to_pub: str | None = None,
    ) -> DebitAttestation:
        """Debit one sender nonce in this view and sign the ``knit-debit`` record for ``subject``.

        ``subject`` is the CID of what consumes the nonce: a Knit (credited to ``to_pub``) or a
        lock (``to_pub=None``: the amount leaves the balances, :mod:`knitweb.ledger.lock`). One
        record shape for both, so a Knit and a lock signed for the same nonce are a double debit.
        The caller checks the signatures. Re-attesting the same subject returns the same
        attestation; another subject for an attested nonce, a nonce that is not the sender's
        next one, a frozen sender or a balance that does not cover the amount is refused.
        """
        if from_pub in self.frozen:
            raise FinalityError("the sender's key is exposed: its PLS is burned")
        slot = (from_pub, network, from_nonce)
        previous = self._attested.get(slot)
        if previous is not None:
            if previous.record["knit"] == subject:
                return previous
            raise FinalityError("another knit was already attested for this sender nonce")
        if from_nonce != self._nonces.get(from_pub, 0):
            raise FinalityError("knit nonce is not the sender's next nonce")
        try:
            sender_after = blob.debit(self._balances.get(from_pub, {}), symbol, amount)
        except ValueError as exc:
            raise FinalityError(str(exc)) from None
        self._balances[from_pub] = sender_after
        if to_pub is not None:
            self._balances[to_pub] = blob.credit(self._balances.get(to_pub, {}), symbol, amount)
        self._nonces[from_pub] = from_nonce + 1
        record = {"kind": DEBIT_KIND, "knit": subject, "from": from_pub, "network": network,
                  "from_nonce": from_nonce, "witness": self.address}
        att = DebitAttestation(record, self.pub, crypto.sign(self._signer, canonical.encode(record)))
        self._attested[slot] = att
        return att

    def unlock(self, pub: str, symbol: str, amount: int) -> None:
        """Credit PLS that leaves a lock back to its owner (:mod:`knitweb.ledger.lock`).

        Unlike :meth:`fund` this is not new supply: the amount was debited by the lock.
        """
        self._balances[pub] = blob.credit(self._balances.get(pub, {}), symbol, amount)

    def total(self, symbol: str = "PLS", *, frozen: bool | None = None) -> int:
        """Sum of the balances in this view: all, or only of frozen (``True``) or other keys."""
        return sum(blob.balance_of(bal, symbol) for pub, bal in self._balances.items()
                   if frozen is None or (pub in self.frozen) == frozen)
