"""End-to-end wiring for the split-verified ("distill") PoUW job path (#485).

``pouw/job.py`` already ships a complete, tested ``DISTILL_JOB_CLASS`` /
``DistillManifest`` / ``split_settles()`` (#115, IL-105), and the two signal
producers it is designed to compose are themselves real and already tested in
isolation: IL-106 (``pouw.verify.verify_distill``) and IL-107
(``pouw.dispute.RelevanceChallengeWindow``). What #485 closes is the gap between
them: there was no dispatch path that let a ``DistillManifest``-shaped job
actually flow through ``pouw.scheduler``/``pouw.marketplace`` and settle via
``split_settles()``.

These tests exercise the NEW additive surface end-to-end — submit through the
marketplace, dispatched by the scheduler, settled (or correctly withheld) via
the real IL-106/IL-107 producers — not just the already-covered unit pieces.
The pre-existing uniform path (``ComputeJob`` / ``run_job``) is untouched; see
``test_marketplace.py`` for its own coverage.
"""

from __future__ import annotations

import pytest

from knitweb.fabric.items import web_state_root
from knitweb.fabric.web import Web
from knitweb.interpret.distill import gate_relations
from knitweb.interpret.retrieve import retrieve
from knitweb.ledger.node import AccountNode
from knitweb.pouw.dispute import DEFAULT_RELEVANCE_WINDOW
from knitweb.pouw.job import DISTILL_JOB_CLASS, VERIFICATION_SPLIT, DistillManifest
from knitweb.pouw.marketplace import DistillJob, Marketplace, SpiderAd
from knitweb.pouw.quorum import Verdict
from knitweb.pouw.scheduler import dispatch_verification
from knitweb.synaptic.bytecode import Relation
from knitweb.token.mint import NATIVE

GENESIS = 1000
SUBMIT_BEAT = 100
PRICE = 7


def _web_with_two_nodes() -> Web:
    web = Web()
    a = web.weave({"kind": "knowledge", "title": "Alpha", "scope": "public"})
    b = web.weave({"kind": "knowledge", "title": "Beta", "scope": "public"})
    web.link(a, b, "supports", weight=1)
    return web


def _setup():
    mkt = Marketplace(relevance_window=DEFAULT_RELEVANCE_WINDOW)
    spider = AccountNode()
    ad = SpiderAd(spider=spider.address, gpus=1, ram_mib=256, price_per_block=PRICE)
    mkt.advertise(ad, [])
    client = AccountNode(genesis_balances={NATIVE: GENESIS})
    return mkt, ad, client, spider


# --- dispatch: the scheduler routes a distill job class to the split policy ---


@pytest.mark.property
def test_distill_job_class_dispatches_to_split_policy():
    assert dispatch_verification(DISTILL_JOB_CLASS.name) == VERIFICATION_SPLIT


# --- end to end: submit -> dispatch -> IL-106 -> (withheld) -> IL-107 -> settle ---


@pytest.mark.property
def test_honest_distill_job_is_withheld_until_window_closes_then_settles():
    mkt, ad, client, spider = _setup()
    job = DistillJob(job_id="distill-ok", web=_web_with_two_nodes(), query="Alpha", subscription=("public",))

    client_before = client.balance(NATIVE)
    spider_before = spider.balance(NATIVE)

    sub = mkt.submit_distill_job(job, ad, client, spider, submit_beat=SUBMIT_BEAT)
    # IL-106 is immediate: an honest bundle re-executes clean.
    assert sub.deterministic_ok is True
    assert sub.candidate_mismatch is False and sub.gate_failure is False

    # Too early: the IL-107 challenge window has not closed yet -> withheld.
    early = mkt.settle_distill_job(job.job_id, SUBMIT_BEAT + 1)
    assert early.deterministic_ok is True
    assert early.window_closed is False
    assert early.settles is False and early.settled is False
    assert client.balance(NATIVE) == client_before
    assert spider.balance(NATIVE) == spider_before

    # Window closed, nobody challenged -> both IL-106 and IL-107 clear -> settles.
    close_beat = SUBMIT_BEAT + mkt.relevance.window_beats
    late = mkt.settle_distill_job(job.job_id, close_beat)
    assert late.window_closed is True
    assert late.dispute_upheld is False
    assert late.settles is True and late.settled is True
    assert client.balance(NATIVE) == client_before - job.escrow(ad)
    assert spider.balance(NATIVE) == spider_before + job.escrow(ad)

    # Can't settle the same job twice.
    with pytest.raises(ValueError):
        mkt.settle_distill_job(job.job_id, close_beat + 1)


@pytest.mark.property
def test_tampered_distill_job_fails_il106_and_is_withheld_forever():
    """A fabricated relation (CID absent from the candidate set) is caught by the
    real IL-106 re-execution check — withheld even once the challenge window closes
    and nobody files a relevance dispute."""
    mkt, ad, client, spider = _setup()
    job = DistillJob(job_id="distill-tampered", web=_web_with_two_nodes(), query="Alpha", subscription=("public",))

    client_before = client.balance(NATIVE)
    spider_before = spider.balance(NATIVE)

    sub = mkt.submit_distill_job(job, ad, client, spider, submit_beat=SUBMIT_BEAT, tamper=True)
    assert sub.deterministic_ok is False
    assert sub.candidate_mismatch is True

    close_beat = SUBMIT_BEAT + mkt.relevance.window_beats
    result = mkt.settle_distill_job(job.job_id, close_beat)
    assert result.deterministic_ok is False
    assert result.window_closed is True       # window closing alone can't rescue it
    assert result.settles is False and result.settled is False
    assert client.balance(NATIVE) == client_before
    assert spider.balance(NATIVE) == spider_before


@pytest.mark.property
def test_upheld_relevance_challenge_withholds_even_with_clean_il106():
    """IL-107: a relevance challenge that resolves 'upheld' withholds settlement even
    though the deterministic (IL-106) re-check passed and the window has closed."""
    mkt, ad, client, spider = _setup()
    job = DistillJob(job_id="distill-disputed", web=_web_with_two_nodes(), query="Alpha", subscription=("public",))

    client_before = client.balance(NATIVE)
    spider_before = spider.balance(NATIVE)

    sub = mkt.submit_distill_job(job, ad, client, spider, submit_beat=SUBMIT_BEAT)
    assert sub.deterministic_ok is True

    # Opened one beat AFTER submission: the challenge's own window closes one beat
    # LATER than the job's own clock would (submit_beat + window_beats) — exactly the
    # case that must not crash settle_distill_job.
    challenger = AccountNode()
    mkt.open_relevance_challenge(job.job_id, challenger.address, 5, SUBMIT_BEAT + 1)

    job_close_beat = SUBMIT_BEAT + mkt.relevance.window_beats
    challenge_close_beat = (SUBMIT_BEAT + 1) + mkt.relevance.window_beats

    # The job's own clock has elapsed, but the challenge (filed one beat later) has
    # its own window still open -> must be withheld, not crash and not pay out.
    pending = mkt.settle_distill_job(job.job_id, job_close_beat)
    assert pending.window_closed is False
    assert pending.settles is False and pending.settled is False
    assert client.balance(NATIVE) == client_before
    assert spider.balance(NATIVE) == spider_before

    # A committee quorum votes MISMATCH on relevance -> the challenge is upheld
    # (pouw.quorum.default_threshold(3) == 3: a unanimous mismatch is required here).
    verdicts = [Verdict.MISMATCH, Verdict.MISMATCH, Verdict.MISMATCH]
    result = mkt.settle_distill_job(job.job_id, challenge_close_beat, verdicts=verdicts)

    assert result.deterministic_ok is True
    assert result.window_closed is True
    assert result.dispute_upheld is True
    assert result.settles is False and result.settled is False
    assert client.balance(NATIVE) == client_before
    assert spider.balance(NATIVE) == spider_before
    # The spider's quality reputation is actually penalised (real IL-107 producer).
    assert mkt.quality_rep.score(spider.address) < 100


@pytest.mark.property
def test_overturned_relevance_challenge_still_settles():
    """A challenge that resolves 'overturned' (no MISMATCH majority) does not block
    settlement once the window is closed and IL-106 is clean."""
    mkt, ad, client, spider = _setup()
    job = DistillJob(job_id="distill-vindicated", web=_web_with_two_nodes(), query="Alpha", subscription=("public",))

    sub = mkt.submit_distill_job(job, ad, client, spider, submit_beat=SUBMIT_BEAT)
    assert sub.deterministic_ok is True

    challenger = AccountNode()
    mkt.open_relevance_challenge(job.job_id, challenger.address, 5, SUBMIT_BEAT)

    close_beat = SUBMIT_BEAT + mkt.relevance.window_beats
    verdicts = [Verdict.CONFIRM, Verdict.CONFIRM, Verdict.MISMATCH]
    result = mkt.settle_distill_job(job.job_id, close_beat, verdicts=verdicts)

    assert result.dispute_upheld is False
    assert result.settles is True and result.settled is True
    assert mkt.quality_rep.score(spider.address) > 100


@pytest.mark.property
def test_open_relevance_challenge_rejects_outside_window_and_after_settle():
    mkt, ad, client, spider = _setup()
    job = DistillJob(job_id="distill-guard", web=_web_with_two_nodes(), query="Alpha", subscription=("public",))
    mkt.submit_distill_job(job, ad, client, spider, submit_beat=SUBMIT_BEAT)

    challenger = AccountNode()
    # Before the job existed / after its own window: refused.
    with pytest.raises(ValueError):
        mkt.open_relevance_challenge(job.job_id, challenger.address, 5, SUBMIT_BEAT - 1)
    with pytest.raises(ValueError):
        mkt.open_relevance_challenge(
            job.job_id, challenger.address, 5, SUBMIT_BEAT + mkt.relevance.window_beats
        )

    close_beat = SUBMIT_BEAT + mkt.relevance.window_beats
    result = mkt.settle_distill_job(job.job_id, close_beat)
    assert result.settled is True

    with pytest.raises(ValueError):
        mkt.open_relevance_challenge(job.job_id, challenger.address, 5, SUBMIT_BEAT + 1)


# --- the lower-level acceptance seam: marketplace accepts a DistillManifest built ---
# --- entirely outside submit_distill_job (e.g. agents.propose.propose_knit)      ---


@pytest.mark.property
def test_accept_distill_manifest_directly_without_submit_distill_job():
    mkt, ad, client, spider = _setup()
    web = _web_with_two_nodes()
    query = "Alpha"
    subscription = ("public",)

    web_state_cid = web_state_root(web)
    candidates = retrieve(query, subscription, web, web_state_cid=web_state_cid)
    cids = list(candidates.cids)
    relation = Relation(subject=cids[0], predicate=cids[1], obj=cids[0], source_type="Unknown", weight=1)
    gated = gate_relations([relation], candidates, web)
    assert gated, "expected the relation to pass the gate"

    from knitweb.pouw.marketplace import _distill_bundle_commitment

    bundle_commitment = _distill_bundle_commitment(gated)
    manifest = DistillManifest.from_distill(candidates, bundle_cid=bundle_commitment, originator=spider.pub)

    sub = mkt.accept_distill_manifest(
        "external-submission-1",
        manifest,
        gated,
        web,
        candidate_set=candidates,
        original_query=query,
        client=client,
        spider=spider,
        escrow=ad.price_per_block,
        submit_beat=SUBMIT_BEAT,
    )
    assert sub.deterministic_ok is True

    result = mkt.settle_distill_job("external-submission-1", SUBMIT_BEAT + mkt.relevance.window_beats)
    assert result.settled is True


@pytest.mark.property
def test_accept_distill_manifest_rejects_manifest_not_matching_candidate_set():
    """A manifest claiming a query/subscription it was NOT derived from is refused
    (manifest-integrity check), not silently accepted."""
    mkt, ad, client, spider = _setup()
    web = _web_with_two_nodes()
    web_state_cid = web_state_root(web)
    candidates = retrieve("Alpha", ("public",), web, web_state_cid=web_state_cid)
    cids = list(candidates.cids)
    relation = Relation(subject=cids[0], predicate=cids[1], obj=cids[0], source_type="Unknown", weight=1)
    gated = gate_relations([relation], candidates, web)

    from knitweb.pouw.marketplace import _distill_bundle_commitment

    bundle_commitment = _distill_bundle_commitment(gated)
    # Manifest claims a DIFFERENT query than what actually produced `candidates`.
    forged = DistillManifest(
        query="bafy-not-the-real-query-fingerprint",
        subscription=candidates.subscription if hasattr(candidates, "subscription") else (),
        web_state_cid=web_state_cid,
        bundle_cid=bundle_commitment,
        originator=spider.pub,
    )

    with pytest.raises(ValueError):
        mkt.accept_distill_manifest(
            "external-submission-forged",
            forged,
            gated,
            web,
            candidate_set=candidates,
            original_query="Alpha",
            client=client,
            spider=spider,
            escrow=ad.price_per_block,
            submit_beat=SUBMIT_BEAT,
        )
