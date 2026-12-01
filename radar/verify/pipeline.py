"""End-to-end target verification pipeline coordinating Stages 1-4 + Pivots."""

from __future__ import annotations

import asyncio
import logging
import weakref
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.collectors.pivots import extract_pivots_from_fetch
from radar.config import get_settings
from radar.core.budget import BudgetExceededError
from radar.core.safety import HostRateLimiter
from radar.db.jobs import enqueue_job
from radar.db.models import Classification, Fetch, Sighting, Target, utcnow
from radar.verify.browser import (
    browser_fetch_profile,
    detect_cloaking,
    is_safety_blocked,
    quick_http_probe,
)
from radar.verify.classifier import (
    ClassifierProvider,
    FirstPassUnavailable,
    needs_first_pass_llm,
    run_classification,
)
from radar.verify.decision import apply_decision_table
from radar.verify.rules import evaluate_rules

logger = logging.getLogger("radar.pipeline")

# One limiter per event loop: asyncio primitives are bound to the loop that first uses them.
_limiters: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, HostRateLimiter] = (
    weakref.WeakKeyDictionary()
)

# Statuses a person (or an earlier run) has already settled; liveness checks must not reopen them.
SETTLED_STATUSES = ("auto_valid", "manual_valid", "manual_rejected", "auto_rejected")


class HostDailyCapReached(Exception):
    """The host hit its daily load cap (§6.1); the job is re-queued for tomorrow."""


def get_host_rate_limiter() -> HostRateLimiter:
    loop = asyncio.get_running_loop()
    limiter = _limiters.get(loop)
    if limiter is None:
        s = get_settings()
        limiter = HostRateLimiter(
            min_interval_s=s.host_min_interval_s,
            max_daily_loads=s.host_max_daily_loads,
            max_concurrent=s.global_max_concurrent_loads,
        )
        _limiters[loop] = limiter
    return limiter


def _collect_snippet_text(session: Session, target: Target) -> str:
    sightings = (
        session.execute(select(Sighting).where(Sighting.target_id == target.id)).scalars().all()
    )
    parts = []
    for s in sightings:
        ctx = s.context or {}
        if ctx.get("title"):
            parts.append(str(ctx["title"]))
        if ctx.get("snippet"):
            parts.append(str(ctx["snippet"]))
    return " | ".join(parts[:5])


def _mark_safety_stop(session: Session, target: Target, fetch: Fetch) -> Target:
    """A redirect or navigation tried to reach a forbidden URL: stop fetching this target (§6.1)."""
    target.do_not_fetch = True
    target.do_not_submit = True
    target.do_not_submit_reason = (fetch.error or "safety gate")[:500]
    rule_res = evaluate_rules(session, target, fetch, persist=False)
    apply_decision_table(session, target, rule_res, fetch=fetch, allow_pooling=False)
    return target


async def verify_target(
    session: Session,
    target: Target,
    *,
    use_browser: bool = True,
    run_llm: bool = True,
    defer_llm: bool = False,
    llm_provider: ClassifierProvider | None = None,
) -> Target:
    """
    Run Stage 2a (quick probe) -> Stage 2b (lazy Playwright profiles) ->
    Stage 3 (rules) -> Stage 4 (first pass if needed) -> Decision table -> Pivots.

    With `defer_llm=True` (the verifier container, which holds no API keys), a target that
    needs the LLM gets a `classify` job for the classifier container instead, and the
    decision table runs there.
    """
    if target.do_not_fetch:
        return target

    limiter = get_host_rate_limiter()
    if not await limiter.acquire(target.host):
        raise HostDailyCapReached(target.host)
    try:
        return await _verify_target_locked(
            session,
            target,
            limiter=limiter,
            use_browser=use_browser,
            run_llm=run_llm,
            defer_llm=defer_llm,
            llm_provider=llm_provider,
        )
    finally:
        limiter.release()


async def _verify_target_locked(
    session: Session,
    target: Target,
    *,
    limiter: HostRateLimiter,
    use_browser: bool,
    run_llm: bool,
    defer_llm: bool,
    llm_provider: ClassifierProvider | None,
) -> Target:
    snippet_text = _collect_snippet_text(session, target)

    # Stage 2a: quick httpx probe first to filter dead/parked targets cheaply
    probe = await quick_http_probe(session, target)
    limiter.record_loads(target.host)
    fetches: list[Fetch] = [probe]
    if is_safety_blocked(probe):
        return _mark_safety_stop(session, target, probe)

    if use_browser and not probe.error and not probe.is_parked:
        mob = await browser_fetch_profile(session, target, "mobile_direct")
        limiter.record_loads(target.host)
        if is_safety_blocked(mob):
            return _mark_safety_stop(session, target, mob)
        if not mob.error:
            fetches.append(mob)

        primary = mob if not mob.error else probe
        prelim_rules = evaluate_rules(session, target, primary, persist=False)

        # Lazy profile policy (§2 & §6.3)
        need_desktop = (
            target.target_type == "compromised_path"
            or prelim_rules.top_category in ("phishing", "investment_fraud", "compromised_site")
            or prelim_rules.band == "uncertain"
            or (prelim_rules.band == "weak" and bool(snippet_text))
        )
        need_google_ref = target.target_type == "compromised_path" or (
            prelim_rules.band == "weak" and bool(snippet_text)
        )
        extra = [p for p, need in (("desktop_direct", need_desktop), ("mobile_google", need_google_ref)) if need]
        if not limiter.can_fetch_today(target.host, len(extra)):
            logger.info("Host %s near its daily cap; skipping extra profiles", target.host)
            extra = []
        for profile in extra:
            f = await browser_fetch_profile(session, target, profile)
            limiter.record_loads(target.host)
            if is_safety_blocked(f):
                return _mark_safety_stop(session, target, f)
            if not f.error:
                fetches.append(f)

    cloaking, judge_visible = detect_cloaking(fetches, snippet_text=snippet_text)
    target.cloaking_detected = cloaking
    target.judge_visible = judge_visible
    target.last_checked_at = utcnow()
    session.flush()

    # Pick richest successful fetch (prefer mobile_direct -> desktop_direct -> http_probe)
    best_fetch = probe
    for pref in ("mobile_direct", "desktop_direct", "mobile_google", "http_probe"):
        hit = next((f for f in fetches if f.profile == pref and not f.error), None)
        if hit is not None:
            best_fetch = hit
            break

    # Stage 3: explainable rule score
    rule_res = evaluate_rules(session, target, best_fetch, persist=True)

    # Stage 4: first pass (only if needed per §6.5 & within budget cap §13)
    clf: Classification | None = None
    if run_llm and needs_first_pass_llm(target, rule_res):
        if defer_llm:
            enqueue_job(
                session,
                "classify",
                {"target_id": target.id, "fetch_id": best_fetch.id},
                priority=60,
                dedupe_key=("target_id", target.id),
            )
            return target
        try:
            clf = await run_classification(
                session,
                target,
                best_fetch,
                rule_res,
                pass_type="first_pass",
                provider=llm_provider,
                snippet_text=snippet_text,
            )
        except BudgetExceededError:
            # Budget cap hit (§13): pause first pass cleanly; rules-only results still work
            clf = None

    _decide_and_pivot(session, target, rule_res, clf, best_fetch, snippet_text)
    return target


def _decide_and_pivot(
    session: Session,
    target: Target,
    rule_res,
    clf: Classification | None,
    fetch: Fetch,
    snippet_text: str,
) -> None:
    apply_decision_table(
        session,
        target,
        rule_res,
        latest_clf=clf,
        fetch=fetch,
        allow_pooling=True,
        snippet_summary=snippet_text[:300],
    )
    # Extract pivots for valid targets (discovery loop §4.6)
    if target.verification_status in ("auto_valid", "manual_valid"):
        extract_pivots_from_fetch(session, target, fetch)


async def classify_target(
    session: Session,
    target: Target,
    fetch_id: int | None,
    *,
    llm_provider: ClassifierProvider | None = None,
    recheck: bool = False,
) -> Target:
    """
    Classifier-container half of verification: first pass on the fetch the verifier chose,
    then the decision table, second-look pooling and pivots.

    `recheck=True` (`radar recheck-rejected`) gives an auto-rejected page the AI look it never
    had. It uses the free first pass only and raises `FirstPassUnavailable` when that has no
    verdict, so the job retries later and the page stays rejected meanwhile.
    """
    if target.do_not_fetch:
        return target
    settled = target.verification_status in SETTLED_STATUSES + ("on_hold",)
    if settled and not (recheck and target.verification_status == "auto_rejected"):
        return target
    fetch = session.get(Fetch, fetch_id) if fetch_id else None
    if fetch is None or fetch.target_id != target.id:
        fetch = (
            session.execute(
                select(Fetch)
                .where(Fetch.target_id == target.id, Fetch.error.is_(None))
                .order_by(Fetch.id.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
    if fetch is None:
        logger.warning("classify: target %s has no usable fetch; skipping", target.id)
        return target

    snippet_text = _collect_snippet_text(session, target)
    rule_res = evaluate_rules(session, target, fetch, persist=False)
    clf: Classification | None = None
    try:
        clf = await run_classification(
            session,
            target,
            fetch,
            rule_res,
            pass_type="first_pass",
            provider=llm_provider,
            snippet_text=snippet_text,
            allow_paid=not recheck,
        )
    except BudgetExceededError:
        clf = None
    if recheck and clf is not None and clf.category is None and not _safety_blocked(clf):
        raise FirstPassUnavailable(clf.summary or "the first pass returned no verdict")
    _decide_and_pivot(session, target, rule_res, clf, fetch, snippet_text)
    return target


def _safety_blocked(clf: Classification) -> bool:
    """The model refused on purpose (a verdict in itself), as opposed to an API error."""
    finish = (clf.finish_reason or "").upper()
    return bool(clf.block_reason) or any(b in finish for b in ("SAFETY", "PROHIBITED", "RECITATION"))


async def refresh_evidence(session: Session, target: Target, *, use_browser: bool) -> Fetch | None:
    """
    Re-fetch a stale target before a second look (§6.5.1 step 3) WITHOUT running the decision
    table, so the target stays in the pool until the second-look verdict decides it.
    Returns the best fresh fetch, or None if nothing usable came back.
    """
    if target.do_not_fetch:
        return None
    limiter = get_host_rate_limiter()
    if not await limiter.acquire(target.host):
        raise HostDailyCapReached(target.host)
    try:
        probe = await quick_http_probe(session, target)
        limiter.record_loads(target.host)
        if is_safety_blocked(probe):
            _mark_safety_stop(session, target, probe)
            return None
        best = None if probe.error else probe
        if use_browser and best is not None and not probe.is_parked:
            mob = await browser_fetch_profile(session, target, "mobile_direct")
            limiter.record_loads(target.host)
            if is_safety_blocked(mob):
                _mark_safety_stop(session, target, mob)
                return None
            if not mob.error:
                best = mob
        target.last_checked_at = utcnow()
        session.flush()
        return best
    finally:
        limiter.release()


async def check_liveness(session: Session, target: Target) -> Target:
    """
    12-hour liveness recheck for valid targets (§6.7). Updates only the liveness fields;
    it never reruns the LLM or the decision table, so a reviewer's verdict is never overwritten.
    """
    if target.do_not_fetch:
        return target
    limiter = get_host_rate_limiter()
    if not await limiter.acquire(target.host):
        raise HostDailyCapReached(target.host)
    try:
        probe = await quick_http_probe(session, target)
        limiter.record_loads(target.host)
    finally:
        limiter.release()

    now = utcnow()
    target.last_checked_at = now
    if is_safety_blocked(probe):
        # Now redirects somewhere forbidden: stop loading it and pull it from export
        target.do_not_fetch = True
        target.do_not_submit = True
        target.do_not_submit_reason = (probe.error or "safety gate")[:500]
        target.liveness = "error"
    elif probe.error:
        target.liveness = "error"
    elif probe.is_challenge:
        target.liveness = "challenge"
    elif probe.is_parked:
        target.liveness = "parked"
    else:
        target.liveness = "live"
        target.last_live_at = now
    session.flush()
    return target


def liveness_retry_delay() -> timedelta:
    """When a host hits its daily cap, try again after the cap resets."""
    return timedelta(hours=24)
