"""End-to-end target verification pipeline coordinating Stages 1-4 + Pivots."""

from __future__ import annotations

import asyncio
import logging
import weakref
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.collectors.pivots import extract_pivots_from_fetch
from radar.config import get_settings
from radar.core.budget import BudgetExceededError
from radar.core.normalize import normalize_text, registered_domain_of
from radar.core.safety import HostRateLimiter
from radar.db.jobs import enqueue_job
from radar.db.models import Classification, Fetch, Job, ReferenceList, Sighting, Target, utcnow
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
from radar.verify.visibility import (
    _ADULT_PIRACY_HOST_RE,
    _ADULT_PIRACY_TEXT_RE,
    _GAMBLING_BRAND_HOST_RE,
    PageVisibility,
    analyze_html,
    load_fetch_html,
)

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


PREFLIGHT_JOB_PRIORITY = 95

_DEAD_HTTP_STATUSES = {404, 410, 451}
_DEAD_PLATFORM_MARKERS = (
    "deployment not found",
    "project not found",
    "this deployment is disabled",
    "nothing is here yet",
    "account has been suspended",
    "site not found",
    "there isn't a pages site here",
)
# Rule codes derived solely from target metadata (host/path/age), not fetched page content.
_HOST_ONLY_SIGNAL_CODES = {"G9", "A2", "P2", "H2", "F6"}
# Well-known legal destinations recognized even before reference_lists is seeded.
_FALLBACK_CLEAN_DOMAINS = {
    "google.com",
    "google.co.id",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "wikipedia.org",
    "cloudflare.com",
    "github.com",
}
_CLEAN_PLATFORM_ROOT_HOSTS = {
    "pages.dev",
    "www.pages.dev",
    "workers.dev",
    "www.workers.dev",
}


def _host_of(url: str | None) -> str:
    if not url:
        return ""
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _load_clean_domains(session: Session) -> set[str]:
    rows = (
        session.execute(
            select(ReferenceList.value).where(
                ReferenceList.list_name.in_(
                    ["never_submit", "official_brand_domains", "ojk_lenders"]
                )
            )
        )
        .scalars()
        .all()
    )
    domains = set(_FALLBACK_CLEAN_DOMAINS)
    for val in rows:
        cleaned = (val or "").strip().lower().rstrip(".")
        if cleaned:
            domains.add(cleaned)
    return domains


def _is_known_clean_host(host: str, clean_domains: set[str]) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return False
    if h in _CLEAN_PLATFORM_ROOT_HOSTS:
        return True
    site = registered_domain_of(h)
    if h in clean_domains or site in clean_domains:
        return True
    return any(h.endswith("." + d) for d in clean_domains)


def _assess_probe_content_liveness(
    session: Session, target: Target, probe: Fetch
) -> str:
    """Distinguish still-live illegal pages from decayed targets (`dead`, `redirected_clean`, `cleaned`).

    Precision comes first: empty JS SPAs or redirects to gambling mirrors stay `live`,
    and cloaked Wave-3 targets (`cloaking_detected` + `judge_visible is False`) are not
    marked `cleaned` solely because direct visits look benign.
    """
    target_host = (target.host or "").lower().rstrip(".")
    target_site = registered_domain_of(target_host)
    final_host = _host_of(probe.final_url) or target_host
    final_site = registered_domain_of(final_host)
    redirected_offsite = bool(final_site and target_site and final_site != target_site)

    rule_res = evaluate_rules(session, target, probe, persist=False)
    content_signals = [
        s for s in rule_res.signals if s.weight > 0 and s.code not in _HOST_ONLY_SIGNAL_CODES
    ]
    content_score = sum(s.weight for s in content_signals)

    html = load_fetch_html(probe) or ""
    page_vis = (
        analyze_html(html, base_url=probe.final_url or target.submit_url)
        if html
        else PageVisibility()
    )
    probe_text = normalize_text(
        f"{probe.title or ''} {probe.meta_description or ''} {probe.text_excerpt or ''}"
    )
    has_vis_illegal = bool(
        page_vis.visible_terms
        or page_vis.hidden_terms
        or page_vis.head_terms
        or page_vis.visible_gambling_links
        or page_vis.hidden_gambling_links
        or _ADULT_PIRACY_TEXT_RE.search(probe_text)
    )

    # Soft-404 / platform takedown pages (Cloudflare Pages, Vercel, Netlify, etc.)
    if (
        any(marker in probe_text for marker in _DEAD_PLATFORM_MARKERS)
        and content_score <= 0
        and not has_vis_illegal
    ):
        return "dead"

    clean_domains = _load_clean_domains(session)
    ext_redirect_hosts: list[str] = []
    for rurl in page_vis.redirect_urls:
        rhost = _host_of(rurl)
        if rhost and registered_domain_of(rhost) != target_site:
            ext_redirect_hosts.append(rhost)

    # 1. HTTP redirect to a different site
    if redirected_offsite:
        if _is_known_clean_host(final_host, clean_domains):
            # Ignore F1 (brand impersonation) when the probe actually landed on the official domain
            non_f1_score = sum(s.weight for s in content_signals if s.code != "F1")
            if non_f1_score < 4.0 or rule_res.top_score <= 0:
                return "redirected_clean"
        if _GAMBLING_BRAND_HOST_RE.search(final_host) or _ADULT_PIRACY_HOST_RE.search(final_host):
            return "live"
        if any(
            _GAMBLING_BRAND_HOST_RE.search(h) or _ADULT_PIRACY_HOST_RE.search(h)
            for h in ext_redirect_hosts
        ):
            return "live"
        if (content_score <= 0 or rule_res.top_score <= 0) and not has_vis_illegal:
            text_len = max(len((probe.text_excerpt or "").strip()), page_vis.visible_chars)
            if text_len >= 100:
                return "redirected_clean"
        return "live"

    # 2. Same-site page with client-side redirect (meta refresh / inline JS / atob)
    if ext_redirect_hosts:
        if any(
            _GAMBLING_BRAND_HOST_RE.search(h) or _ADULT_PIRACY_HOST_RE.search(h)
            for h in ext_redirect_hosts
        ):
            return "live"
        if (
            all(_is_known_clean_host(h, clean_domains) for h in ext_redirect_hosts)
            and content_score <= 0
            and not has_vis_illegal
        ):
            return "redirected_clean"
        return "live"

    # 3. Same-site 200 OK page whose illegal content disappeared
    if target.cloaking_detected and target.judge_visible is False:
        return "live"
    is_pages_dev = target.hosting_platform == "pages.dev" or target_host.endswith(".pages.dev")
    if (
        is_pages_dev
        or target.category in ("gambling", "compromised_site", "adult", "piracy")
    ):
        if content_score <= 0 and not has_vis_illegal and page_vis.visible_chars >= 200:
            return "cleaned"

    return "live"


async def check_liveness(
    session: Session,
    target: Target,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> Target:
    """
    Liveness & decay recheck for valid targets (§6.7). Updates only the liveness fields
    (plus safety-stop flags if a redirect enters a forbidden URL); never reruns the LLM
    or the decision table, so a reviewer's verdict is never overwritten.
    """
    if target.do_not_fetch:
        return target
    limiter = get_host_rate_limiter()
    if not await limiter.acquire(target.host):
        raise HostDailyCapReached(target.host)
    try:
        probe = await quick_http_probe(session, target, http_client=http_client)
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
    else:
        final_host = _host_of(probe.final_url)
        target_site = registered_domain_of((target.host or "").lower().rstrip("."))
        final_site = registered_domain_of(final_host) if final_host else ""
        if (
            probe.is_challenge
            and final_site
            and target_site
            and final_site != target_site
            and _is_known_clean_host(final_host, _load_clean_domains(session))
        ):
            # Redirected to a major legal domain (e.g. Shopee/Tokopedia) that served a bot challenge
            target.liveness = "redirected_clean"
        elif probe.is_challenge:
            target.liveness = "challenge"
        elif probe.is_parked:
            target.liveness = "parked"
        elif probe.http_status in _DEAD_HTTP_STATUSES or (
            probe.http_status is not None and probe.http_status >= 500
        ):
            target.liveness = "dead"
        else:
            target.liveness = _assess_probe_content_liveness(session, target, probe)
            if target.liveness == "live":
                target.last_live_at = now
    session.flush()
    return target


def query_preflight_targets(
    session: Session,
    *,
    host_suffix: str | None = None,
) -> list[Target]:
    """Return valid, unsubmitted, fetchable targets eligible for preflight liveness checks."""
    stmt = (
        select(Target)
        .where(
            Target.verification_status.in_(["auto_valid", "manual_valid"]),
            Target.submission_status != "submitted",
            Target.do_not_fetch.is_(False),
            Target.do_not_submit.is_(False),
        )
        .order_by(Target.priority.desc(), Target.id.asc())
    )
    suffix = (host_suffix or "").strip().lower().lstrip(".")
    if suffix:
        stmt = stmt.where(
            (Target.hosting_platform == suffix)
            | (Target.host == suffix)
            | Target.host.like(f"%.{suffix}")
        )
    return list(session.execute(stmt).scalars().all())


def enqueue_preflight_liveness(
    session: Session,
    *,
    host_suffix: str | None = None,
    priority: int = PREFLIGHT_JOB_PRIORITY,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Queue high-priority liveness jobs for valid unsubmitted targets (optionally filtered by host suffix).

    If a lower-priority liveness job is already queued for a target, bumps its priority and
    resets any future `run_after` so preflight checks jump straight to the front of the queue.
    """
    suffix = (host_suffix or "").strip().lower().lstrip(".") or None
    targets = query_preflight_targets(session, host_suffix=suffix)
    scope = suffix or "all"
    if dry_run:
        return {
            "dry_run": True,
            "scope": scope,
            "priority": priority,
            "matched": len(targets),
            "enqueued": 0,
            "boosted": 0,
            "already_queued": 0,
        }

    now = utcnow()
    enqueued = 0
    boosted = 0
    already_queued = 0
    for t in targets:
        existing = (
            session.execute(
                select(Job)
                .where(
                    Job.type == "liveness",
                    Job.status.in_(["queued", "running"]),
                    Job.payload["target_id"].as_integer() == t.id,
                )
                .limit(1)
            )
            .scalars()
            .first()
        )
        if existing is not None:
            if existing.status == "queued":
                changed = False
                if existing.priority < priority:
                    existing.priority = priority
                    changed = True
                if existing.run_after is not None:
                    ra = existing.run_after
                    ra_cmp = ra.replace(tzinfo=now.tzinfo) if ra.tzinfo is None else ra
                    if ra_cmp > now:
                        existing.run_after = now
                        changed = True
                if changed:
                    payload = dict(existing.payload or {})
                    payload["preflight"] = True
                    existing.payload = payload
                    boosted += 1
                else:
                    already_queued += 1
            else:
                already_queued += 1
        else:
            enqueue_job(
                session,
                "liveness",
                {"target_id": t.id, "preflight": True},
                priority=priority,
                dedupe_key=("target_id", t.id),
            )
            enqueued += 1

    session.flush()
    return {
        "dry_run": False,
        "scope": scope,
        "priority": priority,
        "matched": len(targets),
        "enqueued": enqueued,
        "boosted": boosted,
        "already_queued": already_queued,
    }


def liveness_retry_delay() -> timedelta:
    """When a host hits its daily cap, try again after the cap resets."""
    return timedelta(hours=24)
