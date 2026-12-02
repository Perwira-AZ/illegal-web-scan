"""Postgres-backed job worker loop & APScheduler daemon (DESIGN.md §3.1)."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
import uuid
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.collectors.brave import run_brave_collector
from radar.collectors.censys import run_censys_collector
from radar.collectors.crtsh import run_crtsh_collector
from radar.collectors.feeds import run_feeds_collector
from radar.collectors.fofa import run_fofa_collector
from radar.collectors.hubs import expand_hub_target
from radar.collectors.serpapi import run_serpapi_collector
from radar.collectors.urlscan import search_urlscan
from radar.core.budget import BudgetExceededError
from radar.db.jobs import (
    claim_next_job,
    complete_job,
    enqueue_job,
    fail_job,
    reclaim_stale_jobs,
)
from radar.db.models import Classification, Fetch, Job, Target, utcnow
from radar.db.session import get_session
from radar.verify.classifier import run_classification
from radar.verify.decision import (
    RECHECK_DELAYS_HOURS,
    apply_decision_table,
    assign_dup_risk_and_wave,
)
from radar.verify.enrich import enrich_target
from radar.verify.pipeline import (
    PREFLIGHT_JOB_PRIORITY,
    SETTLED_STATUSES,
    HostDailyCapReached,
    check_liveness,
    classify_target,
    enqueue_preflight_liveness,
    liveness_retry_delay,
    refresh_evidence,
    verify_target,
)
from radar.verify.rules import evaluate_rules

logger = logging.getLogger("radar.worker")

RECLAIM_EVERY_S = 120.0
WIB = ZoneInfo("Asia/Jakarta")
# 9 hours before hackathon submission opens (Sat 5 Dec 2026 00:00 WIB -> Fri 4 Dec 2026 15:00 WIB)
SUBMISSION_PREFLIGHT_WIB = datetime(2026, 12, 4, 15, 0, 0, tzinfo=WIB)
PREFLIGHT_MISFIRE_GRACE_S = 3600


def _latest_fetch(session: Session, target_id: int) -> Fetch | None:
    return (
        session.execute(
            select(Fetch).where(Fetch.target_id == target_id).order_by(Fetch.id.desc()).limit(1)
        )
        .scalars()
        .first()
    )


def _after_enrich(session: Session, target: Target, verify_priority: int) -> None:
    """Verification starts only once DNS is known, so the decision table can tell a dead
    host from an ISP-blocked one (§6.6). Non-resolving hosts are rechecked, then marked dead."""
    if target.resolves:
        enqueue_job(
            session,
            "verify",
            {"target_id": target.id},
            priority=verify_priority,
            dedupe_key=("target_id", target.id),
        )
        return
    if target.verification_status not in ("new", "pending_recheck"):
        return
    if target.recheck_count < len(RECHECK_DELAYS_HOURS):
        delay_h = RECHECK_DELAYS_HOURS[target.recheck_count]
        target.recheck_count += 1
        target.verification_status = "pending_recheck"
        # No dedupe: the enrich job matching this target is the one running right now
        enqueue_job(
            session,
            "enrich",
            {"target_id": target.id, "verify_priority": verify_priority},
            priority=20,
            run_after=utcnow() + timedelta(hours=delay_h),
        )
    else:
        target.verification_status = "dead"
        assign_dup_risk_and_wave(target)
    session.flush()


async def _run_second_look(session: Session, target: Target, payload: dict, use_browser: bool) -> None:
    # 'running' too: a retried job finds the status run_classification already set (§6.5.1)
    if target.second_look_status not in ("approved", "running"):
        logger.info(
            "second_look for target %s skipped: status is %s", target.id, target.second_look_status
        )
        return
    fetch = _latest_fetch(session, target.id)
    # Re-fetch if older than 24h (§6.5.1 step 3)
    if fetch is None or (
        fetch.started_at
        and (utcnow() - fetch.started_at.replace(tzinfo=utcnow().tzinfo)) > timedelta(hours=24)
    ):
        fetch = await refresh_evidence(session, target, use_browser=use_browser)
    if target.do_not_fetch:
        # The refresh hit the safety gate; the target is now on hold, so no second look
        target.second_look_status = "skipped"
        session.flush()
        return
    if fetch is None:
        # Site unreachable right now: back to the Pool page for a person to decide
        _return_to_pool(session, target)
        return
    rule_res = evaluate_rules(session, target, fetch, persist=False)
    prior = (
        session.execute(
            select(Classification)
            .where(
                Classification.target_id == target.id,
                Classification.pass_type == "first_pass",
            )
            .order_by(Classification.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    sl_clf = await run_classification(
        session,
        target,
        fetch,
        rule_res,
        pass_type="second_look",
        mode=payload.get("mode", "standard"),
    )
    apply_decision_table(
        session,
        target,
        rule_res,
        latest_clf=sl_clf,
        prior_clf=prior,
        fetch=fetch,
        allow_pooling=False,
    )


def _return_to_pool(session: Session, target: Target) -> None:
    """Put an approved/running second look back on the Pool page for a person to act on."""
    if target.second_look_status in ("approved", "running"):
        target.second_look_status = "pooled"
        target.verification_status = "awaiting_second_look"
        session.flush()


def handle_permanent_failure(session: Session, job: Job) -> None:
    """Undo state a job left behind when it will never be retried."""
    if job.type == "second_look":
        target = session.get(Target, (job.payload or {}).get("target_id"))
        if target is not None:
            _return_to_pool(session, target)


async def process_one_job(
    job_types: list[str],
    *,
    worker_id: str | None = None,
    use_browser: bool = True,
    database_url: str | None = None,
) -> bool:
    """Claim and process a single job. Returns True if a job was found and processed."""
    wid = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
    with get_session(database_url) as session:
        job = claim_next_job(session, job_types, wid)
        if job is None:
            return False
        # Commit the claim now: releases SQLite's write lock before slow network I/O, and keeps
        # the 'running' marker durable so a crashed job is found by reclaim_stale_jobs.
        session.commit()
        job_id = job.id

        try:
            payload = job.payload or {}
            target = (
                session.get(Target, payload["target_id"]) if "target_id" in payload else None
            )
            if job.type == "enrich":
                if target is not None and not target.do_not_fetch:
                    await enrich_target(session, target)
                    _after_enrich(session, target, int(payload.get("verify_priority", 50)))

            elif job.type == "verify":
                if target is not None and not target.do_not_fetch:
                    # LLM work goes to the classifier container, which holds the API keys
                    await verify_target(session, target, use_browser=use_browser, defer_llm=True)

            elif job.type == "classify":
                if target is not None:
                    await classify_target(
                        session, target, payload.get("fetch_id"), recheck=bool(payload.get("recheck"))
                    )

            elif job.type == "liveness":
                if target is not None and target.verification_status in SETTLED_STATUSES:
                    await check_liveness(session, target)

            elif job.type == "hub_expand":
                if target is not None and not target.do_not_fetch:
                    await expand_hub_target(session, target)

            elif job.type == "second_look":
                if target is not None:
                    await _run_second_look(session, target, payload, use_browser)

            elif job.type == "collect_brave":
                await run_brave_collector(
                    session,
                    max_queries=int(payload.get("max_queries", 10)),
                    freshness_override=payload.get("freshness"),
                )
            elif job.type == "collect_serpapi":
                await run_serpapi_collector(
                    session,
                    max_queries=int(payload.get("max_queries", 5)),
                    freshness_override=payload.get("freshness"),
                )
            elif job.type == "collect_urlscan":
                await search_urlscan(session)
            elif job.type == "collect_crtsh":
                await run_crtsh_collector(session)
            elif job.type == "collect_feeds":
                await run_feeds_collector(session)
            elif job.type == "collect_fofa":
                await run_fofa_collector(
                    session,
                    max_queries=int(payload.get("max_queries", 6)),
                )
            elif job.type == "collect_censys":
                await run_censys_collector(
                    session,
                    max_queries=int(payload.get("max_queries", 6)),
                )

            complete_job(session, job)
        except BudgetExceededError as exc:
            logger.warning("Job %s paused by budget cap: %s", job_id, exc)
            complete_job(session, job)
        except HostDailyCapReached as exc:
            # Politeness cap (§6.1): retry tomorrow without spending an attempt
            logger.info("Job %s deferred: host %s hit its daily load cap", job_id, exc)
            session.rollback()
            job = session.get(Job, job_id)
            job.status = "queued"
            job.attempts = max(job.attempts - 1, 0)
            job.locked_by = None
            job.locked_at = None
            job.run_after = utcnow() + liveness_retry_delay()
        except Exception as exc:
            logger.exception("Job %s (%s) failed: %s", job_id, job.type, exc)
            # The session may hold a failed transaction (e.g. IntegrityError); discard it
            # before recording the failure, or fail_job's flush would raise too.
            session.rollback()
            job = session.get(Job, job_id)
            fail_job(session, job, f"{type(exc).__name__}: {exc}")
            if job.status == "failed":
                handle_permanent_failure(session, job)
    return True


def reclaim_and_cleanup(database_url: str | None = None) -> int:
    """Requeue orphaned 'running' jobs and clean up after the ones that ran out of attempts."""
    with get_session(database_url) as session:
        failed = reclaim_stale_jobs(session)
        for job in failed:
            handle_permanent_failure(session, job)
        return len(failed)


async def run_worker_loop(
    job_types: list[str],
    *,
    poll_interval_s: float = 3.0,
    use_browser: bool = True,
) -> None:
    wid = f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
    logger.info("Starting worker %s for job types: %s", wid, job_types)
    last_reclaim = 0.0
    while True:
        if time.monotonic() - last_reclaim > RECLAIM_EVERY_S:
            try:
                reclaim_and_cleanup()
            except Exception:
                logger.exception("Stale-job reclaim failed")
            last_reclaim = time.monotonic()
        try:
            processed = await process_one_job(job_types, worker_id=wid, use_browser=use_browser)
        except Exception:
            # e.g. the database restarted: keep the worker alive and try again
            logger.exception("Worker loop error")
            processed = False
        if not processed:
            await asyncio.sleep(poll_interval_s)


def run_pages_dev_preflight_job(database_url: str | None = None) -> dict:
    """Enqueue priority-95 liveness rechecks for all valid unsubmitted *.pages.dev targets."""
    with get_session(database_url) as s:
        res = enqueue_preflight_liveness(
            s, host_suffix="pages.dev", priority=PREFLIGHT_JOB_PRIORITY, dry_run=False
        )
    logger.info(
        "Pages.dev preflight liveness queued (priority=%d): matched=%d enqueued=%d boosted=%d already_queued=%d",
        res["priority"],
        res["matched"],
        res["enqueued"],
        res["boosted"],
        res["already_queued"],
    )
    return res


def register_preflight_job(
    sched,
    *,
    now: datetime | None = None,
    run_at: datetime = SUBMISSION_PREFLIGHT_WIB,
    database_url: str | None = None,
) -> bool:
    """Register the one-shot 4 Dec 15:00 WIB (9h before submission) priority *.pages.dev preflight."""
    current = now or datetime.now(WIB)
    if current.tzinfo is None:
        current = current.replace(tzinfo=WIB)
    if current > run_at + timedelta(seconds=PREFLIGHT_MISFIRE_GRACE_S):
        logger.info("Skipping past *.pages.dev preflight window (%s)", run_at.isoformat())
        return False
    sched.add_job(
        run_pages_dev_preflight_job,
        "date",
        run_date=run_at,
        id="pages_dev_preflight",
        replace_existing=True,
        misfire_grace_time=PREFLIGHT_MISFIRE_GRACE_S,
        kwargs={"database_url": database_url},
    )
    logger.info(
        "Scheduled *.pages.dev priority preflight liveness at %s (priority=%d)",
        run_at.isoformat(),
        PREFLIGHT_JOB_PRIORITY,
    )
    return True


def run_scheduler_daemon() -> None:
    """APScheduler loop enqueuing collector & 12h liveness recheck jobs (§3.1 & §6.7)."""
    from apscheduler.schedulers.blocking import BlockingScheduler

    sched = BlockingScheduler(timezone="Asia/Jakarta")

    def _enqueue(jtype: str, payload: dict | None = None, priority: int = 50):
        with get_session() as s:
            # Dedupe on job type: don't pile up collector runs while one is still queued
            enqueue_job(s, jtype, payload or {}, priority=priority, dedupe_key=("kind", jtype))
            logger.info("Scheduled job %s", jtype)

    def _schedule_liveness_rechecks():
        cutoff = utcnow() - timedelta(hours=12)
        with get_session() as s:
            stale = (
                s.execute(
                    select(Target)
                    .where(
                        Target.verification_status.in_(["auto_valid", "manual_valid"]),
                        Target.do_not_fetch.is_(False),
                        (Target.last_checked_at.is_(None)) | (Target.last_checked_at < cutoff),
                    )
                    .limit(100)
                )
                .scalars()
                .all()
            )
            for t in stale:
                enqueue_job(
                    s, "liveness", {"target_id": t.id}, priority=35, dedupe_key=("target_id", t.id)
                )
            logger.info("Enqueued %d liveness rechecks", len(stale))

    def _reclaim():
        n = reclaim_and_cleanup()
        if n:
            logger.warning("Marked %d orphaned jobs as failed", n)

    sched.add_job(_enqueue, "interval", hours=1, args=["collect_urlscan", {"kind": "collect_urlscan"}, 60])
    sched.add_job(_enqueue, "interval", hours=1, args=["collect_feeds", {"kind": "collect_feeds"}, 55])
    sched.add_job(_enqueue, "interval", hours=2, args=["collect_crtsh", {"kind": "collect_crtsh"}, 50])
    sched.add_job(
        _enqueue,
        "interval",
        hours=2,
        args=["collect_brave", {"kind": "collect_brave", "max_queries": 15}, 60],
    )
    sched.add_job(
        _enqueue,
        "interval",
        hours=4,
        args=["collect_serpapi", {"kind": "collect_serpapi", "max_queries": 5}, 60],
    )
    sched.add_job(
        _enqueue,
        "interval",
        hours=6,
        args=["collect_fofa", {"kind": "collect_fofa", "max_queries": 6}, 50],
    )
    sched.add_job(
        _enqueue,
        "interval",
        hours=6,
        args=["collect_censys", {"kind": "collect_censys", "max_queries": 6}, 50],
    )
    sched.add_job(_schedule_liveness_rechecks, "interval", hours=4)
    sched.add_job(_reclaim, "interval", minutes=5)
    register_preflight_job(sched)

    logger.info("Radar scheduler started (Asia/Jakarta)")
    sched.start()
