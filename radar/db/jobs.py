"""Postgres-backed job queue using SELECT ... FOR UPDATE SKIP LOCKED (with SQLite fallback)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.db.models import Job, utcnow

# A job still "running" after this long is assumed orphaned (worker OOM-killed, VM restarted).
# The slowest job (verify: probe + 3 profiles at a 45 s hard timeout each) stays well under it.
STALE_JOB_AFTER = timedelta(minutes=20)


def enqueue_job(
    session: Session,
    job_type: str,
    payload: dict[str, Any] | None = None,
    *,
    priority: int = 50,
    run_after: datetime | None = None,
    max_attempts: int = 3,
    dedupe_key: tuple[str, Any] | None = None,
) -> Job:
    """Insert a queued job. If `dedupe_key=(field, value)` matches an active job, return it."""
    payload = payload or {}
    if dedupe_key is not None:
        field, val = dedupe_key
        json_field = Job.payload[field]
        match = json_field.as_integer() == val if isinstance(val, int) else json_field.as_string() == str(val)
        existing = (
            session.execute(
                select(Job)
                .where(Job.type == job_type, Job.status.in_(["queued", "running"]), match)
                .limit(1)
            )
            .scalars()
            .first()
        )
        if existing is not None:
            return existing

    job = Job(
        type=job_type,
        payload=payload,
        priority=priority,
        run_after=run_after or utcnow(),
        max_attempts=max_attempts,
        status="queued",
    )
    session.add(job)
    session.flush()
    return job


def claim_next_job(
    session: Session,
    job_types: list[str],
    worker_id: str,
) -> Job | None:
    """Atomically claim the highest-priority eligible job."""
    now = utcnow()
    stmt = (
        select(Job)
        .where(
            Job.status == "queued",
            Job.type.in_(job_types),
            Job.run_after <= now,
        )
        .order_by(Job.priority.desc(), Job.run_after.asc(), Job.id.asc())
        .limit(1)
    )
    dialect = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)

    job = session.execute(stmt).scalar_one_or_none()
    if job is None:
        return None

    job.status = "running"
    job.locked_by = worker_id
    job.locked_at = now
    job.attempts += 1
    session.flush()
    return job


def complete_job(session: Session, job: Job) -> None:
    job.status = "done"
    job.last_error = None
    session.flush()


def fail_job(session: Session, job: Job, error: str) -> None:
    """Mark job failed or schedule exponential backoff retry."""
    job.last_error = error[:4000]
    if job.attempts < job.max_attempts:
        backoff_seconds = 30 * (3 ** (job.attempts - 1))
        job.status = "queued"
        job.run_after = datetime.now(UTC) + timedelta(seconds=backoff_seconds)
        job.locked_by = None
        job.locked_at = None
    else:
        job.status = "failed"
    session.flush()


def reclaim_stale_jobs(
    session: Session,
    *,
    older_than: timedelta = STALE_JOB_AFTER,
    job_types: list[str] | None = None,
) -> list[Job]:
    """
    Requeue jobs stuck in `running` because their worker died mid-job.
    Without this, a crashed job blocks its target forever (dedupe treats `running` as active).
    Returns the jobs that were marked permanently `failed`, so callers can clean up after them.
    """
    cutoff = utcnow() - older_than
    stmt = select(Job).where(Job.status == "running", Job.locked_at < cutoff)
    if job_types:
        stmt = stmt.where(Job.type.in_(job_types))
    dialect = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)

    permanently_failed: list[Job] = []
    for job in session.execute(stmt).scalars().all():
        fail_job(session, job, f"reclaimed: still running after {older_than} (worker likely died)")
        if job.status == "failed":
            permanently_failed.append(job)
    return permanently_failed
