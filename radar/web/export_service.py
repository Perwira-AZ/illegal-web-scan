"""Wave planning, 20-URL bulk export gate, judging import, and write-up CSV export (§9)."""

from __future__ import annotations

import csv
import io
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.normalize import normalize_url, validate_submission_url
from radar.db.models import SubmissionBatch, Target, utcnow
from radar.verify.decision import PAGES_DEV_WAVE, assign_dup_risk_and_wave

MAX_BULK_BATCH_SIZE = 20


CORE_WAVES = (1, 2, 3)
EXPORTABLE_WAVES = (1, 2, 3, 4, PAGES_DEV_WAVE)
# Targets whose latest liveness probe confirmed they are dead, parked, errored, redirected to a
# clean/legal site, or stripped of illegal content. Excluded from default export batches.
NON_LIVE_EXPORT_STATUSES = ("dead", "error", "parked", "redirected_clean", "cleaned")


def get_exportable_targets(
    session: Session,
    *,
    wave: int | None = None,
    waves: tuple[int, ...] | list[int] | None = None,
    exclude_non_live: bool = True,
) -> list[Target]:
    """
    Return valid, unsubmitted, non-pooled targets that pass the event format validator (§5 & §9).
    Pooled (`awaiting_second_look`), `do_not_submit`, and Hold (wave 5) targets are NEVER exported.
    When `exclude_non_live=True` (default), targets marked dead/parked/error/redirected_clean/cleaned
    by a liveness check are held back so dead or cleaned URLs don't waste hackathon submissions.
    """
    stmt = (
        select(Target)
        .where(
            Target.verification_status.in_(["auto_valid", "manual_valid"]),
            Target.do_not_submit.is_(False),
            Target.submission_status != "submitted",
        )
        .order_by(Target.priority.desc(), Target.first_seen_at.asc())
    )
    candidates = session.execute(stmt).scalars().all()

    allowed_waves: set[int]
    if wave is not None:
        allowed_waves = {wave}
    elif waves is not None:
        allowed_waves = set(waves)
    else:
        allowed_waves = set(EXPORTABLE_WAVES)

    valid: list[Target] = []
    for t in candidates:
        if exclude_non_live and (t.liveness or "unknown") in NON_LIVE_EXPORT_STATUSES:
            continue
        if t.wave is None:
            assign_dup_risk_and_wave(t, session=session)
        if t.wave not in allowed_waves:
            continue
        ok, _errs = validate_submission_url(t.submit_url)
        if ok:
            valid.append(t)
    return valid


def build_wave_plan(
    session: Session,
    *,
    wave: int | None = None,
    include_adult_piracy: bool = False,
    exclude_non_live: bool = True,
) -> dict[str, Any]:
    """
    Group exportable targets into bulk batches of <=20 and single-entry items with notes.
    When `wave` is None:
      - `include_adult_piracy=False` (default): Core waves 1-3 only (excludes Wave 4 Adult & Piracy
        and Wave 6 Cloudflare Pages).
      - `include_adult_piracy=True`: All exportable waves (1, 2, 3, 4, 6).
    When `exclude_non_live=True` (default), targets with `liveness` in `NON_LIVE_EXPORT_STATUSES`
    are excluded from ready batches/singles and reported via `non_live_excluded` / `non_live_counts`.
    """
    all_candidates = get_exportable_targets(
        session, waves=EXPORTABLE_WAVES, exclude_non_live=False
    )
    non_live_all = [
        t for t in all_candidates if (t.liveness or "unknown") in NON_LIVE_EXPORT_STATUSES
    ]
    live_all = [
        t for t in all_candidates if (t.liveness or "unknown") not in NON_LIVE_EXPORT_STATUSES
    ]
    all_valid = live_all if exclude_non_live else all_candidates

    wave_counts: dict[str, int] = {
        "core": sum(1 for t in all_valid if t.wave in CORE_WAVES),
        "1": sum(1 for t in all_valid if t.wave == 1),
        "2": sum(1 for t in all_valid if t.wave == 2),
        "3": sum(1 for t in all_valid if t.wave == 3),
        "4": sum(1 for t in all_valid if t.wave == 4),
        "6": sum(1 for t in all_valid if t.wave == PAGES_DEV_WAVE),
        "all": len(all_valid),
    }

    if wave is not None:
        targets = [t for t in all_valid if t.wave == wave]
        scope_non_live = [t for t in non_live_all if t.wave == wave]
    elif include_adult_piracy:
        targets = all_valid
        scope_non_live = non_live_all
    else:
        targets = [t for t in all_valid if t.wave in CORE_WAVES]
        scope_non_live = [t for t in non_live_all if t.wave in CORE_WAVES]

    non_live_counts = dict(sorted(Counter(t.liveness for t in scope_non_live).items()))

    bulk_targets: list[Target] = []
    single_targets: list[Target] = []
    for t in targets:
        if t.wave == 3 or t.cloaking_detected or t.judge_visible is False:
            single_targets.append(t)
        else:
            bulk_targets.append(t)

    batches: list[list[Target]] = []
    for i in range(0, len(bulk_targets), MAX_BULK_BATCH_SIZE):
        batches.append(bulk_targets[i : i + MAX_BULK_BATCH_SIZE])

    return {
        "total_ready": len(targets),
        "bulk_count": len(bulk_targets),
        "single_count": len(single_targets),
        "batches": batches,
        "singles": single_targets,
        "wave_counts": wave_counts,
        "non_live_excluded": len(scope_non_live) if exclude_non_live else 0,
        "non_live_total": len(scope_non_live),
        "non_live_counts": non_live_counts,
        "include_non_live": not exclude_non_live,
    }


def create_submission_batch(
    session: Session,
    target_ids: list[int],
    *,
    wave: int = 1,
    mode: str = "bulk",
    notes: str | None = None,
) -> SubmissionBatch:
    """Lock up to 20 validated targets into a SubmissionBatch ready for copy-paste."""
    if mode == "bulk" and len(target_ids) > MAX_BULK_BATCH_SIZE:
        raise ValueError(f"Bulk batch cannot exceed {MAX_BULK_BATCH_SIZE} URLs (event rule)")

    targets = (
        session.execute(select(Target).where(Target.id.in_(target_ids))).scalars().all()
    )
    urls: list[str] = []
    valid_targets: list[Target] = []
    for t in targets:
        if t.verification_status not in ("auto_valid", "manual_valid") or t.do_not_submit:
            continue
        ok, _ = validate_submission_url(t.submit_url)
        if ok:
            urls.append(t.submit_url)
            valid_targets.append(t)

    batch = SubmissionBatch(wave=wave, mode=mode, urls=urls, notes=notes)
    session.add(batch)
    session.flush()

    for t in valid_targets:
        t.batch_id = batch.id
        t.submission_status = "ready"
    session.flush()
    return batch


def mark_batch_submitted(session: Session, batch_id: int) -> SubmissionBatch:
    batch = session.get(SubmissionBatch, batch_id)
    if batch is None:
        raise ValueError(f"Batch {batch_id} not found")
    now = utcnow()
    batch.submitted_at = now
    targets = session.execute(select(Target).where(Target.batch_id == batch.id)).scalars().all()
    for t in targets:
        t.submission_status = "submitted"
        t.submitted_at = now
    session.flush()
    return batch


def import_event_statuses(session: Session, raw_text: str) -> dict[str, int]:
    """
    Import judging results (`url,status[,reason]` or tab/comma-separated) into `targets.event_status`.
    """
    updated = 0
    unmatched = 0
    now = utcnow()
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.lower().startswith("url"):
            continue
        parts = [p.strip() for p in (s.split("\t") if "\t" in s else s.split(","))]
        if len(parts) < 2:
            continue
        raw_url, status = parts[0], parts[1].lower()
        reason = parts[2] if len(parts) >= 3 else None
        if status not in ("pending", "valid", "duplicate", "rejected"):
            continue

        norm = normalize_url(raw_url)
        target = session.execute(
            select(Target).where(Target.event_key == norm.event_key)
        ).scalar_one_or_none()
        if target is None:
            unmatched += 1
            continue
        target.event_status = status
        target.event_reason = reason
        target.event_status_at = now
        updated += 1
    session.flush()
    return {"updated": updated, "unmatched": unmatched}


def generate_writeup_csv(session: Session) -> str:
    """Export submitted/valid entries with evidence and timestamps for the Top-3 write-up (§9)."""
    targets = (
        session.execute(
            select(Target)
            .where(Target.verification_status.in_(["auto_valid", "manual_valid"]))
            .order_by(Target.wave.asc(), Target.first_seen_at.asc())
        )
        .scalars()
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "submit_url",
            "event_key",
            "category",
            "target_type",
            "first_source",
            "verification_status",
            "rule_score",
            "llm_category",
            "llm_confidence",
            "judge_visible",
            "cloaking_detected",
            "wave",
            "submission_status",
            "submitted_at",
            "event_status",
            "submission_note",
            "evidence_summary",
            "first_seen_at",
        ]
    )
    for t in targets:
        writer.writerow(
            [
                t.id,
                t.submit_url,
                t.event_key,
                t.category or "",
                t.target_type,
                t.first_source,
                t.verification_status,
                float(t.rule_score or 0),
                t.llm_category or "",
                float(t.llm_confidence) if t.llm_confidence is not None else "",
                t.judge_visible,
                t.cloaking_detected,
                t.wave or "",
                t.submission_status,
                t.submitted_at.isoformat() if t.submitted_at else "",
                t.event_status or "",
                t.submission_note or "",
                t.evidence_summary or "",
                t.first_seen_at.isoformat() if t.first_seen_at else "",
            ]
        )
    return buf.getvalue()


def get_writeup_stats(session: Session) -> dict[str, Any]:
    targets = session.execute(select(Target)).scalars().all()
    return {
        "total_targets": len(targets),
        "by_status": dict(Counter(t.verification_status for t in targets)),
        "by_category": dict(Counter(t.category or "unclassified" for t in targets)),
        "by_source": dict(Counter(t.first_source for t in targets)),
        "by_event_status": dict(Counter(t.event_status or "unreported" for t in targets if t.submission_status == "submitted")),
    }
