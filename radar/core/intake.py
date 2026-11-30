"""Sighting ingestion, deduplication, safety-gate routing, and job enqueueing."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.normalize import NormalizedURL, normalize_url
from radar.core.safety import evaluate_safety_gate
from radar.db.jobs import enqueue_job
from radar.db.models import Pivot, ReferenceList, Sighting, Target, utcnow


@dataclass
class IngestResult:
    status: str  # created | existing | social_pivot | skipped_invalid | skipped_excluded | sensitive_blocked
    target_id: int | None = None
    event_key: str | None = None
    reason: str | None = None
    normalized: NormalizedURL | None = None


# Reference lists change rarely (seed reloads), but ingestion runs once per discovered URL:
# a crt.sh or bulk-intake batch would otherwise re-read three full lists for every line.
_REF_CACHE_TTL_S = 300.0
_ref_cache: dict[tuple[str, str], tuple[float, set[str]]] = {}


def _load_ref_set(session: Session, list_name: str) -> set[str]:
    key = (str(session.bind.url) if session.bind is not None else "", list_name)
    hit = _ref_cache.get(key)
    now = time.monotonic()
    if hit is not None and now - hit[0] < _REF_CACHE_TTL_S:
        return hit[1]
    rows = (
        session.execute(select(ReferenceList.value).where(ReferenceList.list_name == list_name))
        .scalars()
        .all()
    )
    values = {v.lower() for v in rows}
    _ref_cache[key] = (now, values)
    return values


def clear_reference_cache() -> None:
    """Call after reloading reference lists so the next ingestion sees them."""
    _ref_cache.clear()


def ingest_sighting(
    session: Session,
    raw_url: str,
    *,
    collector: str,
    source_ref: str | None = None,
    context: dict[str, Any] | None = None,
    category_hint: str | None = None,
    enqueue: bool = True,
    priority: int = 50,
) -> IngestResult:
    """
    Normalize a raw discovered URL, run Stage 0 safety gate, upsert Target by `event_key`,
    insert a `Sighting`, and schedule enrichment + verification jobs for new targets.
    """
    context = dict(context or {})
    platform_suffixes = _load_ref_set(session, "platform_suffixes")
    never_submit = _load_ref_set(session, "never_submit")
    official_brands = _load_ref_set(session, "official_brand_domains")

    norm = normalize_url(raw_url, platform_suffixes=platform_suffixes or None)

    # Social / messaging links become pivots, never targets (§5)
    if norm.is_social_pivot:
        pivot_val = norm.event_key or raw_url.strip()
        existing_pivot = session.execute(
            select(Pivot).where(Pivot.type == "social_link", Pivot.value == pivot_val)
        ).scalar_one_or_none()
        if existing_pivot is None:
            session.add(Pivot(type="social_link", value=pivot_val, expansion_status="pending"))
            session.flush()
        return IngestResult(
            status="social_pivot",
            event_key=pivot_val,
            reason="stored as social/messaging pivot",
            normalized=norm,
        )

    if not norm.is_valid_event_url:
        return IngestResult(
            status="skipped_invalid",
            event_key=norm.event_key,
            reason="; ".join(norm.validation_errors),
            normalized=norm,
        )

    context_text = " ".join(
        str(v)
        for v in (
            context.get("title", ""),
            context.get("snippet", ""),
            context.get("note", ""),
            category_hint or "",
        )
        if v
    )

    safety = evaluate_safety_gate(
        norm,
        context_text=context_text,
        never_submit_domains=never_submit,
        official_brand_domains=official_brands,
    )
    if not safety.allow_ingest:
        return IngestResult(
            status="skipped_excluded",
            event_key=norm.event_key,
            reason=safety.reason,
            normalized=norm,
        )

    now = utcnow()
    target = session.execute(
        select(Target).where(Target.event_key == norm.event_key)
    ).scalar_one_or_none()

    created = False
    if target is None:
        created = True
        target = Target(
            event_key=norm.event_key,
            loose_key=norm.loose_key,
            submit_url=norm.submit_url,
            host=norm.host,
            registered_domain=norm.registered_domain,
            path=norm.path,
            tld=norm.tld,
            target_type=norm.target_type,
            hosting_platform=norm.hosting_platform,
            category=category_hint,
            first_seen_at=now,
            last_seen_at=now,
            first_source=collector,
            source_count=1,
            do_not_fetch=safety.do_not_fetch,
            do_not_submit=safety.do_not_submit,
            do_not_submit_reason=safety.reason if safety.do_not_submit else None,
        )
        if safety.do_not_fetch:
            target.verification_status = "on_hold"
            target.manual_checks = [safety.manual_check or "SENSITIVE_DO_NOT_OPEN"]
            target.manual_instructions = (
                f"SAFETY GATE TRIPPED for {norm.submit_url} ({safety.reason}). "
                "DO NOT OPEN. Record URL only and report privately to organizers and site owner/CSIRT."
            )
            target.manual_priority = 10
        session.add(target)
        session.flush()
    else:
        target.last_seen_at = now
        target.source_count += 1
        if category_hint and not target.category:
            target.category = category_hint
        session.flush()

    sighting = Sighting(
        target_id=target.id,
        collector=collector,
        source_ref=source_ref,
        raw_url=raw_url,
        context=context,
        observed_at=now,
    )
    session.add(sighting)
    session.flush()

    if safety.do_not_fetch:
        return IngestResult(
            status="sensitive_blocked",
            target_id=target.id,
            event_key=target.event_key,
            reason=safety.reason,
            normalized=norm,
        )

    if created and enqueue:
        # Verify is enqueued by the enrich job once DNS is known (see workers.runner._after_enrich)
        enqueue_job(
            session,
            "enrich",
            {"target_id": target.id, "verify_priority": priority},
            priority=priority + 10,
            dedupe_key=("target_id", target.id),
        )
        # Never recurse hub_expand -> hub_expand (prevents hub vendor crawl bombs like blog.s.id)
        if target.target_type == "hub_page" and collector != "hub_expand":
            enqueue_job(
                session,
                "hub_expand",
                {"target_id": target.id},
                priority=priority + 5,
                dedupe_key=("target_id", target.id),
            )

    return IngestResult(
        status="created" if created else "existing",
        target_id=target.id,
        event_key=target.event_key,
        normalized=norm,
    )


def ingest_bulk_lines(
    session: Session,
    text: str,
    *,
    collector: str = "manual_intake",
    source_ref: str | None = None,
    note: str | None = None,
    category_hint: str | None = None,
    enqueue: bool = True,
) -> dict[str, Any]:
    """Parse newline-separated URLs from manual intake and ingest each."""
    summary: dict[str, Any] = {
        "total": 0,
        "created": 0,
        "existing": 0,
        "social_pivot": 0,
        "sensitive_blocked": 0,
        "skipped_invalid": 0,
        "skipped_excluded": 0,
        "items": [],
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        summary["total"] += 1
        res = ingest_sighting(
            session,
            line,
            collector=collector,
            source_ref=source_ref,
            context={"note": note} if note else {},
            category_hint=category_hint or None,
            enqueue=enqueue,
            priority=70,  # Manual intake gets higher verification priority
        )
        summary[res.status] = summary.get(res.status, 0) + 1
        summary["items"].append(
            {
                "raw_url": line,
                "status": res.status,
                "target_id": res.target_id,
                "event_key": res.event_key,
                "reason": res.reason,
            }
        )
    return summary
