"""Second chance for pages auto-rejected without the AI judging what a visitor really sees.

Until 1 Dec 2026 a low keyword score rejected gambling-labelled pages on its own, and a detected
cloak didn't stop that. `radar recheck-rejected` queues the free first pass on the evidence
already saved for those pages; the decision table then applies today's rules (approve on a
confident AI verdict, send cloaked pages to a person, reject only when the AI says benign).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.db.jobs import enqueue_job
from radar.db.models import Classification, Fetch, Review, Signal, Target

# Below fresh verify/classify work (50-60), so live discovery isn't held up
RECHECK_PRIORITY = 20
# A DeepSeek outage shouldn't drop a recheck: retries back off from 30 s up to about 40 min
RECHECK_MAX_ATTEMPTS = 6
# Same evidence the verifier picks for the rules and the AI (pipeline.verify_target)
_FETCH_PREFERENCE = ("mobile_direct", "desktop_direct", "mobile_google", "http_probe")


def _best_fetch(session: Session, target: Target) -> Fetch | None:
    rows = (
        session.execute(
            select(Fetch)
            .where(
                Fetch.target_id == target.id,
                Fetch.error.is_(None),
                Fetch.is_challenge.is_(False),
                Fetch.is_parked.is_(False),
            )
            .order_by(Fetch.id.desc())
        )
        .scalars()
        .all()
    )
    latest: dict[str, Fetch] = {}
    for f in rows:
        latest.setdefault(f.profile, f)
    return next((latest[p] for p in _FETCH_PREFERENCE if p in latest), None)


def recheck_rejected_targets(session: Session, *, dry_run: bool = False) -> dict[str, Any]:
    """Queue the free first pass for auto-rejected pages the AI never judged properly.

    Picked: pages rejected on their keyword score alone (no AI verdict on record), and cloaked
    pages (the AI only saw the clean version). Left alone: pages the AI saw and called benign,
    licensed lenders on the OJK list, and anything a reviewer rejected (`manual_rejected`).
    The real run records each queued page as a `recheck_rejected` review.
    """
    rejected_ids = select(Target.id).where(Target.verification_status == "auto_rejected")
    targets = (
        session.execute(
            select(Target)
            .where(Target.verification_status == "auto_rejected", Target.do_not_fetch.is_(False))
            .order_by(Target.id)
        )
        .scalars()
        .all()
    )
    ai_judged = set(
        session.execute(
            select(Classification.target_id).where(
                Classification.target_id.in_(rejected_ids), Classification.category.is_not(None)
            )
        ).scalars()
    )
    licensed = set(
        session.execute(
            select(Signal.target_id).where(Signal.target_id.in_(rejected_ids), Signal.code == "L6")
        ).scalars()
    )

    counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for t in targets:
        fetch: Fetch | None = None
        if t.id in licensed or t.category == "illegal_lending":
            action, reason = "skip", "licensed lender on the OJK list"
        elif t.cloaking_detected:
            action, reason = "recheck", "cloaking detected; the AI only saw the clean page"
        elif t.id not in ai_judged:
            action, reason = "recheck", "rejected on keyword score alone; the AI never saw it"
        else:
            action, reason = "skip", "the AI saw it and called it benign"
        if action == "recheck":
            fetch = _best_fetch(session, t)
            if fetch is None:
                action, reason = "skip", "no usable saved page to check"
        counts[f"{action}:{reason}"] += 1
        rows.append(
            {
                "id": t.id,
                "url": t.submit_url,
                "first_source": t.first_source,
                "rule_score": str(t.rule_score),
                "cloaked": t.cloaking_detected,
                "action": action,
                "reason": reason,
                "evidence": fetch.profile if fetch else "",
            }
        )
        if action == "recheck" and not dry_run:
            enqueue_job(
                session,
                "classify",
                {"target_id": t.id, "fetch_id": fetch.id, "recheck": True},
                priority=RECHECK_PRIORITY,
                max_attempts=RECHECK_MAX_ATTEMPTS,
                dedupe_key=("target_id", t.id),
            )
            session.add(
                Review(
                    target_id=t.id,
                    reviewer="recheck-rejected",
                    action="recheck_rejected",
                    decision="queued",
                    notes=reason,
                )
            )

    if not dry_run:
        session.flush()
    return {"dry_run": dry_run, "scanned": len(targets), "counts": dict(counts), "rows": rows}
