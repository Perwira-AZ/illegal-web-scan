"""FastAPI web application for Radar (Review UI, Second-Look Pool, Dork Sheet, Intake, Export)."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from radar.collectors.brave import run_brave_collector
from radar.collectors.censys import run_censys_collector
from radar.collectors.crtsh import run_crtsh_collector
from radar.collectors.dork_translator import build_engine_links
from radar.collectors.feeds import run_feeds_collector
from radar.collectors.fofa import run_fofa_collector
from radar.collectors.serpapi import run_serpapi_collector
from radar.collectors.urlscan import search_urlscan
from radar.config import get_settings
from radar.core.budget import (
    BudgetExceededError,
    estimate_second_look_cost_usd,
    get_api_quota_summary,
    get_budget_summary,
    update_provider_cap,
)
from radar.core.intake import ingest_bulk_lines, ingest_sighting
from radar.db.models import (
    Classification,
    Cluster,
    CollectorRun,
    Dork,
    Fetch,
    Job,
    ManualCheckType,
    Review,
    Setting,
    Sighting,
    Signal,
    SubmissionBatch,
    Target,
)
from radar.db.seed import seed_all
from radar.db.session import get_session_factory, init_db
from radar.verify.decision import (
    approve_second_look,
    decline_second_look,
    record_manual_decision,
)
from radar.web.export_service import (
    build_wave_plan,
    create_submission_batch,
    generate_writeup_csv,
    get_writeup_stats,
    import_event_statuses,
    mark_batch_submitted,
)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


class InternalSightingIn(BaseModel):
    raw_url: str
    collector: str = "ctstream"
    source_ref: str | None = None
    category_hint: str | None = None
    context: dict[str, Any] = {}


def create_app(database_url: str | None = None) -> FastAPI:
    app = FastAPI(title="Radar — Anti-Illegal Web Operations")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    settings = get_settings()
    settings.ensure_dirs()
    init_db(database_url)
    session_factory = get_session_factory(database_url)

    with session_factory() as init_sess:
        seed_all(init_sess)
        init_sess.commit()

    def get_db():
        db = session_factory()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _nav_badges(db: Session) -> dict[str, Any]:
        pool_count = (
            db.execute(
                select(func.count(Target.id)).where(Target.second_look_status == "pooled")
            ).scalar()
            or 0
        )
        oldest_pooled = db.execute(
            select(func.min(Target.second_look_pooled_at)).where(
                Target.second_look_status == "pooled"
            )
        ).scalar()
        oldest_age_min = None
        if oldest_pooled is not None:
            if oldest_pooled.tzinfo is None:
                oldest_pooled = oldest_pooled.replace(tzinfo=UTC)
            oldest_age_min = int((datetime.now(UTC) - oldest_pooled).total_seconds() // 60)

        manual_count = (
            db.execute(
                select(func.count(Target.id)).where(Target.verification_status == "needs_manual")
            ).scalar()
            or 0
        )
        return {
            "pool_count": pool_count,
            "pool_oldest_min": oldest_age_min,
            "manual_count": manual_count,
        }

    # --- Dashboard ---
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, db: Session = Depends(get_db)):
        budget = get_budget_summary(db)
        badges = _nav_badges(db)
        status_rows = db.execute(
            select(Target.verification_status, func.count(Target.id)).group_by(
                Target.verification_status
            )
        ).all()
        status_counts = {s: c for s, c in status_rows}
        total_targets = sum(status_counts.values())
        ready_export = (
            db.execute(
                select(func.count(Target.id)).where(
                    Target.verification_status.in_(["auto_valid", "manual_valid"]),
                    Target.do_not_submit.is_(False),
                    Target.submission_status != "submitted",
                )
            ).scalar()
            or 0
        )
        submitted_count = (
            db.execute(
                select(func.count(Target.id)).where(Target.submission_status == "submitted")
            ).scalar()
            or 0
        )
        job_rows = db.execute(
            select(Job.status, func.count(Job.id)).group_by(Job.status)
        ).all()
        job_counts = {s: c for s, c in job_rows}

        recent_runs = (
            db.execute(select(CollectorRun).order_by(CollectorRun.started_at.desc()).limit(10))
            .scalars()
            .all()
        )
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "active": "dashboard",
                "badges": badges,
                "budget": budget,
                "status_counts": status_counts,
                "total_targets": total_targets,
                "ready_export": ready_export,
                "submitted_count": submitted_count,
                "job_counts": job_counts,
                "recent_runs": recent_runs,
            },
        )

    # --- Manual Intake (§4.10) ---
    @app.get("/intake", response_class=HTMLResponse)
    def intake_page(request: Request, db: Session = Depends(get_db)):
        recent = (
            db.execute(select(Target).order_by(Target.created_at.desc()).limit(25)).scalars().all()
        )
        return templates.TemplateResponse(
            request,
            "intake.html",
            {"active": "intake", "badges": _nav_badges(db), "summary": None, "recent": recent},
        )

    @app.post("/intake", response_class=HTMLResponse)
    def intake_submit(
        request: Request,
        urls: str = Form(""),
        collector: str = Form("dork_google"),
        category_hint: str = Form(""),
        note: str = Form(""),
        db: Session = Depends(get_db),
    ):
        summary = ingest_bulk_lines(
            db,
            urls,
            collector=collector,
            category_hint=category_hint or None,
            note=note or None,
        )
        recent = (
            db.execute(select(Target).order_by(Target.created_at.desc()).limit(25)).scalars().all()
        )
        return templates.TemplateResponse(
            request,
            "intake.html",
            {"active": "intake", "badges": _nav_badges(db), "summary": summary, "recent": recent},
        )

    # --- Internal Sighting Ingestion API (used by Go ctstream & scripts) ---
    @app.post("/api/internal/sighting")
    def internal_sighting(
        payload: InternalSightingIn,
        db: Session = Depends(get_db),
        x_radar_token: str | None = Header(default=None),
    ):
        # Any container on the compose network (including the one loading hostile pages) can
        # reach this endpoint, so it requires the shared token whenever one is configured.
        expected = get_settings().internal_token
        if expected and not hmac.compare_digest(x_radar_token or "", expected):
            raise HTTPException(status_code=401, detail="missing or invalid X-Radar-Token")
        res = ingest_sighting(
            db,
            payload.raw_url,
            collector=payload.collector,
            source_ref=payload.source_ref,
            context=payload.context,
            category_hint=payload.category_hint,
        )
        return {
            "status": res.status,
            "target_id": res.target_id,
            "event_key": res.event_key,
            "reason": res.reason,
        }

    # --- Dork Sheet (§4.2) ---
    @app.get("/dorks", response_class=HTMLResponse)
    def dorks_page(
        request: Request,
        family: str = Query("", description="Filter by family A-F"),
        freshness: str = Query("pm", description="pd, pw, pm"),
        db: Session = Depends(get_db),
    ):
        stmt = select(Dork).order_by(Dork.family.asc(), Dork.valid_yield.desc(), Dork.id.asc())
        if family:
            stmt = stmt.where(Dork.family == family.upper())
        dorks = db.execute(stmt).scalars().all()
        rows = [
            {"dork": d, "links": build_engine_links(d.canonical, freshness=freshness)}
            for d in dorks
        ]
        return templates.TemplateResponse(
            request,
            "dorks.html",
            {
                "active": "dorks",
                "badges": _nav_badges(db),
                "rows": rows,
                "family": family.upper(),
                "freshness": freshness,
            },
        )

    @app.post("/dorks/{dork_id}/toggle")
    def toggle_dork(dork_id: int, db: Session = Depends(get_db)):
        dork = db.get(Dork, dork_id)
        if dork is None:
            raise HTTPException(404, "Dork not found")
        dork.enabled = not dork.enabled
        db.flush()
        return RedirectResponse("/dorks", status_code=303)

    # --- Second-Look Pool (Approval Gate §6.5.1 & §7.3) ---
    def _query_pool_targets(
        db: Session,
        *,
        reason: str = "",
        category: str = "",
        min_score: float = 0.0,
    ) -> list[Target]:
        stmt = (
            select(Target)
            .where(Target.second_look_status == "pooled")
            .order_by(Target.rule_score.desc(), Target.second_look_pooled_at.asc(), Target.id.asc())
        )
        targets = db.execute(stmt).scalars().all()
        filtered: list[Target] = []
        for t in targets:
            if reason and reason not in (t.second_look_reasons or []):
                continue
            if category and (t.llm_category or t.category) != category:
                continue
            if float(t.rule_score or 0) < min_score:
                continue
            filtered.append(t)
        return filtered

    def _build_pool_qs(
        *,
        reason: str = "",
        category: str = "",
        min_score: float = 0.0,
        include_flag: bool = True,
    ) -> str:
        params: dict[str, Any] = {}
        if include_flag:
            params["from_pool"] = "1"
        if reason:
            params["reason"] = reason
        if category:
            params["category"] = category
        if min_score:
            params["min_score"] = min_score
        return "?" + urlencode(params) if params else ""

    @app.get("/pool", response_class=HTMLResponse)
    def pool_page(
        request: Request,
        reason: str = Query(""),
        category: str = Query(""),
        min_score: float = Query(0.0),
        error: str = Query(""),
        db: Session = Depends(get_db),
    ):
        filtered = _query_pool_targets(db, reason=reason, category=category, min_score=min_score)
        pool_qs = _build_pool_qs(reason=reason, category=category, min_score=min_score)

        # Attach latest fetch thumbnail and first-pass classification
        items = []
        for t in filtered:
            fetch = (
                db.execute(
                    select(Fetch).where(Fetch.target_id == t.id).order_by(Fetch.id.desc()).limit(1)
                )
                .scalars()
                .first()
            )
            clf = (
                db.execute(
                    select(Classification)
                    .where(Classification.target_id == t.id)
                    .order_by(Classification.id.desc())
                    .limit(1)
                )
                .scalars()
                .first()
            )
            items.append({"target": t, "fetch": fetch, "clf": clf})

        budget = get_budget_summary(db)
        sl_budget = next((b for b in budget["items"] if b.provider == "gemini_second"), None)
        return templates.TemplateResponse(
            request,
            "pool.html",
            {
                "active": "pool",
                "badges": _nav_badges(db),
                "items": items,
                "sl_budget": sl_budget,
                "budget": budget,
                "est_std": float(estimate_second_look_cost_usd("standard")),
                "est_batch": float(estimate_second_look_cost_usd("batch")),
                "reason_filter": reason,
                "category_filter": category,
                "min_score": min_score,
                "pool_qs": pool_qs,
                "error_msg": error,
            },
        )

    @app.post("/pool/{target_id}/approve")
    def pool_approve_one(
        target_id: int,
        mode: str = Form("standard"),
        db: Session = Depends(get_db),
    ):
        target = db.get(Target, target_id)
        if target is None:
            raise HTTPException(404, "Target not found")
        try:
            approve_second_look(db, target, reviewer=settings.default_reviewer, mode=mode)
        except BudgetExceededError as exc:
            return RedirectResponse(f"/pool?error={exc}", status_code=303)
        return RedirectResponse("/pool", status_code=303)

    @app.post("/pool/{target_id}/decline")
    def pool_decline_one(target_id: int, db: Session = Depends(get_db)):
        target = db.get(Target, target_id)
        if target is None:
            raise HTTPException(404, "Target not found")
        fetch = (
            db.execute(select(Fetch).where(Fetch.target_id == target.id).order_by(Fetch.id.desc()).limit(1))
            .scalars()
            .first()
        )
        clf = (
            db.execute(
                select(Classification)
                .where(Classification.target_id == target.id)
                .order_by(Classification.id.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
        decline_second_look(
            db, target, reviewer=settings.default_reviewer, first_pass=clf, fetch=fetch
        )
        return RedirectResponse("/pool", status_code=303)

    @app.post("/pool/{target_id}/decide")
    def pool_decide_directly(
        target_id: int,
        decision: str = Form(...),
        db: Session = Depends(get_db),
    ):
        target = db.get(Target, target_id)
        if target is None:
            raise HTTPException(404, "Target not found")
        record_manual_decision(db, target, reviewer=settings.default_reviewer, decision=decision)
        return RedirectResponse("/pool", status_code=303)

    @app.post("/pool/bulk")
    def pool_bulk_action(
        target_ids: list[int] = Form(default=[]),
        action: str = Form(...),  # approve_standard | approve_batch | decline
        db: Session = Depends(get_db),
    ):
        if not target_ids:
            return RedirectResponse("/pool", status_code=303)
        targets = (
            db.execute(
                select(Target).where(
                    Target.id.in_(target_ids), Target.second_look_status == "pooled"
                )
            )
            .scalars()
            .all()
        )
        if action in ("approve_standard", "approve_batch"):
            mode = "standard" if action == "approve_standard" else "batch"
            for t in targets:
                try:
                    approve_second_look(db, t, reviewer=settings.default_reviewer, mode=mode)
                except BudgetExceededError as exc:
                    return RedirectResponse(f"/pool?error={exc}", status_code=303)
        elif action == "decline":
            for t in targets:
                decline_second_look(db, t, reviewer=settings.default_reviewer)
        return RedirectResponse("/pool", status_code=303)

    # --- Manual Review Queue & Target Detail (§7.3) ---
    _REVIEW_SORTS = {
        "prio_desc": (Target.manual_priority.desc(), Target.rule_score.desc(), Target.id.asc()),
        "prio_asc": (Target.manual_priority.asc(), Target.rule_score.asc(), Target.id.asc()),
        "score_desc": (Target.rule_score.desc(), Target.manual_priority.desc(), Target.id.asc()),
        "score_asc": (Target.rule_score.asc(), Target.manual_priority.asc(), Target.id.asc()),
        "newest": (Target.id.desc(),),
        "oldest": (Target.id.asc(),),
    }

    def _query_review_targets(
        db: Session,
        *,
        status: str = "needs_manual",
        check: str = "",
        category: str = "",
        source: str = "",
        cluster_id: str = "",
        wave: str = "",
        sort: str = "prio_desc",
    ) -> list[Target]:
        sort_key = sort if sort in _REVIEW_SORTS else "prio_desc"
        stmt = select(Target)
        if status and status != "all":
            stmt = stmt.where(Target.verification_status == status)
        if category:
            stmt = stmt.where(Target.category == category)
        if source:
            stmt = stmt.where(Target.first_source == source)
        if cluster_id.isdigit():
            stmt = stmt.where(Target.cluster_id == int(cluster_id))
        if wave.isdigit():
            stmt = stmt.where(Target.wave == int(wave))
        stmt = stmt.order_by(*_REVIEW_SORTS[sort_key])
        targets = db.execute(stmt).scalars().all()
        if check:
            targets = [t for t in targets if check in (t.manual_checks or [])]
        return targets

    def _build_queue_qs(
        *,
        status: str = "needs_manual",
        check: str = "",
        category: str = "",
        source: str = "",
        cluster_id: str = "",
        wave: str = "",
        sort: str = "prio_desc",
        per_page: int = 50,
    ) -> str:
        params: dict[str, Any] = {
            "status": status,
            "check": check,
            "category": category,
            "source": source,
            "cluster_id": cluster_id,
            "wave": wave,
            "sort": sort if sort in _REVIEW_SORTS else "prio_desc",
            "per_page": per_page,
        }
        cleaned = {k: v for k, v in params.items() if v not in ("", None)}
        return "?" + urlencode(cleaned) if cleaned else ""

    def _pick_next_target_id(queue: list[Target], current_id: int) -> int | None:
        if not queue:
            return None
        ids = [t.id for t in queue]
        if current_id in ids:
            idx = ids.index(current_id)
            if idx + 1 < len(ids):
                return ids[idx + 1]
            if len(ids) > 1:
                return ids[0]
            return None
        return ids[0]

    @app.get("/review", response_class=HTMLResponse)
    def review_queue(
        request: Request,
        status: str = Query("needs_manual"),
        check: str = Query(""),
        category: str = Query(""),
        source: str = Query(""),
        cluster_id: str = Query(""),
        wave: str = Query(""),
        sort: str = Query("prio_desc"),
        page: int = Query(1, ge=1),
        per_page: int = Query(50, ge=10, le=200),
        db: Session = Depends(get_db),
    ):
        if sort not in _REVIEW_SORTS:
            sort = "prio_desc"

        targets = _query_review_targets(
            db,
            status=status,
            check=check,
            category=category,
            source=source,
            cluster_id=cluster_id,
            wave=wave,
            sort=sort,
        )

        total_count = len(targets)
        total_pages = max(1, (total_count + per_page - 1) // per_page)
        current_page = min(page, total_pages)
        start_idx = (current_page - 1) * per_page
        page_targets = targets[start_idx : start_idx + per_page]
        showing_start = start_idx + 1 if total_count else 0
        showing_end = min(start_idx + per_page, total_count)

        # Windowed page numbers around current_page (max 7 buttons)
        win_start = max(1, current_page - 3)
        win_end = min(total_pages, win_start + 6)
        win_start = max(1, win_end - 6)
        page_numbers = list(range(win_start, win_end + 1))

        def review_url(**overrides: Any) -> str:
            params: dict[str, Any] = {
                "status": status,
                "check": check,
                "category": category,
                "source": source,
                "cluster_id": cluster_id,
                "wave": wave,
                "sort": sort,
                "per_page": per_page,
                "page": current_page,
            }
            params.update(overrides)
            cleaned = {k: v for k, v in params.items() if v not in ("", None)}
            return "/review?" + urlencode(cleaned)

        target_qs = _build_queue_qs(
            status=status,
            check=check,
            category=category,
            source=source,
            cluster_id=cluster_id,
            wave=wave,
            sort=sort,
            per_page=per_page,
        )

        check_types = db.execute(select(ManualCheckType).order_by(ManualCheckType.code.asc())).scalars().all()
        return templates.TemplateResponse(
            request,
            "review.html",
            {
                "active": "review",
                "badges": _nav_badges(db),
                "targets": page_targets,
                "check_types": check_types,
                "status_filter": status,
                "check_filter": check,
                "category_filter": category,
                "source_filter": source,
                "cluster_filter": cluster_id,
                "wave_filter": wave,
                "sort_filter": sort,
                "page": current_page,
                "per_page": per_page,
                "total_count": total_count,
                "total_pages": total_pages,
                "showing_start": showing_start,
                "showing_end": showing_end,
                "page_numbers": page_numbers,
                "review_url": review_url,
                "target_qs": target_qs,
            },
        )

    @app.get("/targets/{target_id}", response_class=HTMLResponse)
    def target_detail(
        request: Request,
        target_id: int,
        status: str = Query("needs_manual"),
        check: str = Query(""),
        category: str = Query(""),
        source: str = Query(""),
        cluster_id: str = Query(""),
        wave: str = Query(""),
        sort: str = Query("prio_desc"),
        per_page: int = Query(50, ge=10, le=200),
        from_pool: str = Query(""),
        reason: str = Query(""),
        min_score: float = Query(0.0),
        db: Session = Depends(get_db),
    ):
        if sort not in _REVIEW_SORTS:
            sort = "prio_desc"
        target = db.get(Target, target_id)
        if target is None:
            raise HTTPException(404, "Target not found")

        fetches = (
            db.execute(select(Fetch).where(Fetch.target_id == target.id).order_by(Fetch.id.desc()))
            .scalars()
            .all()
        )
        signals = (
            db.execute(select(Signal).where(Signal.target_id == target.id).order_by(Signal.weight.desc()))
            .scalars()
            .all()
        )
        classifications = (
            db.execute(
                select(Classification)
                .where(Classification.target_id == target.id)
                .order_by(Classification.id.desc())
            )
            .scalars()
            .all()
        )
        sightings = (
            db.execute(
                select(Sighting).where(Sighting.target_id == target.id).order_by(Sighting.observed_at.desc())
            )
            .scalars()
            .all()
        )
        reviews = (
            db.execute(select(Review).where(Review.target_id == target.id).order_by(Review.created_at.desc()))
            .scalars()
            .all()
        )

        # Portal links for fired manual checks
        portal_links: list[dict[str, str]] = []
        for code in target.manual_checks or []:
            mct = db.get(ManualCheckType, code)
            if mct and mct.portal_links:
                portal_links.extend(mct.portal_links)

        cluster = db.get(Cluster, target.cluster_id) if target.cluster_id else None
        in_pool_mode = from_pool == "1"
        if in_pool_mode:
            queue = _query_pool_targets(db, reason=reason, category=category, min_score=min_score)
            queue_qs = _build_pool_qs(reason=reason, category=category, min_score=min_score)
            back_url = "/pool" + _build_pool_qs(
                reason=reason, category=category, min_score=min_score, include_flag=False
            )
            back_label = "← Back to Pool"
        else:
            queue = _query_review_targets(
                db,
                status=status,
                check=check,
                category=category,
                source=source,
                cluster_id=cluster_id,
                wave=wave,
                sort=sort,
            )
            queue_qs = _build_queue_qs(
                status=status,
                check=check,
                category=category,
                source=source,
                cluster_id=cluster_id,
                wave=wave,
                sort=sort,
                per_page=per_page,
            )
            back_url = f"/review{queue_qs}"
            back_label = "← Back to Queue"

        next_target_id = _pick_next_target_id(queue, target.id)
        queue_filters = {
            "status": status,
            "check": check,
            "category": category,
            "source": source,
            "cluster_id": cluster_id,
            "wave": wave,
            "sort": sort,
            "per_page": per_page,
            "from_pool": "1" if in_pool_mode else "",
            "reason": reason,
            "min_score": min_score,
        }

        return templates.TemplateResponse(
            request,
            "target_detail.html",
            {
                "active": "pool" if in_pool_mode else "review",
                "badges": _nav_badges(db),
                "target": target,
                "fetches": fetches,
                "signals": signals,
                "classifications": classifications,
                "sightings": sightings,
                "reviews": reviews,
                "portal_links": portal_links,
                "cluster": cluster,
                "next_target_id": next_target_id,
                "queue_qs": queue_qs,
                "queue_filters": queue_filters,
                "back_url": back_url,
                "back_label": back_label,
            },
        )

    @app.post("/targets/{target_id}/decide")
    def target_decide(
        target_id: int,
        decision: str = Form(...),
        notes: str = Form(""),
        submission_note: str = Form(""),
        category: str = Form(""),
        judge_visible: str = Form(""),
        next_id: str = Form(""),
        q_status: str = Form("needs_manual"),
        q_check: str = Form(""),
        q_category: str = Form(""),
        q_source: str = Form(""),
        q_cluster_id: str = Form(""),
        q_wave: str = Form(""),
        q_sort: str = Form("prio_desc"),
        q_per_page: int = Form(50),
        q_from_pool: str = Form(""),
        q_reason: str = Form(""),
        q_min_score: float = Form(0.0),
        db: Session = Depends(get_db),
    ):
        target = db.get(Target, target_id)
        if target is None:
            raise HTTPException(404, "Target not found")
        jv = None
        if judge_visible == "true":
            jv = True
        elif judge_visible == "false":
            jv = False

        record_manual_decision(
            db,
            target,
            reviewer=settings.default_reviewer,
            decision=decision,
            notes=notes,
            judge_visible=jv,
            submission_note=submission_note,
            category=category or None,
        )

        # Keep the active queue (either Second-Look Pool or filtered Review Queue)
        if q_from_pool == "1":
            queue_qs = _build_pool_qs(
                reason=q_reason,
                category=q_category,
                min_score=q_min_score,
            )
            remaining = _query_pool_targets(
                db,
                reason=q_reason,
                category=q_category,
                min_score=q_min_score,
            )
        else:
            queue_qs = _build_queue_qs(
                status=q_status,
                check=q_check,
                category=q_category,
                source=q_source,
                cluster_id=q_cluster_id,
                wave=q_wave,
                sort=q_sort,
                per_page=q_per_page,
            )
            remaining = _query_review_targets(
                db,
                status=q_status,
                check=q_check,
                category=q_category,
                source=q_source,
                cluster_id=q_cluster_id,
                wave=q_wave,
                sort=q_sort,
            )
        remaining_ids = {t.id for t in remaining}
        chosen_next: int | None = None
        if next_id.isdigit() and int(next_id) in remaining_ids:
            chosen_next = int(next_id)
        elif remaining:
            chosen_next = _pick_next_target_id(remaining, target_id)

        if chosen_next is not None:
            return RedirectResponse(f"/targets/{chosen_next}{queue_qs}", status_code=303)
        return RedirectResponse(f"/targets/{target_id}{queue_qs}", status_code=303)

    @app.post("/clusters/{cluster_id}/approve")
    def cluster_bulk_approve(cluster_id: int, db: Session = Depends(get_db)):
        """Cluster shortcut (§7.3): once >=3 members are confirmed valid, approve strong siblings."""
        cluster = db.get(Cluster, cluster_id)
        if cluster is None:
            raise HTTPException(404, "Cluster not found")
        members = db.execute(select(Target).where(Target.cluster_id == cluster_id)).scalars().all()
        confirmed = sum(
            1 for m in members if m.verification_status in ("auto_valid", "manual_valid")
        )
        if confirmed < 3:
            raise HTTPException(
                400, f"Cluster needs at least 3 confirmed valid samples first (currently {confirmed})"
            )
        for m in members:
            if m.verification_status == "needs_manual" and float(m.rule_score or 0) >= 6.0:
                record_manual_decision(
                    db,
                    m,
                    reviewer=settings.default_reviewer,
                    decision="valid",
                    notes=f"Cluster {cluster.label} bulk approval ({confirmed} confirmed samples)",
                )
        return RedirectResponse(f"/review?cluster_id={cluster_id}", status_code=303)

    # --- Export & Waves (§9) ---
    @app.get("/export", response_class=HTMLResponse)
    def export_page(
        request: Request,
        wave: str = Query(""),
        include_non_live: str = Query(""),
        msg: str = Query(""),
        db: Session = Depends(get_db),
    ):
        wave_int = int(wave) if wave.isdigit() else None
        include_ap = wave == "all"
        show_non_live = include_non_live == "1"
        plan = build_wave_plan(
            db,
            wave=wave_int,
            include_adult_piracy=include_ap,
            exclude_non_live=not show_non_live,
        )
        saved_batches = (
            db.execute(select(SubmissionBatch).order_by(SubmissionBatch.created_at.desc()).limit(30))
            .scalars()
            .all()
        )
        stats = get_writeup_stats(db)
        return templates.TemplateResponse(
            request,
            "export.html",
            {
                "active": "export",
                "badges": _nav_badges(db),
                "plan": plan,
                "wave_filter": wave,
                "include_non_live": show_non_live,
                "saved_batches": saved_batches,
                "stats": stats,
                "msg": msg,
            },
        )

    @app.post("/export/batch/create")
    def export_create_batch(
        target_ids: list[int] = Form(default=[]),
        wave: int = Form(1),
        mode: str = Form("bulk"),
        notes: str = Form(""),
        db: Session = Depends(get_db),
    ):
        if not target_ids:
            return RedirectResponse("/export?msg=No+targets+selected", status_code=303)
        batch = create_submission_batch(db, target_ids, wave=wave, mode=mode, notes=notes or None)
        return RedirectResponse(f"/export?msg=Created+batch+%23{batch.id}+({len(batch.urls)}+URLs)", status_code=303)

    @app.post("/export/batch/{batch_id}/submitted")
    def export_mark_submitted(batch_id: int, db: Session = Depends(get_db)):
        mark_batch_submitted(db, batch_id)
        return RedirectResponse(f"/export?msg=Batch+%23{batch_id}+marked+submitted", status_code=303)

    @app.post("/export/import-status")
    def export_import_status(raw_statuses: str = Form(""), db: Session = Depends(get_db)):
        res = import_event_statuses(db, raw_statuses)
        return RedirectResponse(
            f"/export?msg=Imported+{res['updated']}+statuses+({res['unmatched']}+unmatched)",
            status_code=303,
        )

    @app.get("/export/writeup.csv")
    def export_writeup_csv(db: Session = Depends(get_db)):
        csv_text = generate_writeup_csv(db)
        return PlainTextResponse(
            csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="radar-writeup-entries.csv"'},
        )

    # --- Settings, Budget & Manual Collector Triggers ---
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, msg: str = Query(""), db: Session = Depends(get_db)):
        budget = get_budget_summary(db)
        api_quotas = get_api_quota_summary(db)
        return templates.TemplateResponse(
            request,
            "settings.html",
            {
                "active": "settings",
                "badges": _nav_badges(db),
                "budget": budget,
                "api_quotas": api_quotas,
                "msg": msg,
            },
        )

    @app.post("/settings/budget")
    def settings_update_budget(
        provider: str = Form(...),
        cap_usd: str = Form(...),
        unpause: str = Form(""),
        db: Session = Depends(get_db),
    ):
        update_provider_cap(db, provider, Decimal(cap_usd), unpause=(unpause == "true"))
        return RedirectResponse(f"/settings?msg=Updated+{provider}+cap+to+${cap_usd}", status_code=303)

    @app.post("/settings/rate")
    def settings_update_rate(usd_idr_rate: int = Form(...), db: Session = Depends(get_db)):
        row = db.get(Setting, "usd_idr_rate")
        if row is None:
            db.add(Setting(key="usd_idr_rate", value=str(usd_idr_rate)))
        else:
            row.value = str(usd_idr_rate)
        db.flush()
        return RedirectResponse(f"/settings?msg=Exchange+rate+updated+to+Rp+{usd_idr_rate}", status_code=303)

    @app.post("/collectors/run/{name}")
    async def run_collector_now(name: str, db: Session = Depends(get_db)):
        if name == "brave":
            s = await run_brave_collector(db, max_queries=5)
            return JSONResponse({"collector": "brave", "queries": s.queries_executed, "new": s.new_targets, "error": s.error})
        if name == "serpapi":
            s = await run_serpapi_collector(db, max_queries=5)
            return JSONResponse({"collector": "serpapi", "queries": s.queries_executed, "new": s.new_targets, "skipped_quota": s.skipped_quota, "error": s.error})
        if name == "urlscan":
            s = await search_urlscan(db)
            return JSONResponse({"collector": "urlscan", "queries": s.queries_executed, "new": s.new_targets, "error": s.error})
        if name == "crtsh":
            s = await run_crtsh_collector(db)
            return JSONResponse({"collector": "crtsh", "patterns": s.patterns_queried, "new": s.new_targets, "errors": s.errors})
        if name == "feeds":
            s = await run_feeds_collector(db)
            return JSONResponse({"collector": "feeds", "matched": s.matched_id, "new": s.new_targets, "errors": s.errors})
        if name == "fofa":
            s = await run_fofa_collector(db, max_queries=6)
            return JSONResponse({"collector": "fofa", "queries": s.queries_executed, "new": s.new_targets, "skipped_quota": s.skipped_quota, "error": s.error})
        if name == "censys":
            s = await run_censys_collector(db, max_queries=6)
            return JSONResponse({"collector": "censys", "queries": s.queries_executed, "new": s.new_targets, "skipped_quota": s.skipped_quota, "error": s.error})
        raise HTTPException(404, f"Unknown collector: {name}")

    # --- Serve stored evidence screenshots safely ---
    @app.get("/evidence/{filepath:path}")
    def serve_evidence(filepath: str):
        base = settings.evidence_dir.resolve()
        candidate = (base / filepath).resolve()
        if not str(candidate).startswith(str(base)) or not candidate.exists():
            raise HTTPException(404, "Evidence file not found")
        return FileResponse(candidate)

    return app


app = create_app()
