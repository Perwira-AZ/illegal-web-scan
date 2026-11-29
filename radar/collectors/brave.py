"""Budget-gated Brave Search API collector (DESIGN.md §4.2 & §13)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.collectors.dork_translator import matches_post_filters, translate_for_brave
from radar.config import get_settings
from radar.core.budget import check_budget_available, record_spend
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, Dork, utcnow

BRAVE_SEARCH_ENDPOINT = "https://api.search.brave.com/res/v1/web/search"


@dataclass
class BraveRunSummary:
    queries_executed: int = 0
    results_seen: int = 0
    new_targets: int = 0
    skipped_budget: bool = False
    error: str | None = None


def select_dorks_for_run(
    session: Session,
    *,
    max_queries: int = 10,
    family: str | None = None,
) -> list[Dork]:
    """
    Select enabled dorks prioritized by yield and least-recently-run.
    Automatically skips families that produced 0 valid targets after >= 20 queries (§4.2).
    """
    all_dorks = session.execute(select(Dork).where(Dork.enabled.is_(True))).scalars().all()
    if family:
        all_dorks = [d for d in all_dorks if d.family == family]

    # Compute per-family yield stats
    fam_queries: dict[str, int] = {}
    fam_valid: dict[str, int] = {}
    for d in all_dorks:
        fam_queries[d.family] = fam_queries.get(d.family, 0) + d.queries_run
        fam_valid[d.family] = fam_valid.get(d.family, 0) + d.valid_yield

    eligible = [
        d
        for d in all_dorks
        if not (fam_queries.get(d.family, 0) >= 20 and fam_valid.get(d.family, 0) == 0)
    ]

    # Sort by: never run first, then highest yield ratio, then oldest last_run_at
    def _sort_key(d: Dork) -> tuple:
        never_run = 0 if d.queries_run == 0 else 1
        yield_rate = -(d.valid_yield / max(d.queries_run, 1))
        ts = d.last_run_at.timestamp() if d.last_run_at else 0.0
        return (never_run, yield_rate, ts, d.id)

    eligible.sort(key=_sort_key)
    return eligible[:max_queries]


async def run_brave_collector(
    session: Session,
    *,
    max_queries: int = 10,
    family: str | None = None,
    freshness_override: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> BraveRunSummary:
    """
    Execute Brave Search API queries within the strict budget cap (§13).
    - Always requests count=20 (max results per call).
    - Fetches page 2 (offset=1) ONLY if page 1 yielded at least one new target.
    - Records title + snippet in Sighting.context for cloaking detection.
    """
    settings = get_settings()
    summary = BraveRunSummary()

    if not settings.brave_api_key:
        summary.error = "RADAR_BRAVE_API_KEY is not configured"
        return summary

    run = CollectorRun(
        collector="brave",
        params={"max_queries": max_queries, "family": family, "freshness": freshness_override},
        status="running",
    )
    session.add(run)
    session.flush()

    dorks = select_dorks_for_run(session, max_queries=max_queries, family=family)
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)

    try:
        headers = {
            "Accept": "application/json",
            "X-Subscription-Token": settings.brave_api_key,
        }
        queries_left = max_queries

        for dork in dorks:
            if queries_left <= 0:
                break

            tx = translate_for_brave(
                dork.canonical,
                freshness=freshness_override or dork.freshness or "pm",
            )
            post_filters = dict(dork.post_filters or {})
            if tx.url_contains_any and "url_contains_any" not in post_filters:
                post_filters["url_contains_any"] = tx.url_contains_any

            for page_offset in (0, 1):
                if queries_left <= 0:
                    break
                allowed, reason = check_budget_available(session, "brave", units=1)
                if not allowed:
                    summary.skipped_budget = True
                    summary.error = reason
                    break

                params: dict[str, Any] = {
                    "q": tx.brave_query,
                    "count": 20,
                    "offset": page_offset,
                    "country": "ALL",
                }
                if tx.freshness:
                    params["freshness"] = tx.freshness

                resp = await client.get(BRAVE_SEARCH_ENDPOINT, headers=headers, params=params)
                if resp.status_code >= 400:
                    raise RuntimeError(
                        f"Brave HTTP {resp.status_code}: {resp.text[:300]}"
                    )
                record_spend(session, "brave", units=1)
                queries_left -= 1
                summary.queries_executed += 1
                dork.queries_run += 1
                dork.last_run_at = utcnow()

                payload = resp.json()
                web_results = (payload.get("web") or {}).get("results") or []
                page_new = 0

                for idx, item in enumerate(web_results, start=1):
                    url = item.get("url") or ""
                    if not url or not matches_post_filters(url, post_filters):
                        continue
                    summary.results_seen += 1
                    dork.results_found += 1

                    res = ingest_sighting(
                        session,
                        url,
                        collector="brave",
                        source_ref=f"dork:{dork.id}:p{page_offset}",
                        context={
                            "dork_id": dork.id,
                            "dork_family": dork.family,
                            "title": item.get("title") or "",
                            "snippet": item.get("description") or "",
                            "rank": page_offset * 20 + idx,
                        },
                        category_hint=dork.category_hint,
                    )
                    if res.status == "created":
                        page_new += 1
                        summary.new_targets += 1

                # Only paginate to page 2 if page 1 produced at least one brand-new target (§4.2)
                if page_offset == 0 and page_new == 0:
                    break

            if summary.skipped_budget:
                break

        run.status = "paused_budget" if summary.skipped_budget else "done"
        run.found = summary.results_seen
        run.new_targets = summary.new_targets
        run.api_units = summary.queries_executed
        run.error = summary.error
        run.finished_at = utcnow()
        session.flush()
        return summary
    except Exception as exc:
        run.status = "error"
        run.error = str(exc)
        run.finished_at = utcnow()
        session.flush()
        summary.error = str(exc)
        return summary
    finally:
        if own_client:
            await client.aclose()
