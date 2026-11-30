"""Free-tier quota-gated SerpApi (Google Search) dork collector (DESIGN.md §4.2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy.orm import Session

from radar.collectors.brave import select_dorks_for_run
from radar.collectors.dork_translator import matches_post_filters
from radar.config import get_settings
from radar.core.budget import check_api_quota, record_api_quota
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, utcnow

SERPAPI_SEARCH_ENDPOINT = "https://serpapi.com/search.json"

_FRESHNESS_TO_TBS = {
    "pd": "qdr:d",
    "pw": "qdr:w",
    "pm": "qdr:m",
    "py": "qdr:y",
}

_COMPACT_NOISE_EXCLUSION = "-site:detik.com -site:kompas.com -site:ojk.go.id -berita -polisi"


@dataclass
class SerpApiRunSummary:
    queries_executed: int = 0
    results_seen: int = 0
    new_targets: int = 0
    skipped_quota: bool = False
    error: str | None = None


def _build_google_query(canonical: str) -> str:
    q = (canonical or "").strip()
    # Keep well under Google's 32-word limit while filtering major Indonesian news noise
    if "-site:" not in q and len(q.split()) <= 24:
        return f"{q} {_COMPACT_NOISE_EXCLUSION}"
    return q


async def run_serpapi_collector(
    session: Session,
    *,
    max_queries: int = 5,
    family: str | None = None,
    freshness_override: str | None = None,
    num_results: int = 20,
    http_client: httpx.AsyncClient | None = None,
) -> SerpApiRunSummary:
    """
    Execute canonical Google dorks via SerpApi within the monthly free-tier quota
    (default 250 searches/month, strictly capped in `api_quota`).
    """
    settings = get_settings()
    summary = SerpApiRunSummary()

    if not settings.serpapi_api_key:
        summary.error = "RADAR_SERPAPI_API_KEY is not configured"
        return summary

    run = CollectorRun(
        collector="serpapi",
        params={"max_queries": max_queries, "family": family, "freshness": freshness_override},
        status="running",
    )
    session.add(run)
    session.flush()

    dorks = select_dorks_for_run(session, max_queries=max_queries, family=family)
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=25.0)

    try:
        for dork in dorks:
            allowed, reason = check_api_quota(
                session,
                "serpapi",
                monthly_limit=settings.serpapi_monthly_limit,
                units=1,
            )
            if not allowed:
                summary.skipped_quota = True
                summary.error = reason
                break

            freshness = freshness_override or dork.freshness or "pm"
            params: dict[str, Any] = {
                "engine": "google",
                "q": _build_google_query(dork.canonical),
                "gl": "id",
                "hl": "id",
                "google_domain": "google.co.id",
                "num": min(max(num_results, 10), 100),
                "api_key": settings.serpapi_api_key,
            }
            tbs = _FRESHNESS_TO_TBS.get(freshness, "")
            if tbs:
                params["tbs"] = tbs

            resp = await client.get(SERPAPI_SEARCH_ENDPOINT, params=params)
            if resp.status_code == 429:
                summary.skipped_quota = True
                summary.error = "SerpApi rate limited or monthly credits exhausted (HTTP 429)"
                break
            if resp.status_code >= 400:
                raise RuntimeError(f"SerpApi HTTP {resp.status_code}: {resp.text[:300]}")

            payload = resp.json()
            err_msg = str(payload.get("error") or "")
            if err_msg:
                low_err = err_msg.lower()
                if "run out" in low_err or "quota" in low_err or "limit" in low_err:
                    summary.skipped_quota = True
                    summary.error = f"SerpApi: {err_msg}"
                    break
                if "hasn't returned any results" in low_err or "no results" in low_err:
                    # Normal 0-result dork: count the query and continue to the next dork
                    record_api_quota(
                        session,
                        "serpapi",
                        monthly_limit=settings.serpapi_monthly_limit,
                        units=1,
                    )
                    summary.queries_executed += 1
                    dork.queries_run += 1
                    dork.last_run_at = utcnow()
                    continue
                raise RuntimeError(f"SerpApi error: {err_msg}")

            record_api_quota(
                session,
                "serpapi",
                monthly_limit=settings.serpapi_monthly_limit,
                units=1,
            )
            summary.queries_executed += 1
            dork.queries_run += 1
            dork.last_run_at = utcnow()

            post_filters = dict(dork.post_filters or {})
            for idx, item in enumerate(payload.get("organic_results") or [], start=1):
                url = (item.get("link") or "").strip()
                if not url or not matches_post_filters(url, post_filters):
                    continue
                summary.results_seen += 1
                dork.results_found += 1

                res = ingest_sighting(
                    session,
                    url,
                    collector="serpapi",
                    source_ref=f"dork:{dork.id}",
                    context={
                        "dork_id": dork.id,
                        "dork_family": dork.family,
                        "title": item.get("title") or "",
                        "snippet": item.get("snippet") or "",
                        "rank": item.get("position") or idx,
                    },
                    category_hint=dork.category_hint,
                )
                if res.status == "created":
                    summary.new_targets += 1

        run.status = "paused_quota" if summary.skipped_quota else "done"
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
