"""Passive urlscan.io search collector — NEVER submits public scans (DESIGN.md §4.4)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.core.normalize import HUB_DOMAINS, INSTITUTIONAL_ID_SUFFIXES, PLATFORM_SUFFIXES
from radar.db.models import CollectorRun, Target, utcnow

URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"
DEFAULT_URLSCAN_MAX_PER_HOST = 5

DEFAULT_URLSCAN_QUERIES: list[tuple[str, str, str]] = [
    (
        "judol_titles",
        'page.title:("Slot Gacor" OR "Maxwin" OR "Toto 4D" OR "Bandar Togel") AND date:>now-7d',
        "gambling",
    ),
    (
        "jamstack_judol",
        'page.domain:pages.dev AND page.title:("Slot" OR "Togel" OR "Gacor" OR "RTP") AND date:>now-14d',
        "gambling",
    ),
    (
        "id_brand_phishing",
        'page.title:("BRImo" OR "DANA Kaget" OR "Livin" OR "Bansos") AND NOT page.domain:(bri.co.id OR dana.id OR bankmandiri.co.id OR go.id) AND date:>now-7d',
        "phishing",
    ),
    (
        "compromised_id_inst",
        'page.domain:(*.go.id OR *.ac.id OR *.sch.id) AND page.title:("Slot" OR "Gacor" OR "Togel" OR "Maxwin")',
        "compromised_site",
    ),
    (
        "id_piracy_streaming",
        'page.title:("LK21" OR "Layarkaca21" OR "Rebahin" OR "Idlix" OR "IndoXXI" OR "Nonton Film Sub Indo" OR "Nodrakor") AND date:>now-14d',
        "piracy",
    ),
    (
        "id_piracy_anime_komik_sports",
        'page.title:("Otakudesu" OR "Samehadaku" OR "Komikcast" OR "Baca Komik" OR "Score808" OR "BGIBola" OR "NobarTV") AND date:>now-14d',
        "piracy",
    ),
    (
        "id_adult_portals",
        'page.title:("Bokep Indo" OR "JAV Sub Indo" OR "Simontok" OR "Nekopoi" OR "Film Semi Sub Indo") AND date:>now-14d',
        "adult",
    ),
]


@dataclass
class UrlscanRunSummary:
    queries_executed: int = 0
    results_seen: int = 0
    new_targets: int = 0
    error: str | None = None


def _extract_norm_host(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _is_host_cap_exempt(host: str) -> bool:
    """Institutional domains (separate compromised paths) and multi-tenant shared hosts."""
    if not host:
        return True
    if host in HUB_DOMAINS or host in PLATFORM_SUFFIXES:
        return True
    return any(host.endswith(sfx) for sfx in INSTITUTIONAL_ID_SUFFIXES)


async def search_urlscan(
    session: Session,
    queries: list[tuple[str, str, str]] | None = None,
    *,
    size: int = 100,
    max_per_host: int = DEFAULT_URLSCAN_MAX_PER_HOST,
    http_client: httpx.AsyncClient | None = None,
) -> UrlscanRunSummary:
    """
    Search existing public urlscan.io scans passively.
    Guardrail (§4.4): strictly read-only GET /api/v1/search/. Never POST /api/v1/scan/.
    Caps non-institutional hosts at `max_per_host` targets in the database so single-host
    doorway farms cannot spray dozens of paths into the verify queue.
    """
    settings = get_settings()
    summary = UrlscanRunSummary()
    qlist = queries or DEFAULT_URLSCAN_QUERIES

    run = CollectorRun(
        collector="urlscan",
        params={"query_count": len(qlist), "size": size, "max_per_host": max_per_host},
        status="running",
    )
    session.add(run)
    session.flush()

    headers: dict[str, str] = {"Accept": "application/json"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key

    host_counts: dict[str, int] = {}
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=25.0)
    try:
        for name, query, cat_hint in qlist:
            resp = await client.get(
                URLSCAN_SEARCH_URL,
                headers=headers,
                params={"q": query, "size": size},
            )
            if resp.status_code == 429:
                summary.error = "urlscan rate limited (429)"
                break
            resp.raise_for_status()
            summary.queries_executed += 1

            data = resp.json()
            for item in data.get("results") or []:
                page = item.get("page") or {}
                task = item.get("task") or {}
                url = page.get("url") or task.get("url") or ""
                if not url:
                    continue

                host = _extract_norm_host(url)
                if max_per_host > 0 and not _is_host_cap_exempt(host):
                    if host not in host_counts:
                        host_counts[host] = (
                            session.execute(
                                select(func.count(Target.id)).where(Target.host == host)
                            ).scalar()
                            or 0
                        )
                    if host_counts[host] >= max_per_host:
                        continue

                summary.results_seen += 1
                res = ingest_sighting(
                    session,
                    url,
                    collector="urlscan",
                    source_ref=item.get("_id") or name,
                    context={
                        "query_name": name,
                        "title": page.get("title") or "",
                        "ip": page.get("ip"),
                        "asn": page.get("asn"),
                        "asnname": page.get("asnname"),
                        "screenshot": item.get("screenshot"),
                        "scan_time": task.get("time"),
                    },
                    category_hint=cat_hint,
                )
                if res.status == "created":
                    summary.new_targets += 1
                    if host and host in host_counts:
                        host_counts[host] += 1

        run.status = "done"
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
