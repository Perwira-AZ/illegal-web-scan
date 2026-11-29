"""Passive urlscan.io search collector — NEVER submits public scans (DESIGN.md §4.4)."""

from __future__ import annotations

from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, utcnow

URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"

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


async def search_urlscan(
    session: Session,
    queries: list[tuple[str, str, str]] | None = None,
    *,
    size: int = 100,
    http_client: httpx.AsyncClient | None = None,
) -> UrlscanRunSummary:
    """
    Search existing public urlscan.io scans passively.
    Guardrail (§4.4): strictly read-only GET /api/v1/search/. Never POST /api/v1/scan/.
    """
    settings = get_settings()
    summary = UrlscanRunSummary()
    qlist = queries or DEFAULT_URLSCAN_QUERIES

    run = CollectorRun(
        collector="urlscan",
        params={"query_count": len(qlist), "size": size},
        status="running",
    )
    session.add(run)
    session.flush()

    headers: dict[str, str] = {"Accept": "application/json"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key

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
