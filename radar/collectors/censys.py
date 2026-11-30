"""Free-tier quota-gated Censys Platform API v3 search collector (DESIGN.md §4.5)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.budget import check_api_quota, record_api_quota
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, utcnow

CENSYS_V3_SEARCH_ENDPOINT = "https://api.platform.censys.io/v3/global/search/query"

# CenQL queries target web properties (which always carry real hostnames, never bare IPs).
DEFAULT_CENSYS_QUERIES: list[tuple[str, str, str]] = [
    (
        "judol_titles",
        'web.endpoints.http.html_title: ("Slot Gacor" OR "Maxwin" OR "Toto 4D" OR "Bandar Togel")',
        "gambling",
    ),
    (
        "judol_providers",
        'web.endpoints.http.html_title: ("Situs Toto" OR "RTP Live" OR "Slot88" OR "Pragmatic Play")',
        "gambling",
    ),
    (
        "compromised_id_inst",
        'web.hostname: (*.ac.id OR *.go.id OR *.sch.id) and web.endpoints.http.html_title: ("Slot" OR "Gacor" OR "Togel" OR "Maxwin")',
        "compromised_site",
    ),
    (
        "id_brand_phishing",
        'web.endpoints.http.html_title: ("BRImo" OR "DANA Kaget" OR "Bansos") and not web.hostname: (*.bri.co.id OR *.dana.id OR *.go.id)',
        "phishing",
    ),
    (
        "id_piracy_streaming",
        'web.endpoints.http.html_title: ("LK21" OR "Layarkaca21" OR "Rebahin" OR "Idlix" OR "Otakudesu" OR "Komikcast")',
        "piracy",
    ),
    (
        "id_adult_portals",
        'web.endpoints.http.html_title: ("Bokep Indo" OR "JAV Sub Indo" OR "Simontok" OR "Nekopoi")',
        "adult",
    ),
]


@dataclass
class CensysRunSummary:
    queries_executed: int = 0
    results_seen: int = 0
    new_targets: int = 0
    skipped_quota: bool = False
    error: str | None = None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _extract_title_from_endpoints(endpoints: Any) -> str:
    if isinstance(endpoints, dict):
        http_obj = endpoints.get("http")
        if isinstance(http_obj, dict) and http_obj.get("html_title"):
            return str(http_obj["html_title"])
        if endpoints.get("html_title"):
            return str(endpoints["html_title"])
    elif isinstance(endpoints, list):
        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            http_obj = ep.get("http")
            if isinstance(http_obj, dict) and http_obj.get("html_title"):
                return str(http_obj["html_title"])
            if ep.get("html_title"):
                return str(ep["html_title"])
    return ""


def _extract_candidates_from_hit(hit: dict[str, Any]) -> list[tuple[str, str, str | None]]:
    """Extract (url, title, ip) tuples from a Censys Platform v3 search hit (hostnames only)."""
    candidates: list[tuple[str, str, str | None]] = []
    seen: set[str] = set()

    def _add(hostname: str, port: Any, title: str, ip: str | None) -> None:
        h = (hostname or "").strip().lower().rstrip(".")
        if not h or "." not in h or _is_ip_literal(h):
            return
        if port not in (None, "", 80, 443, "80", "443"):
            return
        scheme = "http" if str(port) == "80" else "https"
        url = f"{scheme}://{h}"
        if url not in seen:
            seen.add(url)
            candidates.append((url, title, ip))

    # 1. Web property hit (`web_property_v1`, with or without `.resource` wrapper)
    web_obj = hit.get("web_property_v1")
    if isinstance(web_obj, dict):
        res = web_obj.get("resource") if isinstance(web_obj.get("resource"), dict) else web_obj
        hostname = str(res.get("hostname") or res.get("domain") or "")
        port = res.get("port")
        title = _extract_title_from_endpoints(res.get("endpoints"))
        _add(hostname, port, title, None)

    # 2. Host hit (`host_v1`, with or without `.resource` wrapper) — only if DNS names exist
    host_obj = hit.get("host_v1")
    if isinstance(host_obj, dict):
        res = host_obj.get("resource") if isinstance(host_obj.get("resource"), dict) else host_obj
        ip = str(res.get("ip") or "") or None
        dns = res.get("dns") or {}
        names: list[str] = []
        if isinstance(dns, dict):
            for key in ("names",):
                if isinstance(dns.get(key), list):
                    names.extend(str(n) for n in dns[key] if n)
            rev = dns.get("reverse_dns")
            if isinstance(rev, dict) and isinstance(rev.get("names"), list):
                names.extend(str(n) for n in rev["names"] if n)
        if names:
            best_port: Any = 443
            best_title = ""
            for svc in res.get("services") or []:
                if not isinstance(svc, dict):
                    continue
                p = svc.get("port")
                if p in (80, 443, "80", "443"):
                    t = _extract_title_from_endpoints(svc.get("endpoints"))
                    if t or not best_title:
                        best_port = p
                        best_title = t or best_title
            for n in names[:5]:
                _add(n, best_port, best_title, ip)

    return candidates


async def run_censys_collector(
    session: Session,
    queries: list[tuple[str, str, str]] | None = None,
    *,
    max_queries: int = 6,
    page_size: int = 100,
    http_client: httpx.AsyncClient | None = None,
) -> CensysRunSummary:
    """
    Search Censys Platform API v3 (`POST /v3/global/search/query`) using a Personal Access Token
    within the monthly free-tier quota (default 250 queries/month, tracked in `api_quota`).
    """
    settings = get_settings()
    summary = CensysRunSummary()

    if not settings.censys_api_token:
        summary.error = "RADAR_CENSYS_API_TOKEN is not configured"
        return summary

    run = CollectorRun(
        collector="censys",
        params={"max_queries": max_queries, "page_size": page_size},
        status="running",
    )
    session.add(run)
    session.flush()

    qlist = (queries or DEFAULT_CENSYS_QUERIES)[:max_queries]
    headers = {
        "Authorization": f"Bearer {settings.censys_api_token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    req_params = {"organization_id": settings.censys_org_id} if settings.censys_org_id else None

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=25.0)

    try:
        for name, cenql, cat_hint in qlist:
            allowed, reason = check_api_quota(
                session,
                "censys",
                monthly_limit=settings.censys_monthly_limit,
                units=1,
            )
            if not allowed:
                summary.skipped_quota = True
                summary.error = reason
                break

            resp = await client.post(
                CENSYS_V3_SEARCH_ENDPOINT,
                headers=headers,
                params=req_params,
                json={"query": cenql, "page_size": min(max(page_size, 1), 100)},
            )
            if resp.status_code in (402, 429):
                summary.skipped_quota = True
                summary.error = f"Censys quota/rate limit reached (HTTP {resp.status_code})"
                break
            if resp.status_code >= 400:
                raise RuntimeError(f"Censys HTTP {resp.status_code}: {resp.text[:300]}")

            record_api_quota(
                session,
                "censys",
                monthly_limit=settings.censys_monthly_limit,
                units=1,
            )
            summary.queries_executed += 1

            payload = resp.json()
            result_obj = payload.get("result") if isinstance(payload.get("result"), dict) else payload
            hits = result_obj.get("hits") or []

            for hit in hits:
                if not isinstance(hit, dict):
                    continue
                for url, title, ip in _extract_candidates_from_hit(hit):
                    summary.results_seen += 1
                    res = ingest_sighting(
                        session,
                        url,
                        collector="censys",
                        source_ref=name,
                        context={
                            "query_name": name,
                            "title": title,
                            "ip": ip,
                        },
                        category_hint=cat_hint,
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
