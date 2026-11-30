"""Free-tier quota-gated FOFA infrastructure search & favicon-pivot collector (DESIGN.md §4.5)."""

from __future__ import annotations

import base64
import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.collectors.pivots import FAVICON_STOPLIST
from radar.config import get_settings
from radar.core.budget import check_api_quota, record_api_quota
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, Pivot, utcnow

# Queries stick to title/domain/status_code (avoiding body=, which FOFA restricts on lower tiers).
DEFAULT_FOFA_QUERIES: list[tuple[str, str, str]] = [
    (
        "judol_titles",
        '(title="Slot Gacor" || title="Maxwin" || title="Toto 4D" || title="Bandar Togel") && status_code="200"',
        "gambling",
    ),
    (
        "judol_providers",
        '(title="Pragmatic Play" || title="RTP Live" || title="Situs Toto" || title="Slot88") && status_code="200"',
        "gambling",
    ),
    (
        "compromised_id_inst",
        '(domain="ac.id" || domain="go.id" || domain="sch.id") && (title="Slot" || title="Gacor" || title="Togel" || title="Maxwin")',
        "compromised_site",
    ),
    (
        "id_brand_phishing",
        '(title="BRImo" || title="DANA Kaget" || title="Bansos" || title="Livin") && domain!="bri.co.id" && domain!="dana.id" && domain!="bankmandiri.co.id"',
        "phishing",
    ),
    (
        "id_piracy_streaming",
        '(title="LK21" || title="Layarkaca21" || title="Rebahin" || title="Idlix" || title="Otakudesu" || title="Komikcast") && status_code="200"',
        "piracy",
    ),
    (
        "id_adult_portals",
        '(title="Bokep Indo" || title="JAV Sub Indo" || title="Simontok" || title="Nekopoi") && status_code="200"',
        "adult",
    ),
]


@dataclass
class FofaRunSummary:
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


def _fofa_row_to_url(host: str, domain: str, protocol: str, port: str) -> str | None:
    """Convert a FOFA result row to a clean event-eligible http(s) URL (no IPs, no custom ports)."""
    raw_host = (host or "").strip()
    raw_domain = (domain or "").strip().lower()
    proto = (protocol or "").strip().lower()
    port_str = str(port or "").strip()

    # Hackathon forbids non-standard ports in URLs (§5)
    if port_str and port_str not in ("80", "443"):
        return None

    candidate = raw_host
    if candidate and not candidate.startswith(("http://", "https://")):
        scheme = "http" if (proto == "http" or port_str == "80") else "https"
        candidate = f"{scheme}://{candidate}"

    if candidate:
        try:
            parts = urlsplit(candidate)
        except ValueError:
            parts = None
        if parts is not None:
            if parts.port not in (None, 80, 443):
                return None
            hostname = (parts.hostname or "").lower().rstrip(".")
            if hostname and "." in hostname and not _is_ip_literal(hostname):
                scheme = parts.scheme.lower() if parts.scheme.lower() in ("http", "https") else "https"
                path = parts.path if parts.path and parts.path != "/" else ""
                return f"{scheme}://{hostname}{path}"

    # Fallback to domain field when host was an IP
    if raw_domain and "." in raw_domain and not _is_ip_literal(raw_domain):
        scheme = "http" if (proto == "http" or port_str == "80") else "https"
        return f"{scheme}://{raw_domain}"
    return None


def _pending_favicon_queries(session: Session, limit: int) -> list[tuple[str, str, str, Pivot]]:
    if limit <= 0:
        return []
    pivots = (
        session.execute(
            select(Pivot)
            .where(Pivot.type == "favicon_mmh3", Pivot.expansion_status == "pending")
            .order_by(Pivot.id.desc())
            .limit(limit * 2)
        )
        .scalars()
        .all()
    )
    out: list[tuple[str, str, str, Pivot]] = []
    for p in pivots:
        val = (p.value or "").strip()
        if not val or val in FAVICON_STOPLIST:
            continue
        out.append((f"favicon:{val}", f'icon_hash="{val}"', "gambling", p))
        if len(out) >= limit:
            break
    return out


async def run_fofa_collector(
    session: Session,
    queries: list[tuple[str, str, str]] | None = None,
    *,
    max_queries: int = 6,
    size: int = 100,
    include_favicon_pivots: bool = True,
    http_client: httpx.AsyncClient | None = None,
) -> FofaRunSummary:
    """
    Search FOFA (`GET /api/v1/search/all`) within the monthly free-tier quota
    (default 300 queries/month, tracked in `api_quota`).
    """
    settings = get_settings()
    summary = FofaRunSummary()

    if not settings.fofa_key:
        summary.error = "RADAR_FOFA_KEY is not configured"
        return summary

    run = CollectorRun(
        collector="fofa",
        params={"max_queries": max_queries, "size": size},
        status="running",
    )
    session.add(run)
    session.flush()

    endpoint = f"{settings.fofa_base_url.rstrip('/')}/api/v1/search/all"
    plan: list[tuple[str, str, str, Pivot | None]] = [
        (name, q, cat, None) for name, q, cat in (queries or DEFAULT_FOFA_QUERIES)
    ]
    if queries is None and include_favicon_pivots:
        # Reserve up to 2 slots for pending favicon_mmh3 pivots when available
        favs = _pending_favicon_queries(session, limit=min(2, max_queries))
        if favs:
            plan = favs + plan
    plan = plan[:max_queries]

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=25.0)

    try:
        for name, query, cat_hint, pivot_obj in plan:
            allowed, reason = check_api_quota(
                session,
                "fofa",
                monthly_limit=settings.fofa_monthly_limit,
                units=1,
            )
            if not allowed:
                summary.skipped_quota = True
                summary.error = reason
                break

            qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
            params: dict[str, Any] = {
                "key": settings.fofa_key,
                "qbase64": qbase64,
                "fields": "host,domain,protocol,port,title,ip",
                "size": min(max(size, 1), 100),
                "page": 1,
                "full": "false",
            }
            if settings.fofa_email:
                params["email"] = settings.fofa_email

            resp = await client.get(endpoint, params=params)
            if resp.status_code == 429:
                summary.skipped_quota = True
                summary.error = "FOFA rate limited (HTTP 429)"
                break
            if resp.status_code >= 400:
                raise RuntimeError(f"FOFA HTTP {resp.status_code}: {resp.text[:300]}")

            data = resp.json()
            if data.get("error"):
                errmsg = str(data.get("errmsg") or "FOFA API returned error=true")
                low = errmsg.lower()
                if any(k in low for k in ("f-coin", "quota", "limit", "820031", "45012")):
                    summary.skipped_quota = True
                    summary.error = f"FOFA: {errmsg}"
                    break
                raise RuntimeError(f"FOFA API error: {errmsg}")

            record_api_quota(
                session,
                "fofa",
                monthly_limit=settings.fofa_monthly_limit,
                units=1,
            )
            summary.queries_executed += 1
            if pivot_obj is not None:
                pivot_obj.expansion_status = "done"

            for row in data.get("results") or []:
                if not isinstance(row, list) or len(row) < 6:
                    continue
                host, domain, protocol, port, title, ip = (
                    str(row[0] or ""),
                    str(row[1] or ""),
                    str(row[2] or ""),
                    str(row[3] or ""),
                    str(row[4] or ""),
                    str(row[5] or ""),
                )
                url = _fofa_row_to_url(host, domain, protocol, port)
                if not url:
                    continue
                summary.results_seen += 1
                res = ingest_sighting(
                    session,
                    url,
                    collector="fofa",
                    source_ref=name,
                    context={
                        "query_name": name,
                        "title": title,
                        "ip": ip,
                        "protocol": protocol,
                        "port": port,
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
