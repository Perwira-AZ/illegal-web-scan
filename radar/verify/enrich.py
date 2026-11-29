"""Stage 1 passive enrichment: DNS-over-HTTPS, RDAP, CDN detection, reference lists (§6.2)."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.db.models import ReferenceList, Target, utcnow

# Known CDN IP prefixes & CNAME/NS keywords (never pivot on CDN IPs per §4.6)
_CDN_CNAME_MARKERS = (
    "cloudflare",
    "fastly",
    "akamai",
    "cloudfront",
    "pages.dev",
    "vercel-dns",
    "netlify",
    "azureedge",
    "googleusercontent",
    "incapdns",
    "ddos-guard",
)

_CLOUDFLARE_V4_PREFIXES = (
    "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.",
    "104.23.", "104.24.", "104.25.", "104.26.", "104.27.", "172.64.", "172.65.",
    "172.66.", "172.67.", "162.158.", "162.159.", "188.114.",
)


class DohUnavailableError(RuntimeError):
    """The DNS-over-HTTPS resolver could not be reached; retry later instead of marking dead."""


async def _doh_query(client: httpx.AsyncClient, host: str, rtype: str) -> list[str] | None:
    """Return answers (possibly empty for NXDOMAIN/no records), or None if the resolver failed."""
    settings = get_settings()
    try:
        resp = await client.get(
            settings.doh_url,
            params={"name": host, "type": rtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        # 0 = NOERROR, 3 = NXDOMAIN: both are real answers. Anything else (SERVFAIL…) is a failure.
        if data.get("Status") not in (0, 3):
            return None
        return [str(ans.get("data", "")).rstrip(".") for ans in (data.get("Answer") or []) if ans.get("data")]
    except Exception:
        return None


async def _rdap_lookup(client: httpx.AsyncClient, registered_domain: str) -> tuple[datetime | None, str | None]:
    """Query public RDAP aggregator for domain registration date and registrar."""
    try:
        resp = await client.get(
            f"https://rdap.org/domain/{registered_domain}",
            headers={"Accept": "application/rdap+json"},
            follow_redirects=True,
        )
        if resp.status_code != 200:
            return (None, None)
        data = resp.json()

        created_at: datetime | None = None
        for ev in data.get("events") or []:
            if ev.get("eventAction") in ("registration", "created"):
                raw_dt = ev.get("eventDate")
                if raw_dt:
                    try:
                        created_at = datetime.fromisoformat(raw_dt.replace("Z", "+00:00"))
                        if created_at.tzinfo is None:
                            created_at = created_at.replace(tzinfo=UTC)
                    except ValueError:
                        pass
                break

        registrar: str | None = None
        for ent in data.get("entities") or []:
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1:
                    for item in vcard[1]:
                        if isinstance(item, list) and item and item[0] == "fn" and len(item) >= 4:
                            registrar = str(item[3])
                            break
                if registrar:
                    break
        return (created_at, registrar)
    except Exception:
        return (None, None)


def _detect_cdn(ips: list[str], cnames: list[str], nameservers: list[str]) -> bool:
    for ip in ips:
        if any(ip.startswith(p) for p in _CLOUDFLARE_V4_PREFIXES):
            return True
    combined = " ".join(cnames + nameservers).lower()
    return any(marker in combined for marker in _CDN_CNAME_MARKERS)


async def enrich_target(
    session: Session,
    target: Target,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> Target:
    """Run passive Stage 1 enrichment on a target (DoH DNS, RDAP, CDN, TrustPositif ref list)."""
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=12.0)
    try:
        answers = [
            await _doh_query(client, target.host, "A"),
            await _doh_query(client, target.host, "AAAA"),
            await _doh_query(client, target.host, "CNAME"),
            await _doh_query(client, target.registered_domain, "NS"),
        ]
        if answers[0] is None and answers[1] is None and answers[2] is None:
            # Resolver down or rate-limited: raising lets the job retry with backoff
            raise DohUnavailableError(f"DNS-over-HTTPS lookups failed for {target.host}")
        a_recs, aaaa_recs, cname_recs, ns_recs = (a or [] for a in answers)

        ips = [r for r in (a_recs + aaaa_recs) if r and not any(c.isalpha() for c in r.replace(":", ""))]
        # Keep valid IPv4/IPv6 strings from A/AAAA
        if not ips and (a_recs or aaaa_recs):
            ips = [r for r in (a_recs + aaaa_recs) if "." in r or ":" in r]

        target.ips = ips
        target.nameservers = ns_recs
        target.resolves = bool(ips or cname_recs)
        target.is_cdn = _detect_cdn(ips, cname_recs, ns_recs)

        if not target.resolves:
            target.liveness = "dead"
            target.last_checked_at = utcnow()

        # RDAP (reuse cached values from sibling target on same registered_domain if available)
        if target.domain_created_at is None:
            sibling = session.execute(
                select(Target).where(
                    Target.registered_domain == target.registered_domain,
                    Target.domain_created_at.is_not(None),
                )
            ).scalars().first()
            if sibling is not None:
                target.domain_created_at = sibling.domain_created_at
                target.registrar = sibling.registrar
            else:
                created_at, registrar = await _rdap_lookup(client, target.registered_domain)
                target.domain_created_at = created_at
                target.registrar = registrar

        # Reference list check: TrustPositif (if loaded)
        tp_exists = session.execute(
            select(ReferenceList.id).where(ReferenceList.list_name == "trustpositif").limit(1)
        ).first()
        if tp_exists is not None:
            listed = session.execute(
                select(ReferenceList.id).where(
                    ReferenceList.list_name == "trustpositif",
                    ReferenceList.value.in_([target.host, target.registered_domain]),
                )
            ).first()
            target.trustpositif_status = "listed" if listed else "not_listed"

        session.flush()
        return target
    finally:
        if own_client:
            await client.aclose()
