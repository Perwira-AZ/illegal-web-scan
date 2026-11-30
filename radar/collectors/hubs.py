"""Bio-link hub expander: heylink.me, linktr.ee, lynk.id, s.id, bio.link, etc. (§4.7)."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from radar.core.intake import ingest_sighting
from radar.core.normalize import HUB_DOMAINS, SHORTENER_HOSTS, registered_domain_of
from radar.db.models import Target

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|avif|woff2?|ttf|eot|otf|mp4|webm|pdf|xml|json)$",
    re.IGNORECASE,
)
_HUB_NOISE_DOMAINS = (
    HUB_DOMAINS
    | SHORTENER_HOSTS
    | {
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "cloudflare.com",
        "w3.org",
        "schema.org",
        "apple.com",
        "play.google.com",
        "gravatar.com",
        "sentry.io",
        "stripe.com",
    }
)


def _is_noise_or_same_hub(url: str, base_site: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    if parts.scheme.lower() not in ("http", "https"):
        return True
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        return True
    if parts.path and _STATIC_ASSET_EXT_RE.search(parts.path):
        return True
    site = registered_domain_of(host)
    if base_site and site == base_site:
        return True
    if any(host == d or host.endswith("." + d) or site == d for d in _HUB_NOISE_DOMAINS):
        return True
    return False


def extract_hub_outbound_urls(html: str, base_url: str) -> list[str]:
    """Extract outbound candidate links from a bio-link hub page (never same-hub or vendor links)."""
    soup = BeautifulSoup(html, "lxml")
    found: list[str] = []
    seen: set[str] = set()

    try:
        base_host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
    except ValueError:
        base_host = ""
    base_site = registered_domain_of(base_host) if base_host else ""

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        full = urljoin(base_url, href)
        if full.startswith(("http://", "https://")) and full not in seen:
            seen.add(full)
            found.append(full)

    # Also catch JSON-embedded link lists common in Linktree/Heylink hydration blobs
    for match in _URL_IN_TEXT_RE.findall(html):
        cleaned = match.rstrip("\\\",;.)")
        if cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)

    filtered = [u for u in found if not _is_noise_or_same_hub(u, base_site)]
    return filtered[:25]


async def expand_hub_target(
    session: Session,
    target: Target,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> int:
    """Fetch a hub_page target passively and ingest its outbound links as new targets."""
    if target.do_not_fetch or target.first_source == "hub_expand" or target.target_type != "hub_page":
        return 0

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=15.0,
        follow_redirects=True,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
            ),
            "Accept-Language": "id-ID,id;q=0.9,en;q=0.8",
        },
    )
    try:
        resp = await client.get(target.submit_url)
        if resp.status_code >= 400:
            return 0
        links = extract_hub_outbound_urls(resp.text, str(resp.url))
        created = 0
        for link in links:
            res = ingest_sighting(
                session,
                link,
                collector="hub_expand",
                source_ref=f"hub:{target.id}",
                context={"parent_hub": target.submit_url},
                category_hint=target.category or "gambling",
                priority=65,
            )
            if res.status == "created":
                created += 1
        return created
    finally:
        if own_client:
            await client.aclose()
