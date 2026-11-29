"""Bio-link hub expander: heylink.me, linktr.ee, lynk.id, s.id, bio.link, etc. (§4.7)."""

from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from radar.core.intake import ingest_sighting
from radar.db.models import Target

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_HUB_NOISE_DOMAINS = {
    "heylink.me",
    "linktr.ee",
    "lynk.id",
    "bio.link",
    "linkr.bio",
    "taplink.cc",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "cloudflare.com",
    "w3.org",
    "schema.org",
    "apple.com",
    "play.google.com",
}


def extract_hub_outbound_urls(html: str, base_url: str) -> list[str]:
    """Extract outbound candidate links from a bio-link hub page."""
    soup = BeautifulSoup(html, "lxml")
    found: list[str] = []
    seen: set[str] = set()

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
        if cleaned not in seen and not cleaned.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2")):
            seen.add(cleaned)
            found.append(cleaned)

    filtered: list[str] = []
    for u in found:
        low = u.lower()
        if any(f"://{d}" in low or f".{d}/" in low for d in _HUB_NOISE_DOMAINS):
            continue
        filtered.append(u)
    return filtered[:40]


async def expand_hub_target(
    session: Session,
    target: Target,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> int:
    """Fetch a hub_page target passively and ingest its outbound links as new targets."""
    if target.do_not_fetch:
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
