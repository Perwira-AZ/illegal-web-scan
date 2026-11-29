"""Dork syntax translator (Google -> Brave + post-filters) and multi-engine dork sheet URLs (§4.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlencode

_INURL_RE = re.compile(r'inurl:(?:"([^"]+)"|([^\s\)]+))', re.IGNORECASE)
_AFTER_RE = re.compile(r"\bafter:(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)
_SITE_LEADING_DOT_RE = re.compile(r"\bsite:\.([a-z0-9.-]+)", re.IGNORECASE)
_NEG_SITE_RE = re.compile(r"(?:^|\s)-site:\.?([a-z0-9.-]+)", re.IGNORECASE)
_NEG_TERM_RE = re.compile(r"(?:^|\s)-([a-z0-9_.:-]+)", re.IGNORECASE)

DEFAULT_NOISE_EXCLUSION = (
    "-site:detik.com -site:kompas.com -site:cnnindonesia.com -site:liputan6.com "
    "-site:tribunnews.com -site:tempo.co -site:tirto.id -site:suara.com "
    "-site:cnbcindonesia.com -site:kontan.co.id -site:komdigi.go.id -site:ojk.go.id "
    "-berita -polisi -ditangkap -diblokir"
)


@dataclass
class TranslatedDork:
    canonical: str
    brave_query: str
    freshness: str
    url_contains_any: list[str] = field(default_factory=list)


def translate_for_brave(
    canonical: str,
    *,
    freshness: str = "pm",
    append_noise_exclusion: bool = False,
) -> TranslatedDork:
    """
    Translate a canonical Google dork into Brave Search API syntax:
    - Extracts `inurl:` operators into client-side `url_contains_any` post-filters.
    - Strips `after:YYYY-MM-DD` (Brave uses `freshness` query parameter instead).
    - Rewrites `site:.ac.id` -> `site:ac.id`.
    - Rewrites `-site:foo` -> `NOT site:foo` and `-word` -> `NOT word`.
    """
    url_contains: list[str] = []

    def _collect_inurl(match: re.Match[str]) -> str:
        token = match.group(1) or match.group(2) or ""
        token = token.strip()
        if token:
            url_contains.append(token.lower())
        return ""

    q = _INURL_RE.sub(_collect_inurl, canonical)
    q = _AFTER_RE.sub("", q)
    q = _SITE_LEADING_DOT_RE.sub(r"site:\1", q)

    # Clean empty OR groups left behind after stripping inurl: clauses
    for _ in range(4):
        q = re.sub(r"\(\s*(?:OR\s*)*\)", "", q, flags=re.IGNORECASE)
        q = re.sub(r"\(\s*OR\s+", "(", q, flags=re.IGNORECASE)
        q = re.sub(r"\s+OR\s*\)", ")", q, flags=re.IGNORECASE)
        q = re.sub(r"\bOR\s+OR\b", "OR", q, flags=re.IGNORECASE)

    # Convert -site: and -term to Brave's NOT syntax
    q = _NEG_SITE_RE.sub(r" NOT site:\1", q)
    q = _NEG_TERM_RE.sub(r" NOT \1", q)

    if append_noise_exclusion:
        q = f"{q} NOT site:detik.com NOT site:kompas.com NOT site:ojk.go.id NOT berita"

    q = re.sub(r"\s+", " ", q).strip()
    return TranslatedDork(
        canonical=canonical,
        brave_query=q,
        freshness=freshness,
        url_contains_any=sorted(set(url_contains)),
    )


def matches_post_filters(url: str, post_filters: dict | None) -> bool:
    """Evaluate client-side post-filters (e.g. `url_contains_any`) on a candidate URL."""
    if not post_filters:
        return True
    url_l = url.lower()
    contains_any = post_filters.get("url_contains_any") or []
    if contains_any and not any(sub.lower() in url_l for sub in contains_any):
        return False
    excludes_any = post_filters.get("url_excludes_any") or []
    if excludes_any and any(sub.lower() in url_l for sub in excludes_any):
        return False
    return True


def build_engine_links(
    canonical: str,
    *,
    freshness: str = "pm",
    include_noise_exclusion: bool = True,
) -> dict[str, str]:
    """Generate clickable dork-sheet URLs for Google, Bing, Yandex, DuckDuckGo, and Brave."""
    query = canonical
    if include_noise_exclusion and "-site:detik.com" not in query:
        query = f"{query} {DEFAULT_NOISE_EXCLUSION}"

    google_tbs = {"pd": "qdr:d", "pw": "qdr:w", "pm": "qdr:m", "py": "qdr:y"}.get(freshness, "")
    google_params = {"q": query, "gl": "id", "hl": "id"}
    if google_tbs:
        google_params["tbs"] = google_tbs

    brave_tx = translate_for_brave(canonical, freshness=freshness)

    return {
        "google": f"https://www.google.com/search?{urlencode(google_params)}",
        "bing": f"https://www.bing.com/search?{urlencode({'q': query, 'cc': 'ID'})}",
        "yandex": f"https://yandex.com/search/?{urlencode({'text': canonical})}",
        "ddg": f"https://duckduckgo.com/?{urlencode({'q': canonical, 'kl': 'id-id'})}",
        "brave": f"https://search.brave.com/search?{urlencode({'q': brave_tx.brave_query, 'tf': freshness})}",
    }
