"""Stage 0 safety gate and polite rate limiting (DESIGN.md §6.1 & §10)."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from urllib.parse import unquote, urlsplit

from radar.core.normalize import (
    HUB_DOMAINS,
    HUB_VENDOR_SUBDOMAINS,
    INSTITUTIONAL_ID_SUFFIXES,
    NormalizedURL,
    normalize_text,
)

# Patterns that must NEVER be fetched or opened (webshells, admin panels, dumps, binaries)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"cpanel|whm|phpmyadmin|pma|adminer|wp-admin|elfinder|filemanager|file-manager|"
    r"webshell|shell|wso|alfa|b374k|r57|c99|backdoor|cmd|eval-stdin|phpunit|"
    r"backup|db_dump|dump|sqlbuddy|\.git|\.env|\.htaccess|config\.php\.bak"
    r")(?:/|\.php|$)",
    re.IGNORECASE,
)

_BINARY_OR_DUMP_EXT_RE = re.compile(
    r"\.(?:apk|exe|msi|bat|ps1|sh|zip|rar|7z|tar|gz|tgz|sql|env|bak|old|dump|sqlite|db|mdb|csv|xlsx?)$",
    re.IGNORECASE,
)

# Static images/stylesheets/scripts/fonts are never submittable web pages — skip at intake
_STATIC_WEB_ASSET_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|ico|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|wav)$",
    re.IGNORECASE,
)

# Ephemeral hosting platforms excluded from intake because operators/hosts frequently flip or
# redirect them to clean legal sites between submission and judging.
_EXCLUDED_EPHEMERAL_PLATFORMS = {"pages.dev"}

# Corporate / utility paths on bio-link hub root domains (e.g. beacons.ai/i/blog/..., s.id/docapi)
_HUB_VENDOR_PATH_RE = re.compile(
    r"^/(?:i|s|cdn-cgi|blog|help|docs|support|about|terms|privacy|privacy-policy|pricing|plans"
    r"|login|signin|signup|register|auth|account|dashboard|contact|faq|careers|press|legal"
    r"|report-violation|docapi|docap|nwsltr|api|assets|static)(?:/|$)",
    re.IGNORECASE,
)

_LEGIT_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:wp-login\.php|administrator|sso|oauth|signin|login|portal/login|user/login)(?:/|$)",
    re.IGNORECASE,
)

_GAMBLING_CONTEXT_RE = re.compile(
    r"\b(?:slot|gacor|togel|toto|maxwin|rtp|judol|judi|sbobet|casino|mahjong|zeus|scatter|parlay|bandar)\b",
    re.IGNORECASE,
)


@dataclass
class SafetyVerdict:
    allow_ingest: bool
    do_not_fetch: bool
    do_not_submit: bool
    reason: str | None = None
    manual_check: str | None = None


def evaluate_safety_gate(
    norm: NormalizedURL,
    *,
    context_text: str = "",
    never_submit_domains: set[str] | None = None,
    official_brand_domains: set[str] | None = None,
) -> SafetyVerdict:
    """
    Stage 0 safety gate (§6.1):
    - Block webshells, admin panels, file managers, data dumps, and binary downloads
      -> `do_not_fetch=True`, `do_not_submit=True`, check=`SENSITIVE_DO_NOT_OPEN`.
    - Block login endpoints of legitimate institutional/official hosts.
    - Exclude `never_submit` and `official_brand_domains` UNLESS it is a specific
      injected path on a legitimate host with gambling context.
    """
    never_submit = never_submit_domains or set()
    official_brands = official_brand_domains or set()
    path = norm.path or ""

    # 1. Binary / dump file downloads
    if path and _BINARY_OR_DUMP_EXT_RE.search(path):
        return SafetyVerdict(
            allow_ingest=True,
            do_not_fetch=True,
            do_not_submit=True,
            reason=f"blocked file/dump download extension in path: {path}",
            manual_check="SENSITIVE_DO_NOT_OPEN",
        )

    # 2. Webshells, file managers, admin panels, exposed secrets
    if path and _SENSITIVE_PATH_RE.search(path):
        return SafetyVerdict(
            allow_ingest=True,
            do_not_fetch=True,
            do_not_submit=True,
            reason=f"sensitive admin/webshell/dump path pattern: {path}",
            manual_check="SENSITIVE_DO_NOT_OPEN",
        )

    is_institutional = any(norm.host.endswith(sfx) for sfx in INSTITUTIONAL_ID_SUFFIXES)
    is_never_submit = (
        norm.host in never_submit or norm.registered_domain in never_submit
    )
    is_official_brand = (
        norm.host in official_brands or norm.registered_domain in official_brands
    )

    # 3. Legitimate system login endpoint on institutional or official domain
    if (is_institutional or is_official_brand or is_never_submit) and path:
        if _LEGIT_LOGIN_PATH_RE.search(path):
            return SafetyVerdict(
                allow_ingest=True,
                do_not_fetch=True,
                do_not_submit=True,
                reason=f"legitimate system login endpoint on {norm.host}",
                manual_check="SENSITIVE_DO_NOT_OPEN",
            )

    # 4. Never-submit and official brand root exclusion (compromised-path exception)
    if is_never_submit or is_official_brand:
        has_gambling_ctx = bool(_GAMBLING_CONTEXT_RE.search(normalize_text(context_text)))
        if path and has_gambling_ctx:
            # Compromised path candidate on an otherwise legitimate domain
            return SafetyVerdict(allow_ingest=True, do_not_fetch=False, do_not_submit=False)
        return SafetyVerdict(
            allow_ingest=False,
            do_not_fetch=True,
            do_not_submit=True,
            reason=f"excluded domain ({norm.registered_domain})",
        )

    # 5. Institutional root with no path -> never submit bare institutional homepage
    if is_institutional and not path:
        return SafetyVerdict(
            allow_ingest=False,
            do_not_fetch=True,
            do_not_submit=True,
            reason="institutional root domain without injected path",
        )

    # 6. Bio-link hub vendor corporate pages (e.g. blog.s.id, cdn.s.id, beacons.ai/i/..., bare s.id root)
    if norm.registered_domain in HUB_DOMAINS:
        if (
            norm.subdomain in HUB_VENDOR_SUBDOMAINS
            or (not norm.subdomain and (not path or _HUB_VENDOR_PATH_RE.search(path)))
        ):
            return SafetyVerdict(
                allow_ingest=False,
                do_not_fetch=True,
                do_not_submit=True,
                reason=f"hub vendor corporate/root page ({norm.host}{path})",
            )

    # 7. Static web assets (images, CSS, JS, fonts, media) are never submittable pages
    if path and _STATIC_WEB_ASSET_EXT_RE.search(path):
        return SafetyVerdict(
            allow_ingest=False,
            do_not_fetch=True,
            do_not_submit=True,
            reason=f"static web asset URL: {path}",
        )

    # 8. Excluded ephemeral platforms (e.g. *.pages.dev) that frequently redirect to legal sites
    # before judges inspect them
    if (
        norm.hosting_platform in _EXCLUDED_EPHEMERAL_PLATFORMS
        or norm.host in _EXCLUDED_EPHEMERAL_PLATFORMS
        or any(norm.host.endswith("." + p) for p in _EXCLUDED_EPHEMERAL_PLATFORMS)
    ):
        plat = norm.hosting_platform or norm.registered_domain or norm.host
        return SafetyVerdict(
            allow_ingest=False,
            do_not_fetch=True,
            do_not_submit=True,
            reason=f"excluded ephemeral platform ({plat})",
        )

    return SafetyVerdict(allow_ingest=True, do_not_fetch=False, do_not_submit=False)


_PRIVATE_HOSTNAMES = {"localhost", "metadata", "metadata.google.internal"}


def check_fetch_url_safety(url: str) -> str | None:
    """
    Check a URL the fetcher is about to load: the target itself, every redirect hop, and
    every browser navigation. Stage 0 only sees the submitted URL, so a redirect to a
    webshell, a dump, a binary download or an internal address would otherwise be fetched.

    Returns None when safe, or a reason string when the load must be blocked.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return f"unparseable URL: {url[:200]}"
    if parts.scheme not in ("http", "https"):
        return f"non-http scheme: {parts.scheme}"

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return "missing host"
    if host in _PRIVATE_HOSTNAMES or host.endswith((".internal", ".local", ".localhost")):
        return f"internal host: {host}"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:
            # Single-label names resolve to Docker services (postgres, web) on the compose network
            return f"single-label internal host: {host}"
    else:
        if not ip.is_global:
            return f"non-public IP: {host}"

    path = unquote(parts.path or "")
    if path and _BINARY_OR_DUMP_EXT_RE.search(path):
        return f"binary/dump download: {path[:200]}"
    if path and _SENSITIVE_PATH_RE.search(path):
        return f"sensitive admin/webshell/dump path: {path[:200]}"
    return None


class HostRateLimiter:
    """
    Enforces DESIGN.md §6.1 politeness for one verifier process:
    - At least `min_interval_s` (default 10 s) between verifications of the same host.
    - At most `max_daily_loads` (default 50) page loads per host per day.
    - At most `max_concurrent` (default 3) verifications running at once.

    The interval applies between targets, not between the 2–4 profile loads of one target,
    so verifying one URL stays a single short burst.
    """

    def __init__(
        self,
        min_interval_s: float = 10.0,
        max_daily_loads: int = 50,
        max_concurrent: int = 3,
    ) -> None:
        self.min_interval_s = min_interval_s
        self.max_daily_loads = max_daily_loads
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._next_slot: dict[str, float] = {}
        self._daily_counts: dict[tuple[str, date], int] = defaultdict(int)
        self._lock = asyncio.Lock()

    def can_fetch_today(self, host: str, loads: int = 1) -> bool:
        return self._daily_counts[(host.lower(), date.today())] + loads <= self.max_daily_loads

    def record_loads(self, host: str, loads: int = 1) -> None:
        self._daily_counts[(host.lower(), date.today())] += loads

    async def acquire(self, host: str) -> bool:
        """Wait for the host's politeness slot and a concurrency slot. False if the daily cap is hit."""
        key = host.lower()
        await self._semaphore.acquire()
        try:
            async with self._lock:
                if not self.can_fetch_today(key):
                    self._semaphore.release()
                    return False
                # Reserve the slot inside the lock so two callers can't pick the same one
                now = time.monotonic()
                slot = max(now, self._next_slot.get(key, now))
                self._next_slot[key] = slot + self.min_interval_s
            wait_s = slot - now
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            return True
        except BaseException:
            self._semaphore.release()
            raise

    def release(self) -> None:
        self._semaphore.release()
