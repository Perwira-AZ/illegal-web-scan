"""URL normalization, exact hackathon deduplication, validation, and text normalization (DESIGN.md §5)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract

# Offline PSL extractor including private domains (pages.dev, vercel.app, my.id, etc.)
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

HUB_DOMAINS = {
    "heylink.me",
    "linktr.ee",
    "lynk.id",
    "s.id",
    "bio.link",
    "linkr.bio",
    "taplink.cc",
    "beacons.ai",
}

HUB_VENDOR_SUBDOMAINS = {
    "blog",
    "help",
    "docs",
    "support",
    "status",
    "community",
    "about",
    "api",
    "cdn",
    "assets",
    "static",
    "login",
    "auth",
    "app",
    "dashboard",
    "home",
    "admin",
    "mail",
    "news",
    "press",
    "careers",
    "developer",
    "developers",
}

PLATFORM_SUFFIXES = {
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "github.io",
    "gitlab.io",
    "web.app",
    "firebaseapp.com",
    "sites.google.com",
    "blogspot.com",
    "wordpress.com",
    "storage.googleapis.com",
    "s3.amazonaws.com",
    "r2.dev",
}

INSTITUTIONAL_ID_SUFFIXES = (".ac.id", ".go.id", ".sch.id", ".desa.id", ".or.id")

SOCIAL_PIVOT_HOSTS = {
    "t.me",
    "telegram.me",
    "wa.me",
    "api.whatsapp.com",
    "chat.whatsapp.com",
    "instagram.com",
    "tiktok.com",
    "facebook.com",
    "fb.com",
    "m.facebook.com",
    "x.com",
    "twitter.com",
    "youtube.com",
    "youtu.be",
}

SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "gg.gg",
    "rebrand.ly",
    "s.id",
}

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]")
_AMP_CACHE_RE = re.compile(
    r"^https?://[^/]+\.cdn\.ampproject\.org/[cv]/(s/)?(.+)$",
    re.IGNORECASE,
)


@dataclass
class NormalizedURL:
    raw_url: str
    unwrapped_url: str
    scheme: str
    host: str
    registered_domain: str
    subdomain: str
    tld: str
    path: str
    query: str
    event_key: str
    loose_key: str
    submit_url: str
    target_type: str
    hosting_platform: str | None
    is_social_pivot: bool
    is_valid_event_url: bool
    validation_errors: list[str] = field(default_factory=list)


def registered_domain_of(host: str) -> str:
    """Registrable domain per the PSL, private suffixes included (a.pages.dev and b.pages.dev
    are different sites)."""
    ext = _TLD_EXTRACTOR(host or "")
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else (host or "")


def normalize_text(text: str) -> str:
    """Normalize stylized Unicode (𝐒𝐋𝐎𝐓 -> slot), zero-width chars, and common leetspeak."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    # NFKC turns mathematical bold/italic/sans-serif Unicode letters into ASCII equivalents
    cleaned = unicodedata.normalize("NFKC", cleaned).lower()
    return cleaned


def deobfuscate_slang(text: str) -> str:
    """Return both NFKC-lowercased text and a leetspeak-folded version for slang matching."""
    base = normalize_text(text)
    tokens = re.findall(r"[a-z0-9@]+", base)
    folded = " ".join(tok.translate(_LEET_MAP) if re.search(r"[a-z]", tok) else tok for tok in tokens)
    return f"{base} {folded}".strip()


def unwrap_url(raw_url: str) -> str:
    """Unwrap Google AMP cache and common redirect wrappers before normalization (§5)."""
    url = raw_url.strip()
    if not url:
        return url

    if "://" not in url:
        url = "http://" + url

    # Google AMP cache: https://example-com.cdn.ampproject.org/c/s/example.com/path
    amp_match = _AMP_CACHE_RE.match(url)
    if amp_match:
        is_https = bool(amp_match.group(1))
        rest = amp_match.group(2)
        return ("https://" if is_https else "http://") + rest

    parts = urlsplit(url)
    host_l = (parts.hostname or "").lower()
    qs = parse_qs(parts.query)

    # google.com/url?q=https://...
    if host_l.endswith("google.com") and parts.path == "/url":
        for key in ("q", "url"):
            if key in qs and qs[key]:
                candidate = qs[key][0].strip()
                if candidate.startswith(("http://", "https://")):
                    return candidate

    # l.facebook.com/l.php?u=https://... or l.instagram.com/?u=...
    if host_l in {"l.facebook.com", "lm.facebook.com", "l.instagram.com"}:
        if "u" in qs and qs["u"]:
            candidate = unquote(qs["u"][0].strip())
            if candidate.startswith(("http://", "https://")):
                return candidate

    return url


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _detect_target_type(
    host: str,
    registered_domain: str,
    subdomain: str,
    path: str,
    platform_suffixes: set[str] | None = None,
) -> tuple[str, str | None]:
    platforms = platform_suffixes or PLATFORM_SUFFIXES

    if host in HUB_DOMAINS or (
        registered_domain in HUB_DOMAINS and subdomain not in HUB_VENDOR_SUBDOMAINS
    ):
        hub = host if host in HUB_DOMAINS else registered_domain
        return ("hub_page", hub)

    if host in SHORTENER_HOSTS:
        return ("redirector", host)

    for suffix in platforms:
        if host == suffix or host.endswith("." + suffix):
            return ("platform_hosted", suffix)

    if any(host.endswith(sfx) for sfx in INSTITUTIONAL_ID_SUFFIXES) and path:
        return ("compromised_path", None)

    if subdomain and subdomain != "www":
        return ("subdomain", None)

    return ("dedicated_domain", None)


def normalize_url(
    raw_url: str,
    *,
    platform_suffixes: set[str] | None = None,
    prefer_https: bool = True,
) -> NormalizedURL:
    """
    Apply exact IMPHNEN hackathon normalization (§5):
      1. Add http:// if no scheme.
      2. Host: lowercase, strip ONE leading 'www.', strip trailing '.'.
      3. Path: preserve case, strip trailing '/'.
      4. event_key = host + path (scheme, query, fragment dropped).
      5. loose_key = punycode host + percent-decoded, //-collapsed path without index.html/php.
    """
    raw = (raw_url or "").strip()
    unwrapped = unwrap_url(raw)
    has_scheme = "://" in unwrapped
    to_parse = unwrapped if has_scheme else f"http://{unwrapped}"

    errors: list[str] = []
    try:
        parts = urlsplit(to_parse)
    except ValueError as exc:
        return NormalizedURL(
            raw_url=raw,
            unwrapped_url=unwrapped,
            scheme="",
            host="",
            registered_domain="",
            subdomain="",
            tld="",
            path="",
            query="",
            event_key="",
            loose_key="",
            submit_url="",
            target_type="dedicated_domain",
            hosting_platform=None,
            is_social_pivot=False,
            is_valid_event_url=False,
            validation_errors=[f"unparseable URL: {exc}"],
        )

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        errors.append(f"invalid scheme: {scheme}")

    # Check userinfo & port on netloc
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        errors.append("userinfo (user:pass@) not allowed")

    try:
        port = parts.port
    except ValueError:
        port = -1
    if port is not None:
        errors.append(f"explicit port not allowed: {port}")

    raw_host = (parts.hostname or "").lower().rstrip(".")
    # Strip exactly ONE leading www.
    if raw_host.startswith("www."):
        host = raw_host[4:]
    else:
        host = raw_host

    if not host:
        errors.append("missing host")
    elif host == "localhost" or host.endswith(".localhost"):
        errors.append("localhost not allowed")
    elif _is_ip_host(host):
        errors.append("IP address host not allowed")
    elif "." not in host:
        errors.append("host has no TLD")

    # Preserve path case, strip trailing slashes (empty if root '/')
    path = parts.path or ""
    if path == "/":
        path = ""
    else:
        path = path.rstrip("/")

    # event_key: host + path (case preserved on path, no scheme/query/fragment)
    event_key = f"{host}{path}"

    # loose_key: IDN punycode host + decoded, collapsed slashes, strip index.html/php
    try:
        puny_host = host.encode("idna").decode("ascii") if host else ""
    except UnicodeError:
        puny_host = host
    loose_path = unquote(path)
    loose_path = re.sub(r"/{2,}", "/", loose_path)
    loose_path = re.sub(r"/index\.(html?|php)$", "", loose_path, flags=re.IGNORECASE)
    loose_path = loose_path.rstrip("/")
    loose_key = f"{puny_host}{loose_path}"

    # Domain decomposition via PSL (private domains included)
    ext = _TLD_EXTRACTOR(host)
    tld = ext.suffix
    if ext.domain and ext.suffix:
        registered_domain = f"{ext.domain}.{ext.suffix}"
    else:
        registered_domain = host
    subdomain = ext.subdomain

    # Social / messaging pivot check
    is_social = host in SOCIAL_PIVOT_HOSTS or registered_domain in SOCIAL_PIVOT_HOSTS

    target_type, hosting_platform = _detect_target_type(
        host, registered_domain, subdomain, path, platform_suffixes
    )

    # Build submit_url: preserve original scheme if http/https, otherwise https
    out_scheme = scheme if scheme in ("http", "https") else ("https" if prefer_https else "http")
    if not has_scheme and prefer_https:
        out_scheme = "https"
    submit_url = f"{out_scheme}://{host}{path}" if host else ""

    if len(submit_url) > 300:
        errors.append(f"URL exceeds 300 chars ({len(submit_url)})")

    if any(ch.isspace() for ch in submit_url):
        errors.append("URL contains whitespace")

    return NormalizedURL(
        raw_url=raw,
        unwrapped_url=unwrapped,
        scheme=out_scheme,
        host=host,
        registered_domain=registered_domain,
        subdomain=subdomain,
        tld=tld,
        path=path,
        query=parts.query or "",
        event_key=event_key,
        loose_key=loose_key,
        submit_url=submit_url,
        target_type=target_type,
        hosting_platform=hosting_platform,
        is_social_pivot=is_social,
        is_valid_event_url=len(errors) == 0 and not is_social,
        validation_errors=errors,
    )


def validate_submission_url(url: str) -> tuple[bool, list[str]]:
    """Export-gate validator matching DESIGN.md §5."""
    norm = normalize_url(url)
    errs = list(norm.validation_errors)
    if norm.is_social_pivot:
        errs.append("social/messaging link cannot be submitted as a website target")
    if "?" in url or "#" in url:
        # Exported submit_url must not carry query or fragment
        errs.append("submit_url should not contain query or fragment")
    return (len(errs) == 0, errs)
