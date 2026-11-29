"""Stage 2 browser verifier: quick probe + Playwright 3 lazy profiles + evidence capture (§6.3)."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import mmh3
from bs4 import BeautifulSoup
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.normalize import normalize_text
from radar.core.safety import check_fetch_url_safety
from radar.db.models import Fetch, Target, utcnow

_CHALLENGE_MARKERS = (
    "just a moment...",
    "checking your browser",
    "cf-browser-verification",
    "cf-challenge",
    "attention required! | cloudflare",
    "verify you are human",
    "captcha",
    "ddos-guard",
    "access denied",
)

_PARKED_MARKERS = (
    "domain is for sale",
    "buy this domain",
    "sedoparking",
    "dan.com",
    "afternic",
    "godaddy.com/domainsearch",
    "this domain is parked",
    "future home of something quite cool",
    "coming soon",
    "account suspended",
    "welcome to nginx!",
    "apache2 ubuntu default page",
)

_ANALYTICS_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{5,10}|UA-\d{4,10}-\d+)\b")
_SENSITIVE_FIELD_RE = re.compile(
    r"(?:pass|pin|otp|nik|ktp|card|cvv|rekening|saldo|token|mpin|userid|username)",
    re.IGNORECASE,
)
_WA_RE = re.compile(r"(?:wa\.me|api\.whatsapp\.com/send\?phone=)([0-9+]{8,16})", re.IGNORECASE)
_TG_RE = re.compile(r"t\.me/([a-zA-Z0-9_]{4,40})", re.IGNORECASE)
_TAWK_RE = re.compile(r"embed\.tawk\.to/([a-zA-Z0-9]+/[a-zA-Z0-9]+)", re.IGNORECASE)
_LIVECHAT_RE = re.compile(r"license\s*[:=]\s*[\"']?(\d{6,10})", re.IGNORECASE)


@dataclass
class ParsedPage:
    title: str = ""
    meta_description: str = ""
    lang: str = ""
    canonical_url: str = ""
    amphtml_url: str = ""
    text_excerpt: str = ""
    forms: list[dict[str, Any]] = field(default_factory=list)
    outbound_domains: list[str] = field(default_factory=list)
    outbound_links: list[str] = field(default_factory=list)
    script_domains: list[str] = field(default_factory=list)
    widgets: dict[str, list[str]] = field(default_factory=dict)
    analytics_ids: list[str] = field(default_factory=list)
    apk_links: list[str] = field(default_factory=list)
    has_hidden_links: bool = False
    is_challenge: bool = False
    is_parked: bool = False
    dom_simhash: str = ""


def compute_dom_simhash(html: str) -> str:
    """Compute a lightweight 64-bit SimHash over HTML tag+class structure for template clustering."""
    tokens = re.findall(r"<([a-z0-9]+)[^>]*?(?:class=[\"']([^\"']{1,60})[\"'])?", html.lower())
    if not tokens:
        return ""
    bits = [0] * 64
    for tag, cls in tokens[:800]:
        feat = f"{tag}:{cls.strip()}"
        h = int.from_bytes(hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest(), "big")
        for i in range(64):
            bits[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i, v in enumerate(bits):
        if v >= 0:
            out |= 1 << i
    return f"{out:016x}"


def parse_html_evidence(html: str, final_url: str, *, status_code: int | None = None) -> ParsedPage:
    """Extract structured signals, forms, widgets, analytics, APK links, and challenge/parked markers."""
    parsed = ParsedPage()
    if not html:
        return parsed

    soup = BeautifulSoup(html, "lxml")
    base_host = (urlsplit(final_url).hostname or "").lower()

    if soup.title and soup.title.string:
        parsed.title = soup.title.string.strip()[:500]
    if soup.html and soup.html.get("lang"):
        parsed.lang = str(soup.html.get("lang"))[:32]

    meta_desc = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if meta_desc and meta_desc.get("content"):
        parsed.meta_description = str(meta_desc.get("content")).strip()[:1000]

    for link in soup.find_all("link", href=True):
        rels = [r.lower() for r in (link.get("rel") or [])]
        href = urljoin(final_url, str(link["href"]).strip())
        if "canonical" in rels and not parsed.canonical_url:
            parsed.canonical_url = href
        if "amphtml" in rels and not parsed.amphtml_url:
            parsed.amphtml_url = href

    # Hidden gambling links check (H3)
    for tag in soup.find_all(style=True):
        style = str(tag.get("style", "")).lower().replace(" ", "")
        if "display:none" in style or "visibility:hidden" in style or "left:-999" in style:
            txt = normalize_text(tag.get_text(" ", strip=True))
            if any(w in txt for w in ("slot", "gacor", "togel", "toto", "maxwin", "rtp")):
                parsed.has_hidden_links = True
                break

    # Forms & credential fields (F2)
    for form in soup.find_all("form")[:10]:
        fields = []
        has_sensitive = False
        for inp in form.find_all(["input", "select", "textarea"]):
            itype = str(inp.get("type", "text")).lower()
            name = str(inp.get("name") or inp.get("id") or inp.get("placeholder") or "")
            if itype == "password" or _SENSITIVE_FIELD_RE.search(name):
                has_sensitive = True
            fields.append({"type": itype, "name": name[:80]})
        parsed.forms.append(
            {
                "action": str(form.get("action") or "")[:200],
                "method": str(form.get("method") or "get").lower(),
                "has_sensitive": has_sensitive,
                "fields": fields[:20],
            }
        )

    # Links, APK links, widgets
    outbound_domains: set[str] = set()
    outbound_links: list[str] = []
    apk_links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = urljoin(final_url, str(a["href"]).strip())
        if not href.startswith(("http://", "https://")):
            continue
        h = (urlsplit(href).hostname or "").lower()
        if h and h != base_host:
            outbound_domains.add(h)
            if len(outbound_links) < 50:
                outbound_links.append(href)
        low = href.lower()
        if ".apk" in low or any(
            d in low for d in ("mediafire.com/file", "sfile.mobi/", "apkpure")
        ):
            apk_links.append(href)

    parsed.outbound_domains = sorted(outbound_domains)[:40]
    parsed.outbound_links = outbound_links
    parsed.apk_links = sorted(set(apk_links))[:15]

    script_domains: set[str] = set()
    for sc in soup.find_all("script", src=True):
        src = urljoin(final_url, str(sc["src"]).strip())
        sh = (urlsplit(src).hostname or "").lower()
        if sh and sh != base_host:
            script_domains.add(sh)
    parsed.script_domains = sorted(script_domains)[:40]

    # Widgets & analytics IDs
    widgets: dict[str, list[str]] = {}
    wa_hits = sorted(set(_WA_RE.findall(html)))
    if wa_hits:
        widgets["whatsapp"] = wa_hits[:5]
    tg_hits = sorted(set(_TG_RE.findall(html)))
    if tg_hits:
        widgets["telegram"] = tg_hits[:5]
    tawk_hits = sorted(set(_TAWK_RE.findall(html)))
    if tawk_hits:
        widgets["tawk"] = tawk_hits[:5]
    lc_hits = sorted(set(_LIVECHAT_RE.findall(html)))
    if lc_hits:
        widgets["livechat"] = lc_hits[:5]
    parsed.widgets = widgets
    parsed.analytics_ids = sorted(set(_ANALYTICS_RE.findall(html)))[:10]

    # Visible text (strip script/style)
    for bad in soup(["script", "style", "noscript"]):
        bad.decompose()
    text = " ".join(soup.get_text(" ", strip=True).split())
    parsed.text_excerpt = text[:20_000]

    combined_low = f"{parsed.title} {parsed.text_excerpt[:2000]}".lower()
    if (status_code in (403, 429, 503) and len(parsed.text_excerpt) < 1500) or any(
        m in combined_low for m in _CHALLENGE_MARKERS
    ):
        parsed.is_challenge = True
    if len(parsed.text_excerpt) < 1500 and any(m in combined_low for m in _PARKED_MARKERS):
        parsed.is_parked = True

    parsed.dom_simhash = compute_dom_simhash(html)
    return parsed


def save_html_artifact(html: str, evidence_dir: Path) -> tuple[str, str]:
    raw = html.encode("utf-8", errors="replace")
    sha = hashlib.sha256(raw).hexdigest()
    out_dir = evidence_dir / "html"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{sha}.html.gz"
    if not out_path.exists():
        with gzip.open(out_path, "wb") as gz:
            gz.write(raw)
    return sha, str(out_path)


def compute_favicon_hashes(data: bytes) -> tuple[str, str]:
    import base64

    b64 = base64.encodebytes(data)
    h_mmh3 = str(mmh3.hash(b64))
    h_sha256 = hashlib.sha256(data).hexdigest()
    return h_mmh3, h_sha256


def compute_text_similarity(text_a: str, text_b: str) -> float:
    """Jaccard token similarity between two profile excerpts for cloaking detection (§6.3)."""
    toks_a = set(re.findall(r"[a-z0-9]{3,}", normalize_text(text_a)))
    toks_b = set(re.findall(r"[a-z0-9]{3,}", normalize_text(text_b)))
    if not toks_a and not toks_b:
        return 1.0
    if not toks_a or not toks_b:
        return 0.0
    return len(toks_a & toks_b) / len(toks_a | toks_b)


def detect_cloaking(fetches: list[Fetch], snippet_text: str = "") -> tuple[bool, bool]:
    """
    Derive `(cloaking_detected, judge_visible)` per DESIGN.md §6.3:
    - `cloaking_detected`: profiles differ materially (similarity < 0.35), OR search snippet
      had gambling terms while direct loads have none.
    - `judge_visible`: illegal/non-empty content shows on `desktop_direct` or `mobile_direct`.
    """
    gambling_re = re.compile(
        r"\b(?:slot|gacor|togel|toto|maxwin|rtp|judol|bandar|pragmatic|sbobet|deposit|qris)\b",
        re.IGNORECASE,
    )
    by_profile = {f.profile: f for f in fetches if not f.error}
    direct = [by_profile[p] for p in ("desktop_direct", "mobile_direct", "http_probe") if p in by_profile]
    google_f = by_profile.get("mobile_google")

    direct_has_gambling = any(
        bool(gambling_re.search(f"{f.title or ''} {f.text_excerpt or ''}"))
        for f in direct
    )
    google_has_gambling = bool(
        google_f and gambling_re.search(f"{google_f.title or ''} {google_f.text_excerpt or ''}")
    )
    snippet_has_gambling = bool(snippet_text and gambling_re.search(snippet_text))

    cloaking = False
    if google_f and direct:
        sim = compute_text_similarity(direct[0].text_excerpt or "", google_f.text_excerpt or "")
        if sim < 0.35 or (google_has_gambling and not direct_has_gambling):
            cloaking = True
    if snippet_has_gambling and direct and not direct_has_gambling:
        cloaking = True

    judge_visible = bool(direct) and not (cloaking and not direct_has_gambling)
    return (cloaking, judge_visible)


SAFETY_BLOCKED_PREFIX = "safety_blocked: "
MAX_PROBE_BYTES = 500_000
MAX_REDIRECTS = 6
_TEXTUAL_CONTENT_TYPES = ("text/", "application/xhtml", "application/xml", "application/json")


class SafetyBlocked(Exception):
    """Raised when a redirect or navigation would load a URL the safety gate forbids."""


def is_safety_blocked(fetch: Fetch) -> bool:
    return bool(fetch.error and fetch.error.startswith(SAFETY_BLOCKED_PREFIX))


async def _probe_follow_redirects(
    client: httpx.AsyncClient, url: str
) -> tuple[httpx.Response, bytes, list[dict[str, Any]]]:
    """GET with manual redirects: every hop is safety-checked, and the body is capped while streaming."""
    chain: list[dict[str, Any]] = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        reason = check_fetch_url_safety(current)
        if reason:
            chain.append({"url": current, "status": None, "blocked": reason})
            raise SafetyBlocked(f"{reason} (via {url})")
        async with client.stream("GET", current) as resp:
            chain.append({"url": str(resp.url), "status": resp.status_code})
            if resp.is_redirect and resp.headers.get("location"):
                current = urljoin(str(resp.url), resp.headers["location"])
                continue
            ctype = resp.headers.get("content-type", "").lower()
            if ctype and not ctype.startswith(_TEXTUAL_CONTENT_TYPES):
                raise SafetyBlocked(f"non-HTML download ({ctype.split(';')[0]}) at {resp.url}")
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body.extend(chunk)
                if len(body) >= MAX_PROBE_BYTES:
                    break
            return resp, bytes(body[:MAX_PROBE_BYTES]), chain
    raise httpx.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects", request=None)


async def quick_http_probe(
    session: Session,
    target: Target,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> Fetch:
    """Stage 2a: cheap httpx GET probe (10s) to filter dead/parked targets before Playwright."""
    settings = get_settings()
    settings.ensure_dirs()
    fetch = Fetch(target_id=target.id, profile="http_probe", started_at=utcnow())
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=10.0,
        follow_redirects=False,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
            ),
            "Accept-Language": "id-ID,id;q=0.9,en;q=0.8",
        },
    )
    try:
        resp, body, chain = await asyncio.wait_for(
            _probe_follow_redirects(client, target.submit_url),
            timeout=settings.verifier_hard_timeout_s,
        )
        fetch.http_status = resp.status_code
        fetch.final_url = str(resp.url)
        fetch.redirect_chain = chain

        try:
            html = body.decode(resp.charset_encoding or "utf-8", errors="replace")
        except LookupError:  # unknown charset label in the Content-Type header
            html = body.decode("utf-8", errors="replace")
        sha, uri = save_html_artifact(html, settings.evidence_dir)
        fetch.html_sha256 = sha
        fetch.html_uri = uri

        parsed = parse_html_evidence(html, str(resp.url), status_code=resp.status_code)
        _apply_parsed_to_fetch(fetch, parsed)
        if "api.telegram.org" in html.lower():
            fetch.telegram_exfil = True
    except SafetyBlocked as exc:
        fetch.error = f"{SAFETY_BLOCKED_PREFIX}{exc}"[:500]
    except TimeoutError:
        fetch.error = f"hard timeout after {settings.verifier_hard_timeout_s}s"
    except Exception as exc:
        fetch.error = (str(exc) or type(exc).__name__)[:500]
    finally:
        fetch.finished_at = utcnow()
        if own_client:
            await client.aclose()

    session.add(fetch)
    session.flush()
    return fetch


def _apply_parsed_to_fetch(fetch: Fetch, parsed: ParsedPage) -> None:
    fetch.title = parsed.title
    fetch.meta_description = parsed.meta_description
    fetch.lang = parsed.lang
    fetch.canonical_url = parsed.canonical_url
    fetch.amphtml_url = parsed.amphtml_url
    fetch.text_excerpt = parsed.text_excerpt
    fetch.forms = parsed.forms
    fetch.outbound_domains = parsed.outbound_domains
    fetch.outbound_links = parsed.outbound_links
    fetch.script_domains = parsed.script_domains
    fetch.widgets = parsed.widgets
    fetch.analytics_ids = parsed.analytics_ids
    fetch.apk_links = parsed.apk_links
    fetch.has_hidden_links = parsed.has_hidden_links
    fetch.is_challenge = parsed.is_challenge
    fetch.is_parked = parsed.is_parked
    fetch.dom_simhash = parsed.dom_simhash


PROFILES: dict[str, dict[str, Any]] = {
    "mobile_direct": {
        "viewport": {"width": 390, "height": 844},
        "is_mobile": True,
        "has_touch": True,
        "user_agent": (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
        ),
        "extra_http_headers": {},
    },
    "desktop_direct": {
        "viewport": {"width": 1280, "height": 800},
        "is_mobile": False,
        "has_touch": False,
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
        ),
        "extra_http_headers": {},
    },
    "mobile_google": {
        "viewport": {"width": 390, "height": 844},
        "is_mobile": True,
        "has_touch": True,
        "user_agent": (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
        ),
        "extra_http_headers": {"Referer": "https://www.google.com/"},
    },
}


async def browser_fetch_profile(
    session: Session,
    target: Target,
    profile_name: str,
) -> Fetch:
    """
    Stage 2b: Headless Chromium load under a specific visitor profile (DESIGN.md §6.3).
    Guardrails: no clicks, no form input, downloads disabled, viewport JPEG q60.
    """
    settings = get_settings()
    settings.ensure_dirs()
    fetch = Fetch(target_id=target.id, profile=profile_name, started_at=utcnow())
    try:
        await asyncio.wait_for(
            _browser_load(fetch, target, profile_name),
            timeout=settings.verifier_hard_timeout_s,
        )
    except SafetyBlocked as exc:
        fetch.error = f"{SAFETY_BLOCKED_PREFIX}{exc}"[:500]
    except TimeoutError:
        fetch.error = f"hard timeout after {settings.verifier_hard_timeout_s}s"
    except Exception as exc:
        fetch.error = (str(exc) or type(exc).__name__)[:500]
    finally:
        fetch.finished_at = utcnow()

    session.add(fetch)
    session.flush()
    return fetch


async def _browser_load(fetch: Fetch, target: Target, profile_name: str) -> None:
    """Playwright load body. Called under a hard timeout by `browser_fetch_profile`."""
    from playwright.async_api import async_playwright

    settings = get_settings()
    cfg = PROFILES[profile_name]
    blocked: list[str] = []

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-background-networking",
            ],
        )
        try:
            context = await browser.new_context(
                viewport=cfg["viewport"],
                is_mobile=cfg["is_mobile"],
                has_touch=cfg["has_touch"],
                user_agent=cfg["user_agent"],
                locale="id-ID",
                timezone_id="Asia/Jakarta",
                accept_downloads=False,
                extra_http_headers=cfg["extra_http_headers"],
            )
            page = await context.new_page()
            telegram_exfil = False
            redirects: list[dict[str, Any]] = []

            async def _guard(route):
                # Never let the page navigate to a webshell/dump/binary, and never let page
                # scripts reach internal hosts (postgres, web, GCP metadata) from the VM.
                req = route.request
                reason = check_fetch_url_safety(req.url)
                internal = reason is not None and (
                    reason.startswith(("internal", "single-label", "non-public", "non-http"))
                )
                if reason and (req.is_navigation_request() or internal):
                    if req.is_navigation_request():
                        blocked.append(f"{reason} (navigation to {req.url[:200]})")
                    await route.abort()
                    return
                await route.continue_()

            def _on_request(req):
                nonlocal telegram_exfil
                if "api.telegram.org" in req.url.lower():
                    telegram_exfil = True

            def _on_response(resp):
                if resp.request.is_navigation_request():
                    redirects.append({"url": resp.url, "status": resp.status})

            await context.route("**/*", _guard)
            page.on("request", _on_request)
            page.on("response", _on_response)

            try:
                resp = await page.goto(
                    target.submit_url,
                    wait_until="networkidle",
                    timeout=settings.verifier_page_timeout_ms,
                )
            except Exception:
                if blocked:
                    raise SafetyBlocked(blocked[0]) from None
                raise
            if blocked:
                raise SafetyBlocked(blocked[0])

            # Single gentle scroll (no clicks, no form interaction)
            try:
                await page.evaluate("window.scrollBy(0, 400)")
            except Exception:
                pass

            fetch.http_status = resp.status if resp else None
            fetch.final_url = page.url
            fetch.redirect_chain = redirects
            fetch.telegram_exfil = telegram_exfil

            html = await page.content()
            sha, html_uri = save_html_artifact(html, settings.evidence_dir)
            fetch.html_sha256 = sha
            fetch.html_uri = html_uri

            parsed = parse_html_evidence(html, page.url, status_code=fetch.http_status)
            _apply_parsed_to_fetch(fetch, parsed)

            # Viewport-only JPEG quality 60 screenshot (tuned for 4 GB VM & LLM image budget)
            shot_path = (
                settings.evidence_dir
                / "screenshots"
                / f"t{target.id}_{profile_name}_{int(utcnow().timestamp())}.jpg"
            )
            await page.screenshot(path=str(shot_path), type="jpeg", quality=60, full_page=False)
            fetch.screenshot_uri = str(shot_path)

            try:
                import imagehash
                from PIL import Image

                with Image.open(shot_path) as img:
                    fetch.screenshot_phash = str(imagehash.phash(img))
            except Exception:
                pass
        finally:
            await browser.close()
