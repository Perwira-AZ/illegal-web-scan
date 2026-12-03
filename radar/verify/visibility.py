"""What a visitor actually sees: visible page content vs content hidden in the HTML (§9).

SEO spam and SEO poisoning often put the gambling content only in hidden HTML (display:none
blocks, off-screen link lists, <title>/<meta>), so the page looks clean when a judge opens it.
Those pages need a note telling the judge where to look, so they go to Wave 3 as single entries.
A page that visibly shows illegal content stays in the bulk waves, even if it also carries
hidden spam.

`Fetch.text_excerpt` and the rule signals include the text of hidden elements, so they can't
tell the two cases apart. This module re-reads the HTML evidence saved for each fetch instead,
which also works for targets verified before this check existed.

Precision comes first: a page counts as hidden-only only when the saved HTML shows gambling
content in hidden elements (or only in <title>/<meta>), the visible page shows none, and there
is enough visible text to call the page clean. Anything less certain stays where it is.
A page that sends visitors to another site (server redirect, meta refresh, or a JavaScript
redirect) is judged by where the judge lands, so it is never hidden-only.
Known limit: hiding done through the site's external CSS files can't be seen in saved HTML, so
that content counts as visible and the page stays in its bulk wave.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup, NavigableString, Tag
from bs4.element import CData, Comment, Declaration, Doctype, ProcessingInstruction
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.normalize import deobfuscate_slang, registered_domain_of
from radar.db.models import Fetch, Target
from radar.verify.rules import G1_TERMS, G2_PROVIDERS, G5_TOGEL_MARKETS, G7_ENGINE_MARKERS

# A judge opens the URL directly; these are the fetches that show what they will see.
DIRECT_BROWSER_PROFILES = ("desktop_direct", "mobile_direct")
# Below this much visible text the page may be an image-only or JS-rendered page, so "no
# gambling text is visible" doesn't mean "the page looks clean".
MIN_VISIBLE_CHARS = 200
MAX_HTML_BYTES = 5_000_000

_EXTRA_TERMS = (
    "gacor", "maxwin", "togel", "sbobet", "slot online", "situs slot", "slot88", "slot 88",
    "agen slot", "bandar slot", "bandar togel", "bandar bola", "agen judi", "agen togel",
    "casino online", "poker online", "domino qq", "dominoqq", "bandarq", "pkv games",
    "slot demo", "slot thailand", "slot server", "min depo", "minimal depo", "depo 5k",
    "depo 10k", "depo 20k", "depo 25k", "bonus new member", "deposit pulsa", "rollingan",
    "garansi kekalahan", "judi bola",
)
# Too common on legitimate pages to count on their own: Bandar Lampung / bandar udara, a chili
# pepper, and a generic phrase. "judi online" / "judol" are left out on purpose too: government
# and campus sites often carry visible anti-gambling campaigns.
_AMBIGUOUS_TERMS = {"bandar", "habanero", "link alternatif"}
GAMBLING_TERMS: tuple[str, ...] = tuple(
    sorted(
        {
            t
            for t in (*G1_TERMS, *G2_PROVIDERS, *G5_TOGEL_MARKETS, *G7_ENGINE_MARKERS, *_EXTRA_TERMS)
            if t not in _AMBIGUOUS_TERMS
        },
        key=len,
        reverse=True,  # longest first, so "slot gacor" wins over "gacor"
    )
)
_TERM_RE = re.compile(
    r"(?<![a-z0-9])(?:"
    + "|".join(re.escape(t).replace(r"\ ", r"[\s_-]?") for t in GAMBLING_TERMS)
    + r")(?![a-z0-9])"
)
# Strict: a hidden link to one of these hosts is evidence of hidden gambling content
_GAMBLING_HOST_RE = re.compile(
    r"gacor|slot|togel|maxwin|judol|sbobet|casino|poker|scatter|mahjong|jackpot|parlay|zeus"
)
# Broad: gambling brand names (jerukbet, tulang4d, naga303...). Used only where a match keeps a
# page OUT of Wave 3 (visible links, redirect destinations, the target's own domain), so a false
# match costs at most a missed note, never a wrong move.
_GAMBLING_BRAND_HOST_RE = re.compile(
    r"gacor|slot|togel|toto|maxwin|judol|sbobet|casino|poker|scatter|mahjong|jackpot|parlay|zeus"
    r"|4d|bet|hoki|88|77|303"
)
# Tighter brand-domain match used when extracting hidden <a>/<iframe> destinations as new entries,
# so benign hosts like betterhelp.com or betawi.jakarta.go.id don't get queued without spam context.
_GAMBLING_BRAND_EXTRACT_RE = re.compile(
    r"toto|hoki|(?:bet|4d|88|77|303|138|168|777)(?=[-\d.]|$)",
    re.IGNORECASE,
)
_ADULT_PIRACY_HOST_RE = re.compile(
    r"bokep|simontok|nekopoi|javsub|javhd|filmsemi|porn|xxx|hentai"
    r"|lk21|layarkaca|dunia21|indoxxi|rebahin|idlix|filmapik|nodrakor"
    r"|otakudesu|samehadaku|komikcast|komikindo|score808|yallashoot|bgibola|nobartv",
    re.IGNORECASE,
)
_ADULT_PIRACY_TEXT_RE = re.compile(
    r"(?<![a-z0-9])(?:bokep|video\s+dewasa|film\s+semi|nonton\s+film\s+gratis|lk21|layarkaca21"
    r"|indoxxi|rebahin|idlix|nodrakor|otakudesu|samehadaku|komikcast|komikindo|streaming\s+bola\s+gratis)"
    r"(?![a-z0-9])",
    re.IGNORECASE,
)
# Pure static assets to skip when harvesting hidden link entries (binary/dump extensions like
# .apk/.zip/.sql are intentionally left to Stage 0 safety gate in ingest_sighting).
_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|ico|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|xml|json)$",
    re.IGNORECASE,
)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?\s*([^'\"\s>]+)", re.IGNORECASE)
_JS_REDIRECT_RE = re.compile(
    r"location(?:\s*\.\s*href)?\s*=\s*[\"'`](https?://[^\"'`\s]+)"
    r"|location\s*\.\s*(?:replace|assign)\s*\(\s*[\"'`](https?://[^\"'`\s]+)",
    re.IGNORECASE,
)
_ATOB_RE = re.compile(r"atob\(\s*[\"']([A-Za-z0-9+/=]{16,})[\"']\s*\)")
_ONCLICK_URL_RE = re.compile(
    r"(?:window\s*\.\s*open|location(?:\s*\.\s*(?:href|replace|assign))?)\s*(?:=|\()\s*[\"'`](https?://[^\"'`\s)]+)",
    re.IGNORECASE,
)
# Visible CTA labels on confirmed gambling landing pages (Login, Daftar, Link Alternatif, etc.)
_CTA_LABEL_RE = re.compile(
    r"\b(?:login|log\s*in|daftar(?:\s+(?:sekarang|disini|di\s+sini|vip|akun|member|slot|togel|toto|resmi))?"
    r"|register|sign\s*up|masuk|link\s*alternatif|alternatif|main\s*sekarang|play\s*now"
    r"|claim\s*bonus|klaim\s*bonus|rtp\s*(?:live|slot)|akses\s*(?:cepat|vip|resmi|login)"
    r"|situs\s*(?:resmi|utama)|join\s*now|gabung\s*sekarang)\b",
    re.IGNORECASE,
)
_CTA_ATTR_RE = re.compile(
    r"(?:^|[\s_-])(?:login|daftar|register|signup|link[-_]?alternatif|cta[-_]?(?:btn|link))(?:$|[\s_-])",
    re.IGNORECASE,
)
_GAMBLING_CTA_PATH_RE = re.compile(
    r"gacor|slot|togel|toto4d|maxwin|judol|sbobet|mahjong|scatter|parlay|zeus|rtp[-_]?live|link[-_]?alternatif",
    re.IGNORECASE,
)
# Third-party infra, chat widgets, social networks, and app stores skipped by CTA extraction.
# Shorteners and bio-link hubs (e.g. chill.ly, bit.ly, heylink.me, s.id) are intentionally ALLOWED
# because gambling buttons routinely route through them to the live casino mirror.
_CTA_NOISE_DOMAINS = frozenset(
    {
        "cloudflare.com",
        "ampproject.org",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "googlesyndication.com",
        "w3.org",
        "schema.org",
        "jsdelivr.net",
        "cdnjs.cloudflare.com",
        "unpkg.com",
        "fontawesome.com",
        "jquery.com",
        "bootstrapcdn.com",
        "gravatar.com",
        "wordpress.org",
        "wp.com",
        "wix.com",
        "dmca.com",
        "trustpilot.com",
        "apple.com",
        "apps.apple.com",
        "play.google.com",
        "tawk.to",
        "livechatinc.com",
        "livechat.com",
        "crisp.chat",
        "zendesk.com",
        "intercom.io",
        "whatsapp.com",
        "wa.me",
        "t.me",
        "telegram.me",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
        "youtube.com",
        "youtu.be",
        "linkedin.com",
        "github.com",
        "wikipedia.org",
    }
)

_SKIP_TAGS = {"script", "style", "template", "head", "title", "meta", "link"}
_NON_TEXT_STRINGS = (Comment, CData, ProcessingInstruction, Declaration, Doctype)
_HIDDEN_CLASSES = {
    "sr-only", "visually-hidden", "screen-reader-text", "screen-reader-only", "hidden",
    "d-none", "invisible", "is-hidden", "hide", "hidden-text", "element-invisible",
}
# "d-none d-md-block", Tailwind "hidden md:block" and similar are visible on other screen sizes
_RESPONSIVE_CLASS_RE = re.compile(
    r"^(?:d-(?:sm|md|lg|xl|xxl)-|visible-|show-for-|(?:sm|md|lg|xl|2xl):)", re.IGNORECASE
)
_SIMPLE_SELECTOR_RE = re.compile(r"^(?:[a-z][a-z0-9]*)?([.#])([\w-]+)$", re.IGNORECASE)
_LENGTH_RE = re.compile(r"^(-?(?:\d+(?:\.\d+)?|\.\d+))(px|em|rem|pt|%|vh|vw)?$")


@dataclass
class PageVisibility:
    """Illegal-content terms found in one page's saved HTML, split by where they show up."""

    visible_terms: list[str] = field(default_factory=list)
    hidden_terms: list[str] = field(default_factory=list)
    head_terms: list[str] = field(default_factory=list)  # <title>/<meta>, not shown on the page
    hidden_methods: list[str] = field(default_factory=list)  # how the gambling content is hidden
    visible_gambling_links: int = 0  # visible links/banners pointing at gambling hosts or images
    hidden_gambling_links: int = 0
    hidden_link_hosts: list[str] = field(default_factory=list)
    visible_chars: int = 0
    redirect_urls: list[str] = field(default_factory=list)  # meta refresh / JavaScript redirects


@dataclass
class VisibilityVerdict:
    """Decision for a target, combining the direct-visit fetches.

    status:
    - hidden_only: illegal content only in hidden elements or <title>/<meta>; page looks clean
    - visible: the page visibly shows illegal content
    - uncertain: not enough to decide either way (one ambiguous visible term, little text)
    - no_illegal_text: no gambling text anywhere in the saved HTML (image-only page, cleaned up,
      or the content is shown only to search engines)
    - no_html: no saved HTML to check

    `landed_on`: other sites the fetch actually ended up on (redirect followed);
    `redirects_to`: other sites the page's code sends visitors to (redirect not followed).
    """

    status: str
    reason: str
    profiles: list[str] = field(default_factory=list)
    visible_terms: list[str] = field(default_factory=list)
    hidden_terms: list[str] = field(default_factory=list)
    head_terms: list[str] = field(default_factory=list)
    hidden_methods: list[str] = field(default_factory=list)
    visible_gambling_links: int = 0
    hidden_gambling_links: int = 0
    hidden_link_hosts: list[str] = field(default_factory=list)
    visible_chars: int = 0
    landed_on: list[str] = field(default_factory=list)
    redirects_to: list[str] = field(default_factory=list)

    @property
    def hidden_only(self) -> bool:
        return self.status == "hidden_only"

    def describe(self) -> str:
        parts = [f"{self.status} ({self.reason})"]
        if self.landed_on or self.redirects_to:
            parts.append("redirects to " + ", ".join((self.landed_on + self.redirects_to)[:2]))
        if self.visible_terms:
            parts.append("visible: " + ", ".join(self.visible_terms[:4]))
        if self.hidden_terms:
            parts.append("hidden: " + ", ".join(self.hidden_terms[:4]))
        elif self.hidden_link_hosts:
            parts.append("hidden links: " + ", ".join(self.hidden_link_hosts[:3]))
        if self.head_terms:
            parts.append("title/meta: " + ", ".join(self.head_terms[:3]))
        if self.hidden_methods:
            parts.append("via " + ", ".join(self.hidden_methods[:3]))
        return "; ".join(parts)


def find_terms(text: str) -> list[str]:
    """Distinct gambling terms in the text, in order of first appearance."""
    if not text:
        return []
    seen: dict[str, None] = {}
    for m in _TERM_RE.finditer(deobfuscate_slang(text)):
        seen.setdefault(re.sub(r"[\s_-]+", " ", m.group(0)), None)
    return list(seen)


# --- CSS hiding rules ---------------------------------------------------------------------------


def _parse_decls(style: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    cleaned = style.lower().replace("!important", "")
    for part in cleaned.split(";"):
        if ":" in part:
            key, value = part.split(":", 1)
            decls[key.strip()] = re.sub(r"\s+", "", value)
    return decls


def _length(value: str | None) -> tuple[float, str] | None:
    if not value:
        return None
    m = _LENGTH_RE.match(value)
    if not m:
        return None
    return float(m.group(1)), (m.group(2) or "px")


def _is_tiny(value: str | None) -> bool:
    parsed = _length(value)
    if parsed is None:
        return False
    num, unit = parsed
    if num == 0:
        return True
    if unit == "px" or unit == "pt":
        return abs(num) <= 1
    if unit in ("em", "rem"):
        return abs(num) <= 0.1
    return False


def _is_far_negative(value: str | None) -> bool:
    parsed = _length(value)
    if parsed is None:
        return False
    num, unit = parsed
    if unit in ("px", "pt"):
        return num <= -500
    if unit in ("em", "rem"):
        return num <= -50
    return num <= -100  # %, vh, vw


def style_hide_reason(style: str | None) -> str | None:
    """Why an inline style or CSS rule body makes its element invisible, or None.

    opacity:0 is deliberately not treated as hidden: fade-in animations set it on visible content
    until it scrolls into view, so it would misfile visible gambling pages as hidden-only.
    """
    if not style:
        return None
    d = _parse_decls(style)
    if d.get("display") == "none":
        return "display:none"
    if d.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    if _is_tiny(d.get("font-size")):
        return "font-size:0"
    clipped = d.get("overflow") in ("hidden", "clip") or d.get("overflow-y") in ("hidden", "clip")
    if clipped and any(_is_tiny(d.get(k)) for k in ("height", "max-height", "width", "max-width")):
        return "zero-size box"
    positioned = d.get("position") in ("absolute", "fixed")
    if positioned and any(_is_far_negative(d.get(k)) for k in ("left", "top")):
        return "off-screen"
    if any(_is_far_negative(d.get(k)) for k in ("text-indent", "margin-left", "margin-top")):
        return "off-screen"
    clip = d.get("clip", "")
    if clip.startswith("rect(") and all(_is_tiny(v) for v in clip[5:].rstrip(")").split(",")):
        return "clip"
    clip_path = d.get("clip-path", "")
    if clip_path.startswith(("inset(50%", "inset(100%")) or clip_path in ("circle(0)", "circle(0px)"):
        return "clip"
    transform = d.get("transform", "")
    if re.search(r"scale\(0(?:\.0+)?(?:,0(?:\.0+)?)?\)", transform):
        return "scale(0)"
    translate = re.search(r"translatex?\((-[\d.]+(?:px|em|rem|%))", transform)
    if translate and _is_far_negative(translate.group(1)):
        return "off-screen"
    background_clip = d.get("background-clip", "") + d.get("-webkit-background-clip", "")
    if d.get("color") in ("transparent", "rgba(0,0,0,0)") and "text" not in background_clip:
        return "transparent text"
    return None


@dataclass
class _StyleSheetHiding:
    classes: dict[str, str] = field(default_factory=dict)
    ids: dict[str, str] = field(default_factory=dict)


def _iter_top_level_rules(css: str):
    """Yield (selectors, body) for top-level rules; @media/@supports blocks are skipped because
    their rules only apply on some screens."""
    i, n = 0, len(css)
    while i < n:
        open_at = css.find("{", i)
        if open_at == -1:
            return
        prelude = css[i:open_at].strip()
        depth, j = 1, open_at + 1
        while j < n and depth:
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
            j += 1
        if not prelude.startswith("@"):
            yield prelude, css[open_at + 1 : j - 1]
        i = j


def _stylesheet_hiding(soup: BeautifulSoup) -> _StyleSheetHiding:
    """Classes and ids hidden by simple rules in the page's own <style> blocks (injected spam
    often ships its own `.x{position:absolute;left:-9999px}` rule)."""
    out = _StyleSheetHiding()
    budget = 2_000_000
    for st in soup.find_all("style"):
        css = st.get_text() or ""
        if len(css) > budget:
            break
        budget -= len(css)
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        for selectors, body in _iter_top_level_rules(css):
            reason = style_hide_reason(body)
            if not reason:
                continue
            for sel in selectors.split(","):
                m = _SIMPLE_SELECTOR_RE.match(sel.strip())
                if m:
                    bucket = out.classes if m.group(1) == "." else out.ids
                    bucket[m.group(2).lower()] = reason
    return out


def _element_hide_reason(tag: Tag, sheet: _StyleSheetHiding) -> str | None:
    if tag.name == "noscript":
        return "noscript"
    if tag.has_attr("hidden"):
        return "hidden attribute"
    style = tag.get("style")
    style = " ".join(style) if isinstance(style, list) else (style or "")
    inline = style_hide_reason(style)
    if inline:
        return f"inline {inline}"
    # A script that shows the element sets an inline display, which beats the class rules
    shown_inline = _parse_decls(style).get("display", "none") != "none"
    if not shown_inline:
        classes = [str(c).lower() for c in (tag.get("class") or [])]
        if classes and not any(_RESPONSIVE_CLASS_RE.match(c) for c in classes):
            for c in classes:
                if c in _HIDDEN_CLASSES:
                    return f"class {c}"
                if c in sheet.classes:
                    return f"class {c} ({sheet.classes[c]})"
        tag_id = str(tag.get("id") or "").lower()
        if tag_id and tag_id in sheet.ids:
            return f"#{tag_id} ({sheet.ids[tag_id]})"
    if tag.name in ("img", "iframe"):
        for attr in ("width", "height"):
            value = str(tag.get(attr) or "").strip().lower().removesuffix("px")
            if value and _is_tiny(value + "px"):
                return "zero-size box"
    return None


# --- Page analysis ------------------------------------------------------------------------------


def _head_text(soup: BeautifulSoup) -> str:
    parts: list[str] = []
    if soup.title:
        parts.append(soup.title.get_text(" "))
    for meta in soup.find_all("meta"):
        key = str(meta.get("name") or meta.get("property") or "").lower()
        if key in ("description", "keywords", "og:title", "og:description", "twitter:title",
                   "twitter:description"):
            parts.append(str(meta.get("content") or ""))
    return " ".join(parts)


def _media_text(tag: Tag) -> str:
    src = str(tag.get("src") or tag.get("data-src") or "")
    filename = unquote(urlsplit(src).path.rsplit("/", 1)[-1])
    return " ".join([str(tag.get("alt") or ""), str(tag.get("title") or ""),
                     re.sub(r"[^a-zA-Z0-9]+", " ", filename)])


def _client_redirects(soup: BeautifulSoup, base_url: str) -> list[str]:
    """URLs the page sends a browser to on load: meta refresh and inline JavaScript redirects
    (including a base64 URL fed to atob(), a common way doorway pages hide the destination)."""
    urls: list[str] = []
    for meta in soup.find_all("meta"):
        if str(meta.get("http-equiv") or "").strip().lower() == "refresh":
            m = _META_REFRESH_URL_RE.search(str(meta.get("content") or ""))
            if m:
                urls.append(urljoin(base_url, m.group(1)))
    for script in soup.find_all("script"):
        if script.get("src"):
            continue
        code = script.get_text()[:200_000]
        if "location" not in code:
            continue
        for m in _JS_REDIRECT_RE.finditer(code):
            urls.append(m.group(1) or m.group(2))
        for m in _ATOB_RE.finditer(code):
            try:
                decoded = base64.b64decode(m.group(1), validate=True).decode("utf-8")
            except (binascii.Error, ValueError):
                continue
            if decoded.startswith(("http://", "https://")):
                urls.append(decoded.strip())
    return list(dict.fromkeys(urls))[:5]


def analyze_html(html: str, *, base_url: str = "") -> PageVisibility:
    """Split one page's gambling content into visible, hidden and <title>/<meta>-only."""
    soup = BeautifulSoup(html or "", "lxml")
    sheet = _stylesheet_hiding(soup)
    root = soup.body or soup

    visible_parts: list[str] = []
    hidden_parts: dict[str, list[str]] = defaultdict(list)
    visible_links = hidden_links = 0
    link_methods: set[str] = set()
    link_hosts: dict[str, None] = {}

    stack: list[tuple[object, str | None]] = [(child, None) for child in reversed(root.contents)]
    while stack:
        node, inherited = stack.pop()
        if isinstance(node, NavigableString):
            if isinstance(node, _NON_TEXT_STRINGS):
                continue
            text = str(node).strip()
            if text:
                if inherited:
                    hidden_parts[inherited].append(text)
                else:
                    visible_parts.append(text)
            continue
        if not isinstance(node, Tag) or node.name in _SKIP_TAGS:
            continue
        reason = inherited or _element_hide_reason(node, sheet)

        gambling_ref = False
        host = ""
        if node.name in ("a", "iframe"):
            ref = str(node.get("href") or node.get("src") or "").strip()
            host = (urlsplit(urljoin(base_url, ref)).hostname or "").lower() if ref else ""
            pattern = _GAMBLING_HOST_RE if reason else _GAMBLING_BRAND_HOST_RE
            gambling_ref = bool(host and pattern.search(host))
        elif node.name == "img":
            gambling_ref = bool(find_terms(_media_text(node)))
        if gambling_ref:
            if reason:
                hidden_links += 1
                link_methods.add(reason)
                if host:
                    link_hosts.setdefault(host, None)
            else:
                visible_links += 1

        stack.extend((child, reason) for child in reversed(node.contents))

    visible_text = " ".join(visible_parts)
    hidden_terms: dict[str, None] = {}
    methods: dict[str, None] = {}
    for method, parts in hidden_parts.items():
        terms = find_terms(" ".join(parts))
        if terms:
            methods.setdefault(method, None)
            for t in terms:
                hidden_terms.setdefault(t, None)
    for method in sorted(link_methods):
        methods.setdefault(method, None)

    return PageVisibility(
        visible_terms=find_terms(visible_text),
        hidden_terms=list(hidden_terms),
        head_terms=find_terms(_head_text(soup)),
        hidden_methods=list(methods),
        visible_gambling_links=visible_links,
        hidden_gambling_links=hidden_links,
        hidden_link_hosts=list(link_hosts)[:10],
        visible_chars=len(re.sub(r"\s+", " ", visible_text)),
        redirect_urls=_client_redirects(soup, base_url),
    )


def _resolve_external_url(
    raw_ref: str, *, base_url: str, same_sites: set[str]
) -> tuple[str, str] | None:
    """Resolve a candidate href/src/redirect URL and filter out same-site links and static assets."""
    ref = (raw_ref or "").strip()
    if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    try:
        resolved = urljoin(base_url, ref) if base_url else ref
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        return None
    if registered_domain_of(host) in same_sites:
        return None
    if parts.path and _STATIC_ASSET_EXT_RE.search(parts.path):
        return None
    clean_url = urlunsplit((parts.scheme.lower(), parts.netloc, parts.path, parts.query, ""))
    return clean_url, host


def extract_hidden_entry_urls(
    html: str,
    *,
    base_url: str = "",
    parent_host: str = "",
    max_urls: int = 20,
) -> list[dict[str, str]]:
    """Extract candidate illegal-site URLs hidden in a verified page's HTML.

    Captures two high-signal sources that normal visible-page crawlers miss:
    1. Client-side redirect destinations (meta refresh, inline JS location, atob() payloads),
       e.g. doorway pages that send visitors straight to a gambling domain.
    2. Hidden `<a href>` / `<iframe src>` elements (display:none, off-screen, font-size:0,
       noscript, zero-size, hidden attribute, <style>-hidden class/id) whose destination host
       looks like gambling/adult/piracy OR whose anchor text / enclosing hidden spam block
       contains illegal keywords.

    Benign hidden links (e.g. `sr-only` links to wordpress.org), same-site links, and static
    assets (.css/.js/.png/...) are skipped. Stage 0 safety gate and `never_submit` filtering
    still run downstream inside `ingest_sighting()`.
    """
    if not html or max_urls <= 0:
        return []
    soup = BeautifulSoup(html, "lxml")
    sheet = _stylesheet_hiding(soup)

    base_host = ""
    if base_url:
        try:
            base_host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
        except ValueError:
            base_host = ""
    same_sites = {
        registered_domain_of(h)
        for h in (parent_host.lower().rstrip("."), base_host)
        if h
    }

    found: dict[str, dict[str, str]] = {}

    # 1. Client-side redirects first so high-value redirect destinations are never truncated
    for raw_redir in _client_redirects(soup, base_url):
        resolved = _resolve_external_url(raw_redir, base_url=base_url, same_sites=same_sites)
        if not resolved:
            continue
        clean_url, _host = resolved
        if clean_url not in found:
            found[clean_url] = {
                "url": clean_url,
                "source_kind": "client_redirect",
                "hide_method": "client_redirect",
                "anchor": "",
            }
            if len(found) >= max_urls:
                return list(found.values())

    # 2. Hidden <a> and <iframe> elements
    root = soup.body or soup
    stack: list[tuple[object, str | None, bool]] = [
        (child, None, False) for child in reversed(root.contents)
    ]
    while stack and len(found) < max_urls:
        node, inherited, inherited_block_illegal = stack.pop()
        if not isinstance(node, Tag) or node.name in _SKIP_TAGS:
            continue

        if inherited is not None:
            reason = inherited
            block_illegal = inherited_block_illegal
        else:
            reason = _element_hide_reason(node, sheet)
            if reason is not None and node.name not in ("html", "body"):
                block_text = node.get_text(" ", strip=True)[:20_000]
                block_illegal = bool(
                    find_terms(block_text) or _ADULT_PIRACY_TEXT_RE.search(block_text)
                )
            else:
                block_illegal = False

        if reason is not None and node.name in ("a", "iframe"):
            raw_ref = str(
                (node.get("src") if node.name == "iframe" else node.get("href")) or ""
            ).strip()
            resolved = _resolve_external_url(raw_ref, base_url=base_url, same_sites=same_sites)
            if resolved:
                clean_url, host = resolved
                anchor_parts = (
                    node.get_text(" ", strip=True),
                    str(node.get("title") or "").strip(),
                    str(node.get("aria-label") or "").strip(),
                )
                anchor = re.sub(r"\s+", " ", " ".join(p for p in anchor_parts if p)).strip()[:200]
                host_illegal = bool(
                    _GAMBLING_HOST_RE.search(host)
                    or _ADULT_PIRACY_HOST_RE.search(host)
                    or _GAMBLING_BRAND_EXTRACT_RE.search(host)
                )
                anchor_illegal = bool(
                    anchor and (find_terms(anchor) or _ADULT_PIRACY_TEXT_RE.search(anchor))
                )
                if (host_illegal or anchor_illegal or block_illegal) and clean_url not in found:
                    found[clean_url] = {
                        "url": clean_url,
                        "source_kind": "hidden_iframe" if node.name == "iframe" else "hidden_link",
                        "hide_method": reason,
                        "anchor": anchor,
                    }

        stack.extend((child, reason, block_illegal) for child in reversed(node.contents))

    return list(found.values())[:max_urls]


def _is_cta_noise_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return True
    site = registered_domain_of(h)
    return h in _CTA_NOISE_DOMAINS or site in _CTA_NOISE_DOMAINS or any(
        h.endswith("." + d) for d in _CTA_NOISE_DOMAINS
    )


def _node_cta_label(node: Tag) -> str:
    parts = [
        node.get_text(" ", strip=True),
        str(node.get("title") or "").strip(),
        str(node.get("aria-label") or "").strip(),
    ]
    for img in node.find_all("img", limit=3):
        parts.append(_media_text(img))
    return re.sub(r"\s+", " ", " ".join(p for p in parts if p)).strip()[:200]


def _node_cta_attrs(node: Tag) -> str:
    classes = node.get("class") or []
    cls_str = " ".join(classes) if isinstance(classes, list) else str(classes)
    return f"{cls_str} {node.get('id') or ''}".strip()


def extract_cta_entry_urls(
    html: str,
    *,
    base_url: str = "",
    parent_host: str = "",
    max_urls: int = 8,
) -> list[dict[str, str]]:
    """Passively extract visible Login/Daftar/Link-Alternatif CTA links from a confirmed gambling page.

    Reads `<a href>` and `<a/button onclick="window.open(...)/location=...">` straight from saved
    HTML without clicking anything. Only meant for confirmed `gambling` targets (never compromised
    legitimate sites, whose visible Login buttons belong to the victim site).
    """
    if not html or max_urls <= 0:
        return []
    soup = BeautifulSoup(html, "lxml")
    sheet = _stylesheet_hiding(soup)

    base_host = ""
    if base_url:
        try:
            base_host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
        except ValueError:
            base_host = ""
    same_sites = {
        registered_domain_of(h)
        for h in (parent_host.lower().rstrip("."), base_host)
        if h
    }

    found: dict[str, dict[str, str]] = {}
    root = soup.body or soup
    stack: list[tuple[object, str | None]] = [(child, None) for child in reversed(root.contents)]
    while stack and len(found) < max_urls:
        node, inherited = stack.pop()
        if not isinstance(node, Tag) or node.name in _SKIP_TAGS:
            continue

        reason = inherited or _element_hide_reason(node, sheet)
        # Hidden links are already handled by extract_hidden_entry_urls; skip hidden subtrees here.
        if reason is not None:
            continue

        if node.name in ("a", "button"):
            raw_refs: list[str] = []
            if node.name == "a":
                href = str(node.get("href") or "").strip()
                if href:
                    raw_refs.append(href)
            onclick = str(node.get("onclick") or "")
            if onclick:
                for m in _ONCLICK_URL_RE.finditer(onclick):
                    raw_refs.append(m.group(1).strip())

            if raw_refs:
                label = _node_cta_label(node)
                attrs = _node_cta_attrs(node)
                label_match = bool(label and (_CTA_LABEL_RE.search(label) or find_terms(label)))
                attr_match = bool(attrs and _CTA_ATTR_RE.search(attrs))

                for raw_ref in raw_refs:
                    resolved = _resolve_external_url(raw_ref, base_url=base_url, same_sites=same_sites)
                    if not resolved:
                        continue
                    clean_url, host = resolved
                    if clean_url in found or _is_cta_noise_host(host):
                        continue
                    path = urlsplit(clean_url).path or ""
                    url_match = bool(
                        _GAMBLING_HOST_RE.search(host)
                        or _GAMBLING_BRAND_EXTRACT_RE.search(host)
                        or _GAMBLING_CTA_PATH_RE.search(path)
                    )
                    if label_match or attr_match or url_match:
                        match_via = (
                            "cta_label"
                            if label_match
                            else ("cta_class" if attr_match else "cta_url")
                        )
                        found[clean_url] = {
                            "url": clean_url,
                            "source_kind": "visible_cta",
                            "hide_method": match_via,
                            "anchor": label,
                        }
                        if len(found) >= max_urls:
                            return list(found.values())

        stack.extend((child, reason) for child in reversed(node.contents))

    return list(found.values())[:max_urls]


# --- Target decision ----------------------------------------------------------------------------


def load_fetch_html(fetch: Fetch) -> str | None:
    """Read a fetch's saved HTML, only from the evidence folder and with a size cap: the hostile-
    page verifier can write `fetches` rows, so `html_uri` isn't trusted to point anywhere else."""
    if not fetch.html_uri:
        return None
    try:
        evidence_dir = Path(get_settings().evidence_dir).resolve()
        path = Path(fetch.html_uri).resolve()
        if not path.is_relative_to(evidence_dir) or not path.name.endswith(".html.gz"):
            return None
        with gzip.open(path, "rb") as gz:
            raw = gz.read(MAX_HTML_BYTES)
    except (OSError, EOFError, ValueError):
        return None
    return raw.decode("utf-8", errors="replace")


def _direct_fetches(session: Session, target: Target) -> tuple[list[Fetch], Fetch | None]:
    """Latest usable fetch per direct browser profile, plus the latest raw http_probe as a
    fallback (its HTML is pre-JavaScript, so it can miss what scripts render or hide)."""
    rows = (
        session.execute(
            select(Fetch)
            .where(
                Fetch.target_id == target.id,
                Fetch.profile.in_((*DIRECT_BROWSER_PROFILES, "http_probe")),
                Fetch.error.is_(None),
                Fetch.is_challenge.is_(False),
                Fetch.is_parked.is_(False),
                Fetch.html_uri.is_not(None),
            )
            .order_by(Fetch.id.desc())
        )
        .scalars()
        .all()
    )
    latest: dict[str, Fetch] = {}
    for f in rows:
        latest.setdefault(f.profile, f)
    return [latest[p] for p in DIRECT_BROWSER_PROFILES if p in latest], latest.get("http_probe")


def _redirect_hosts(
    target: Target, loaded: list[tuple[Fetch, PageVisibility]]
) -> tuple[list[str], list[str]]:
    """Other sites a visitor ends up on: ones our fetch landed on (the analysed HTML is then
    that site's page), and ones the page's own code redirects to but our fetch didn't follow."""
    target_site = registered_domain_of(target.host)
    landed: dict[str, None] = {}
    code: dict[str, None] = {}
    for fetch, page in loaded:
        landed_host = (urlsplit(fetch.final_url or "").hostname or "").lower()
        landed_site = registered_domain_of(landed_host) if landed_host else target_site
        if landed_host and landed_site != target_site:
            landed.setdefault(landed_host, None)
        for url in page.redirect_urls:
            host = (urlsplit(url).hostname or "").lower()
            if host and registered_domain_of(host) not in (landed_site, target_site):
                code.setdefault(host, None)
    return list(landed), list(code)


def assess_target_visibility(session: Session, target: Target) -> VisibilityVerdict:
    """Decide whether the target's illegal content is visible on a direct visit (§9)."""
    browser, probe = _direct_fetches(session, target)
    loaded: list[tuple[Fetch, PageVisibility]] = []
    for f in browser:
        html = load_fetch_html(f)
        if html is not None:
            loaded.append((f, analyze_html(html, base_url=f.final_url or target.submit_url)))
    if not loaded and probe is not None:
        html = load_fetch_html(probe)
        if html is not None:
            loaded.append((probe, analyze_html(html, base_url=probe.final_url or target.submit_url)))
    pages = [(f.profile, page) for f, page in loaded]
    if not pages:
        return VisibilityVerdict(status="no_html", reason="no saved HTML for a direct visit")

    def union(attr: str) -> list[str]:
        seen: dict[str, None] = {}
        for _profile, page in pages:
            for item in getattr(page, attr):
                seen.setdefault(item, None)
        return list(seen)

    v = VisibilityVerdict(
        status="",
        reason="",
        profiles=[p for p, _page in pages],
        visible_terms=union("visible_terms"),
        hidden_terms=union("hidden_terms"),
        head_terms=union("head_terms"),
        hidden_methods=union("hidden_methods"),
        visible_gambling_links=max(page.visible_gambling_links for _p, page in pages),
        hidden_gambling_links=max(page.hidden_gambling_links for _p, page in pages),
        hidden_link_hosts=union("hidden_link_hosts"),
        visible_chars=max(page.visible_chars for _p, page in pages),
    )
    v.landed_on, v.redirects_to = _redirect_hosts(target, loaded)
    seen_terms, seen_links = len(v.visible_terms), v.visible_gambling_links
    gambling_dest = next(
        (h for h in v.landed_on + v.redirects_to if _GAMBLING_BRAND_HOST_RE.search(h)), None
    )
    if seen_terms >= 2 or (seen_terms and seen_links) or seen_links >= 2:
        v.status, v.reason = "visible", "illegal content visible on the page"
    elif gambling_dest:
        v.status, v.reason = "visible", f"redirects visitors to {gambling_dest}"
    elif v.redirects_to:
        v.status, v.reason = (
            "uncertain",
            f"the page code redirects to {v.redirects_to[0]}, which wasn't checked",
        )
    elif seen_terms or seen_links:
        v.status, v.reason = "uncertain", "only one visible gambling term or link"
    elif target.target_type == "dedicated_domain" and _GAMBLING_BRAND_HOST_RE.search(target.host):
        v.status, v.reason = "visible", "the domain name itself is a gambling brand"
    elif v.visible_chars < MIN_VISIBLE_CHARS:
        v.status, v.reason = "uncertain", "too little visible text to call the page clean"
    elif v.hidden_terms or v.hidden_gambling_links:
        v.status, v.reason = "hidden_only", "gambling content only in hidden elements"
    elif v.head_terms:
        v.status, v.reason = "hidden_only", "gambling terms only in <title>/<meta>"
    else:
        v.status, v.reason = "no_illegal_text", "no gambling text found in the saved HTML"
    if v.hidden_only and not any(p in DIRECT_BROWSER_PROFILES for p in v.profiles):
        # Scripts can add or reveal content the raw server HTML doesn't have (hacked pages often
        # show gambling to mobile visitors only through JavaScript)
        v.status, v.reason = "uncertain", "only the raw server HTML was checked, no browser load"
    return v
