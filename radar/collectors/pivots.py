"""Pivot extraction, clustering, and brand-rotation helper (DESIGN.md §4.6)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.intake import ingest_sighting
from radar.core.normalize import normalize_url
from radar.core.safety import evaluate_safety_gate
from radar.db.models import Cluster, Fetch, Pivot, ReferenceList, Target, TargetPivot
from radar.verify.visibility import (
    extract_cta_entry_urls,
    extract_hidden_entry_urls,
    load_fetch_html,
)

# Generic CMS favicons that must never be pivoted on (§4.6)
FAVICON_STOPLIST = {
    "-1166125415",  # WordPress default
    "0",
}

HIDDEN_PIVOT_SOURCES = ("pivot_hidden_link", "pivot_redirect")
HIDDEN_LINK_MAX_PER_TARGET = 20
HIDDEN_LINK_MAX_PER_PIVOT = 5
CTA_PIVOT_SOURCES = ("pivot_direct", "pivot_redirect", "pivot_hidden_link")
CTA_LINK_MAX_PER_TARGET = 8
CTA_LINK_MAX_PER_PIVOT = 4
_HARVEST_BROWSER_PROFILES = ("mobile_direct", "desktop_direct", "mobile_google")
_HARVEST_TARGET_STATUSES = ("auto_valid", "manual_valid", "needs_manual")
_CTA_HARVEST_STATUSES = ("auto_valid", "manual_valid")

_BRAND_NUM_RE = re.compile(r"^([a-z]{3,16})(\d{2,4})$")
_CHEAP_TLDS = ("xyz", "top", "vip", "sbs", "cfd", "lol", "my.id", "biz.id")


def _upsert_pivot(session: Session, target: Target, ptype: str, pvalue: str) -> Pivot:
    val = pvalue.strip()
    pivot = session.execute(
        select(Pivot).where(Pivot.type == ptype, Pivot.value == val)
    ).scalar_one_or_none()
    if pivot is None:
        pivot = Pivot(type=ptype, value=val, expansion_status="pending")
        session.add(pivot)
        session.flush()

    link = session.get(TargetPivot, (target.id, pivot.id))
    if link is None:
        session.add(TargetPivot(target_id=target.id, pivot_id=pivot.id))
        session.flush()
    return pivot


def _link_cluster(session: Session, target: Target, ptype: str, pvalue: str) -> None:
    """Attach target (and sibling targets sharing a strong pivot) to a Cluster."""
    cluster = session.execute(
        select(Cluster).where(Cluster.pivot_type == ptype, Cluster.pivot_value == pvalue)
    ).scalar_one_or_none()
    if cluster is None:
        cluster = Cluster(
            label=f"{ptype}:{pvalue[:48]}",
            pivot_type=ptype,
            pivot_value=pvalue,
            size=0,
            valid_count=0,
        )
        session.add(cluster)
        session.flush()

    if target.cluster_id is None:
        target.cluster_id = cluster.id
        session.flush()

    # Recompute cluster stats
    members = session.execute(select(Target).where(Target.cluster_id == cluster.id)).scalars().all()
    cluster.size = len(members)
    cluster.valid_count = sum(
        1 for m in members if m.verification_status in ("auto_valid", "manual_valid")
    )
    session.flush()


def _should_extract_visible_cta(target: Target) -> bool:
    """Only extract visible Login/Daftar CTA links from confirmed gambling pages (never compromised
    legitimate sites, and never recursively from targets that themselves came from `pivot_cta`)."""
    return (
        target.category == "gambling"
        and target.target_type != "compromised_path"
        and target.first_source != "pivot_cta"
    )


def _collect_direct_redirect_urls(target: Target, fetch: Fetch) -> list[str]:
    """Collect distinct redirect hops, final_url, amphtml, and canonical URLs different from `target`."""
    raw_candidates: list[str] = []
    for hop in fetch.redirect_chain or []:
        u = hop.get("url")
        if u:
            raw_candidates.append(str(u))
    if fetch.final_url:
        raw_candidates.append(str(fetch.final_url))
    if fetch.amphtml_url:
        raw_candidates.append(str(fetch.amphtml_url))
    if fetch.canonical_url:
        raw_candidates.append(str(fetch.canonical_url))

    out: list[str] = []
    seen_keys: set[str] = {target.event_key} if target.event_key else set()
    for u in raw_candidates:
        if u == target.submit_url:
            continue
        key = normalize_url(u).event_key
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(u)
        if len(out) >= 10:
            break
    return out


def extract_pivots_from_fetch(session: Session, target: Target, fetch: Fetch) -> list[Pivot]:
    """
    Extract pivots from a fetched target (§4.6):
    - Favicon mmh3 / sha256 (excluding stoplist)
    - DOM simhash / screenshot phash (template fingerprints)
    - Analytics & chat widget IDs
    - Contact handles (wa.me, t.me)
    - Redirect hops, final_url, canonical, amphtml, hidden links, and (for gambling pages) visible
      Login/Daftar/Link-Alternatif CTA buttons
    Note: NEVER pivot on CDN IPs (§4.6).
    """
    pivots: list[Pivot] = []

    if fetch.favicon_mmh3 and fetch.favicon_mmh3 not in FAVICON_STOPLIST:
        p = _upsert_pivot(session, target, "favicon_mmh3", fetch.favicon_mmh3)
        pivots.append(p)
        _link_cluster(session, target, "favicon_mmh3", fetch.favicon_mmh3)

    if fetch.dom_simhash:
        p = _upsert_pivot(session, target, "dom_simhash", fetch.dom_simhash)
        pivots.append(p)
        _link_cluster(session, target, "dom_simhash", fetch.dom_simhash)

    for aid in fetch.analytics_ids or []:
        p = _upsert_pivot(session, target, "analytics_id", aid)
        pivots.append(p)
        _link_cluster(session, target, "analytics_id", aid)

    for wtype, values in (fetch.widgets or {}).items():
        if isinstance(values, list):
            for v in values[:5]:
                pivots.append(_upsert_pivot(session, target, f"widget_{wtype}", str(v)))

    # Non-CDN IP pivot only
    if not target.is_cdn and target.ips:
        for ip in target.ips[:2]:
            pivots.append(_upsert_pivot(session, target, "origin_ip", ip))

    # Direct discovery loop: ingest redirect hops, final_url, amphtml, and canonical links
    for u in _collect_direct_redirect_urls(target, fetch):
        ingest_sighting(
            session,
            u,
            collector="pivot_direct",
            source_ref=f"target:{target.id}",
            context={"parent_target_id": target.id, "parent_url": target.submit_url},
            category_hint=target.category,
            priority=55,
        )

    # Hidden HTML links (<a>/<iframe>), client-side redirects, and visible gambling CTA buttons
    html = load_fetch_html(fetch)
    if html:
        base_url = fetch.final_url or target.submit_url
        max_hidden = (
            HIDDEN_LINK_MAX_PER_PIVOT
            if target.first_source in HIDDEN_PIVOT_SOURCES
            else HIDDEN_LINK_MAX_PER_TARGET
        )
        hidden_entries = extract_hidden_entry_urls(
            html,
            base_url=base_url,
            parent_host=target.host,
            max_urls=max_hidden,
        )
        child_hint = None if target.category == "compromised_site" else target.category
        for item in hidden_entries:
            collector_name = (
                "pivot_redirect"
                if item["source_kind"] == "client_redirect"
                else "pivot_hidden_link"
            )
            ingest_sighting(
                session,
                item["url"],
                collector=collector_name,
                source_ref=f"target:{target.id}",
                context={
                    "parent_target_id": target.id,
                    "parent_url": target.submit_url,
                    "kind": item["source_kind"],
                    "hide_method": item.get("hide_method") or "",
                    "anchor": item.get("anchor") or "",
                },
                category_hint=child_hint,
                priority=55,
            )

        if _should_extract_visible_cta(target):
            max_cta = (
                CTA_LINK_MAX_PER_PIVOT
                if target.first_source in CTA_PIVOT_SOURCES
                else CTA_LINK_MAX_PER_TARGET
            )
            cta_entries = extract_cta_entry_urls(
                html,
                base_url=base_url,
                parent_host=target.host,
                max_urls=max_cta,
            )
            for item in cta_entries:
                ingest_sighting(
                    session,
                    item["url"],
                    collector="pivot_cta",
                    source_ref=f"target:{target.id}",
                    context={
                        "parent_target_id": target.id,
                        "parent_url": target.submit_url,
                        "kind": item["source_kind"],
                        "match_via": item.get("hide_method") or "",
                        "anchor": item.get("anchor") or "",
                    },
                    category_hint="gambling",
                    priority=55,
                )

    return pivots


def _latest_harvest_fetches(session: Session, target: Target) -> list[Fetch]:
    """Latest usable browser fetches for `target`, falling back to `http_probe`."""
    rows = (
        session.execute(
            select(Fetch)
            .where(
                Fetch.target_id == target.id,
                Fetch.profile.in_((*_HARVEST_BROWSER_PROFILES, "http_probe")),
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
    browser = [latest[p] for p in _HARVEST_BROWSER_PROFILES if p in latest]
    if browser:
        return browser
    probe = latest.get("http_probe")
    return [probe] if probe is not None else []


def _ref_set_uncached(session: Session, list_name: str) -> set[str]:
    rows = (
        session.execute(select(ReferenceList.value).where(ReferenceList.list_name == list_name))
        .scalars()
        .all()
    )
    return {v.lower() for v in rows}


def _preview_ingest_status(
    raw_url: str,
    *,
    platform_suffixes: set[str],
    never_submit: set[str],
    official_brands: set[str],
    known_event_keys: set[str],
    category_hint: str | None,
) -> str:
    """Mirror `ingest_sighting` status classification without touching the database."""
    norm = normalize_url(raw_url, platform_suffixes=platform_suffixes or None)
    if norm.is_social_pivot:
        return "social_pivot"
    if not norm.is_valid_event_url:
        return "skipped_invalid"
    safety = evaluate_safety_gate(
        norm,
        context_text=category_hint or "",
        never_submit_domains=never_submit,
        official_brand_domains=official_brands,
    )
    if not safety.allow_ingest:
        return "skipped_excluded"
    if safety.do_not_fetch:
        return "sensitive_blocked"
    if norm.event_key in known_event_keys:
        return "existing"
    if norm.event_key:
        known_event_keys.add(norm.event_key)
    return "created"


def harvest_hidden_links_from_existing(
    session: Session,
    *,
    dry_run: bool = False,
    limit: int | None = None,
) -> dict[str, Any]:
    """Backfill hidden HTML links and client-side redirects from already-fetched targets.

    Scans saved `.html.gz` evidence of `auto_valid`, `manual_valid`, and `needs_manual` targets.
    When `dry_run=True`, performs zero database writes and reports the exact counts and sample
    URLs that a real run would queue.
    """
    q = (
        select(Target)
        .where(
            Target.verification_status.in_(_HARVEST_TARGET_STATUSES),
            Target.do_not_fetch.is_(False),
        )
        .order_by(Target.id.asc())
    )
    if limit is not None and limit > 0:
        q = q.limit(limit)
    targets = session.execute(q).scalars().all()

    platform_suffixes: set[str] = set()
    never_submit: set[str] = set()
    official_brands: set[str] = set()
    known_event_keys: set[str] = set()
    if dry_run:
        platform_suffixes = _ref_set_uncached(session, "platform_suffixes")
        never_submit = _ref_set_uncached(session, "never_submit")
        official_brands = _ref_set_uncached(session, "official_brand_domains")
        known_event_keys = set(session.execute(select(Target.event_key)).scalars().all())

    counts: Counter[str] = Counter()
    samples: list[dict[str, Any]] = []
    parents_with_html = 0
    parents_with_links = 0
    urls_found = 0

    for target in targets:
        fetches = _latest_harvest_fetches(session, target)
        max_hidden = (
            HIDDEN_LINK_MAX_PER_PIVOT
            if target.first_source in HIDDEN_PIVOT_SOURCES
            else HIDDEN_LINK_MAX_PER_TARGET
        )
        loaded_any = False
        per_parent: dict[str, dict[str, str]] = {}
        for fetch in fetches:
            html = load_fetch_html(fetch)
            if html is None:
                continue
            loaded_any = True
            extracted = extract_hidden_entry_urls(
                html,
                base_url=fetch.final_url or target.submit_url,
                parent_host=target.host,
                max_urls=max_hidden,
            )
            for item in extracted:
                if item["url"] not in per_parent:
                    per_parent[item["url"]] = item
                    if len(per_parent) >= max_hidden:
                        break
            if len(per_parent) >= max_hidden:
                break

        if loaded_any:
            parents_with_html += 1
        if not per_parent:
            continue

        parents_with_links += 1
        child_hint = None if target.category == "compromised_site" else target.category

        for item in per_parent.values():
            urls_found += 1
            if dry_run:
                status = _preview_ingest_status(
                    item["url"],
                    platform_suffixes=platform_suffixes,
                    never_submit=never_submit,
                    official_brands=official_brands,
                    known_event_keys=known_event_keys,
                    category_hint=child_hint,
                )
            else:
                collector_name = (
                    "pivot_redirect"
                    if item["source_kind"] == "client_redirect"
                    else "pivot_hidden_link"
                )
                res = ingest_sighting(
                    session,
                    item["url"],
                    collector=collector_name,
                    source_ref=f"target:{target.id}",
                    context={
                        "parent_target_id": target.id,
                        "parent_url": target.submit_url,
                        "kind": item["source_kind"],
                        "hide_method": item.get("hide_method") or "",
                        "anchor": item.get("anchor") or "",
                    },
                    category_hint=child_hint,
                    priority=55,
                )
                status = res.status

            counts[status] += 1
            if status == "created" and len(samples) < 25:
                samples.append(
                    {
                        "parent_id": target.id,
                        "parent_url": target.submit_url,
                        "url": item["url"],
                        "kind": item["source_kind"],
                        "hide_method": item.get("hide_method") or "",
                        "anchor": item.get("anchor") or "",
                    }
                )

    return {
        "dry_run": dry_run,
        "parents_scanned": len(targets),
        "parents_with_html": parents_with_html,
        "parents_with_links": parents_with_links,
        "urls_found": urls_found,
        "created": counts.get("created", 0),
        "existing": counts.get("existing", 0),
        "social_pivot": counts.get("social_pivot", 0),
        "sensitive_blocked": counts.get("sensitive_blocked", 0),
        "skipped": counts.get("skipped_invalid", 0) + counts.get("skipped_excluded", 0),
        "samples": samples,
    }


def harvest_cta_and_redirect_links(
    session: Session,
    *,
    dry_run: bool = False,
    limit: int | None = None,
) -> dict[str, Any]:
    """Backfill redirect hops (`redirect_chain`/`final_url`) and visible Login/Daftar CTA buttons
    from already-confirmed (`auto_valid` / `manual_valid`) targets.

    - Redirect hops are harvested from all valid targets (including manually approved targets whose
      redirects weren't previously pivoted).
    - Visible Login/Daftar/Link-Alternatif CTA buttons are harvested ONLY from confirmed `gambling`
      targets (never compromised legitimate sites).
    """
    q = (
        select(Target)
        .where(
            Target.verification_status.in_(_CTA_HARVEST_STATUSES),
            Target.do_not_fetch.is_(False),
        )
        .order_by(Target.id.asc())
    )
    if limit is not None and limit > 0:
        q = q.limit(limit)
    targets = session.execute(q).scalars().all()

    platform_suffixes: set[str] = set()
    never_submit: set[str] = set()
    official_brands: set[str] = set()
    known_event_keys: set[str] = set()
    if dry_run:
        platform_suffixes = _ref_set_uncached(session, "platform_suffixes")
        never_submit = _ref_set_uncached(session, "never_submit")
        official_brands = _ref_set_uncached(session, "official_brand_domains")
        known_event_keys = set(session.execute(select(Target.event_key)).scalars().all())

    counts: Counter[str] = Counter()
    samples: list[dict[str, Any]] = []
    parents_with_html = 0
    parents_with_links = 0
    urls_found = 0

    for target in targets:
        fetches = _latest_harvest_fetches(session, target)
        loaded_any = False
        per_parent: dict[str, dict[str, str]] = {}

        # 1. Auto-redirect hops & final_url from fetches
        for fetch in fetches:
            for u in _collect_direct_redirect_urls(target, fetch):
                if u not in per_parent:
                    per_parent[u] = {
                        "url": u,
                        "source_kind": "redirect_hop",
                        "hide_method": "http_or_nav_redirect",
                        "anchor": "",
                    }

        # 2. Visible Login/Daftar/Link-Alternatif CTA buttons (confirmed gambling pages only)
        if _should_extract_visible_cta(target):
            max_cta = (
                CTA_LINK_MAX_PER_PIVOT
                if target.first_source in CTA_PIVOT_SOURCES
                else CTA_LINK_MAX_PER_TARGET
            )
            cta_count = 0
            for fetch in fetches:
                html = load_fetch_html(fetch)
                if html is None:
                    continue
                loaded_any = True
                extracted = extract_cta_entry_urls(
                    html,
                    base_url=fetch.final_url or target.submit_url,
                    parent_host=target.host,
                    max_urls=max_cta - cta_count,
                )
                for item in extracted:
                    if item["url"] not in per_parent:
                        per_parent[item["url"]] = item
                        cta_count += 1
                        if cta_count >= max_cta:
                            break
                if cta_count >= max_cta:
                    break

        if loaded_any:
            parents_with_html += 1
        if not per_parent:
            continue

        parents_with_links += 1
        for item in per_parent.values():
            urls_found += 1
            is_cta = item["source_kind"] == "visible_cta"
            child_hint = "gambling" if is_cta else target.category
            if dry_run:
                status = _preview_ingest_status(
                    item["url"],
                    platform_suffixes=platform_suffixes,
                    never_submit=never_submit,
                    official_brands=official_brands,
                    known_event_keys=known_event_keys,
                    category_hint=child_hint,
                )
            else:
                res = ingest_sighting(
                    session,
                    item["url"],
                    collector="pivot_cta" if is_cta else "pivot_direct",
                    source_ref=f"target:{target.id}",
                    context={
                        "parent_target_id": target.id,
                        "parent_url": target.submit_url,
                        "kind": item["source_kind"],
                        "match_via": item.get("hide_method") or "",
                        "anchor": item.get("anchor") or "",
                    },
                    category_hint=child_hint,
                    priority=55,
                )
                status = res.status

            counts[status] += 1
            if status == "created" and len(samples) < 25:
                samples.append(
                    {
                        "parent_id": target.id,
                        "parent_url": target.submit_url,
                        "url": item["url"],
                        "kind": item["source_kind"],
                        "hide_method": item.get("hide_method") or "",
                        "anchor": item.get("anchor") or "",
                    }
                )

    return {
        "dry_run": dry_run,
        "parents_scanned": len(targets),
        "parents_with_html": parents_with_html,
        "parents_with_links": parents_with_links,
        "urls_found": urls_found,
        "created": counts.get("created", 0),
        "existing": counts.get("existing", 0),
        "social_pivot": counts.get("social_pivot", 0),
        "sensitive_blocked": counts.get("sensitive_blocked", 0),
        "skipped": counts.get("skipped_invalid", 0) + counts.get("skipped_excluded", 0),
        "samples": samples,
    }


def generate_brand_permutations(domain_label: str, *, max_variants: int = 12) -> list[str]:
    """
    Generate small, rate-limited brand rotation candidates (§4.6), e.g.:
    `slotgacor88` -> `slotgacor89.xyz`, `slotgacor99.vip`, etc.
    """
    label = domain_label.lower().strip()
    candidates: list[str] = []
    m = _BRAND_NUM_RE.match(label)
    if m:
        stem, num_str = m.group(1), m.group(2)
        num = int(num_str)
        next_nums = [num + 1, num + 2, 88, 99, 777, 138]
        for n in next_nums:
            if n == num:
                continue
            for tld in _CHEAP_TLDS[:2]:
                candidates.append(f"{stem}{n}.{tld}")
    else:
        for tld in _CHEAP_TLDS:
            candidates.append(f"{label}.{tld}")
    return candidates[:max_variants]
