"""Pivot extraction, clustering, and brand-rotation helper (DESIGN.md §4.6)."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.intake import ingest_sighting
from radar.db.models import Cluster, Fetch, Pivot, Target, TargetPivot

# Generic CMS favicons that must never be pivoted on (§4.6)
FAVICON_STOPLIST = {
    "-1166125415",  # WordPress default
    "0",
}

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


def extract_pivots_from_fetch(session: Session, target: Target, fetch: Fetch) -> list[Pivot]:
    """
    Extract pivots from a fetched target (§4.6):
    - Favicon mmh3 / sha256 (excluding stoplist)
    - DOM simhash / screenshot phash (template fingerprints)
    - Analytics & chat widget IDs
    - Contact handles (wa.me, t.me)
    - Redirect hops, canonical, amphtml, and outbound mirror links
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

    # Direct discovery loop: ingest redirect hops, amphtml, canonical, and obvious mirror links
    direct_urls: list[str] = []
    for hop in fetch.redirect_chain or []:
        u = hop.get("url")
        if u and u != target.submit_url:
            direct_urls.append(u)
    if fetch.amphtml_url:
        direct_urls.append(fetch.amphtml_url)
    if fetch.canonical_url and fetch.canonical_url != target.submit_url:
        direct_urls.append(fetch.canonical_url)

    for u in direct_urls[:10]:
        ingest_sighting(
            session,
            u,
            collector="pivot_direct",
            source_ref=f"target:{target.id}",
            context={"parent_target_id": target.id},
            category_hint=target.category,
            priority=55,
        )

    return pivots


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
