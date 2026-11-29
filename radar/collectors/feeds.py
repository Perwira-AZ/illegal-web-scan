"""Passive public threat-feed collector: OpenPhish, URLhaus, PhishStats (DESIGN.md §4.9)."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, utcnow

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
URLHAUS_RECENT_API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/200/"
URLHAUS_RECENT_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
PHISHSTATS_URL = "https://phishstats.info:2096/api/phishing?_where=(countrycode,eq,ID)&_sort=-id&_size=100"

_ID_FILTER_RE = re.compile(
    r"(?:\.id(?:/|$)|brimo|bca|bni|mandiri|livin|dana|ovo|gopay|bansos|pkh|beacukai|"
    r"tilang|etle|pegadaian|slot|gacor|togel|toto|maxwin|pinjol|ojk|indonesia)",
    re.IGNORECASE,
)


@dataclass
class FeedsRunSummary:
    urls_inspected: int = 0
    matched_id: int = 0
    new_targets: int = 0
    errors: list[str] | None = None


def is_indonesia_relevant(url: str, extra_text: str = "") -> bool:
    return bool(_ID_FILTER_RE.search(f"{url} {extra_text}"))


async def run_feeds_collector(
    session: Session,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> FeedsRunSummary:
    """Import fresh Indonesia-relevant URLs from OpenPhish, URLhaus, and PhishStats."""
    settings = get_settings()
    summary = FeedsRunSummary(errors=[])

    run = CollectorRun(collector="feeds", params={}, status="running")
    session.add(run)
    session.flush()

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0, follow_redirects=True)
    try:
        # 1. OpenPhish community feed
        try:
            r = await client.get(OPENPHISH_FEED_URL)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    url = line.strip()
                    if not url:
                        continue
                    summary.urls_inspected += 1
                    if is_indonesia_relevant(url):
                        summary.matched_id += 1
                        res = ingest_sighting(
                            session,
                            url,
                            collector="openphish",
                            source_ref="openphish_community",
                            category_hint="phishing",
                        )
                        if res.status == "created":
                            summary.new_targets += 1
        except Exception as exc:
            summary.errors.append(f"openphish: {exc}")

        # 2. URLhaus recent feed (API with Auth-Key, or public keyless CSV feed)
        try:
            if settings.urlhaus_api_key:
                r = await client.get(
                    URLHAUS_RECENT_API_URL, headers={"Auth-Key": settings.urlhaus_api_key}
                )
                if r.status_code == 200:
                    for entry in (r.json().get("urls") or []):
                        url = entry.get("url") or ""
                        tags = " ".join(entry.get("tags") or [])
                        summary.urls_inspected += 1
                        if url and is_indonesia_relevant(url, tags):
                            summary.matched_id += 1
                            res = ingest_sighting(
                                session,
                                url,
                                collector="urlhaus",
                                source_ref=str(entry.get("id") or "urlhaus"),
                                context={"tags": entry.get("tags"), "threat": entry.get("threat")},
                                category_hint="phishing",
                            )
                            if res.status == "created":
                                summary.new_targets += 1
            else:
                r = await client.get(URLHAUS_RECENT_CSV_URL)
                if r.status_code == 200:
                    lines = [ln for ln in r.text.splitlines() if ln and not ln.startswith("#")]
                    for row in csv.reader(io.StringIO("\n".join(lines[:500]))):
                        if len(row) < 7:
                            continue
                        uh_id, url, threat, tags = row[0], row[2], row[5], row[6]
                        summary.urls_inspected += 1
                        if url and is_indonesia_relevant(url, f"{threat} {tags}"):
                            summary.matched_id += 1
                            res = ingest_sighting(
                                session,
                                url,
                                collector="urlhaus",
                                source_ref=uh_id,
                                context={"tags": tags, "threat": threat},
                                category_hint="phishing",
                            )
                            if res.status == "created":
                                summary.new_targets += 1
        except Exception as exc:
            summary.errors.append(f"urlhaus: {exc}")

        # 3. PhishStats Indonesia filter
        try:
            r = await client.get(PHISHSTATS_URL)
            if r.status_code == 200 and isinstance(r.json(), list):
                for entry in r.json():
                    url = entry.get("url") or ""
                    title = entry.get("title") or ""
                    summary.urls_inspected += 1
                    if url:
                        summary.matched_id += 1
                        res = ingest_sighting(
                            session,
                            url,
                            collector="phishstats",
                            source_ref=str(entry.get("id") or "phishstats"),
                            context={"title": title, "score": entry.get("score")},
                            category_hint="phishing",
                        )
                        if res.status == "created":
                            summary.new_targets += 1
        except Exception as exc:
            summary.errors.append(f"phishstats: {exc}")

        run.status = "done"
        run.found = summary.matched_id
        run.new_targets = summary.new_targets
        run.error = "; ".join(summary.errors[:5]) if summary.errors else None
        run.finished_at = utcnow()
        session.flush()
        return summary
    finally:
        if own_client:
            await client.aclose()
