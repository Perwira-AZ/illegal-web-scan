"""crt.sh Certificate Transparency wildcard poller (DESIGN.md §4.3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy.orm import Session

from radar.core.intake import ingest_sighting
from radar.db.models import CollectorRun, utcnow

CRTSH_URL = "https://crt.sh/"

DEFAULT_CRTSH_PATTERNS: list[tuple[str, str]] = [
    ("%slotgacor%", "gambling"),
    ("%maxwin%", "gambling"),
    ("%toto4d%", "gambling"),
    ("%togel%", "gambling"),
    ("%gacor88%", "gambling"),
    ("%slot777%", "gambling"),
    ("%judol%", "gambling"),
    ("%brimo%", "phishing"),
    ("%danakaget%", "phishing"),
    ("%bansos%", "phishing"),
    ("%pinjol%", "illegal_lending"),
    # Wave 4: Piracy & Adult rotating mirrors
    ("%lk21%", "piracy"),
    ("%indoxxi%", "piracy"),
    ("%rebahin%", "piracy"),
    ("%idlix%", "piracy"),
    ("%otakudesu%", "piracy"),
    ("%komikcast%", "piracy"),
    ("%score808%", "piracy"),
    ("%bgibola%", "piracy"),
    ("%bokep%", "adult"),
    ("%nekopoi%", "adult"),
]


@dataclass
class CrtshRunSummary:
    patterns_queried: int = 0
    certs_seen: int = 0
    new_targets: int = 0
    errors: list[str] | None = None


def _parse_not_before(raw: str | None) -> datetime | None:
    if not raw:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw[:19], fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


async def run_crtsh_collector(
    session: Session,
    patterns: list[tuple[str, str]] | None = None,
    *,
    max_age_days: int = 14,
    http_client: httpx.AsyncClient | None = None,
) -> CrtshRunSummary:
    """Poll crt.sh JSON API for recently issued certificates matching Indonesian patterns."""
    plist = patterns or DEFAULT_CRTSH_PATTERNS
    cutoff = datetime.now(UTC) - timedelta(days=max_age_days)
    summary = CrtshRunSummary(errors=[])

    run = CollectorRun(
        collector="crtsh",
        params={"patterns": len(plist), "max_age_days": max_age_days},
        status="running",
    )
    session.add(run)
    session.flush()

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=30.0, follow_redirects=True)
    try:
        seen_hosts: set[str] = set()
        for pattern, cat_hint in plist:
            try:
                resp = await client.get(
                    CRTSH_URL,
                    params={"q": pattern, "output": "json"},
                    headers={"User-Agent": "Radar-Passive-CT/0.1"},
                )
                if resp.status_code != 200:
                    summary.errors.append(f"{pattern}: HTTP {resp.status_code}")
                    continue
                summary.patterns_queried += 1
                rows = resp.json()
            except Exception as exc:
                # crt.sh is frequently slow/down; degrade gracefully (§4.3)
                summary.errors.append(f"{pattern}: {exc}")
                continue

            if not isinstance(rows, list):
                continue

            for entry in rows:
                nb = _parse_not_before(entry.get("not_before"))
                if nb is not None and nb < cutoff:
                    continue
                name_val = str(entry.get("name_value") or "")
                for line in name_val.splitlines():
                    host = line.strip().lower().lstrip("*.")
                    if not host or "." not in host or host in seen_hosts:
                        continue
                    seen_hosts.add(host)
                    summary.certs_seen += 1
                    res = ingest_sighting(
                        session,
                        f"https://{host}",
                        collector="crtsh",
                        source_ref=str(entry.get("id") or pattern),
                        context={
                            "pattern": pattern,
                            "issuer": entry.get("issuer_name"),
                            "not_before": entry.get("not_before"),
                        },
                        category_hint=cat_hint,
                    )
                    if res.status == "created":
                        summary.new_targets += 1

        run.status = "done"
        run.found = summary.certs_seen
        run.new_targets = summary.new_targets
        run.api_units = summary.patterns_queried
        run.error = "; ".join(summary.errors[:5]) if summary.errors else None
        run.finished_at = utcnow()
        session.flush()
        return summary
    finally:
        if own_client:
            await client.aclose()
