"""Command-line interface for Radar (`radar init-db`, `seed`, `web`, `worker`, `scheduler`, `collect`)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import logging
import sys
from collections import Counter

import uvicorn

from radar.collectors.brave import run_brave_collector
from radar.collectors.censys import run_censys_collector
from radar.collectors.crtsh import run_crtsh_collector
from radar.collectors.feeds import run_feeds_collector
from radar.collectors.fofa import run_fofa_collector
from radar.collectors.pivots import (
    harvest_cta_and_redirect_links,
    harvest_hidden_links_from_existing,
)
from radar.collectors.serpapi import run_serpapi_collector
from radar.collectors.urlscan import search_urlscan
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import Target
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.decision import reclassify_existing_waves
from radar.verify.enrich import enrich_target
from radar.verify.pipeline import (
    PREFLIGHT_JOB_PRIORITY,
    HostDailyCapReached,
    check_liveness,
    enqueue_preflight_liveness,
    query_preflight_targets,
    verify_target,
)
from radar.verify.recheck import recheck_rejected_targets
from radar.web.export_service import NON_LIVE_EXPORT_STATUSES, generate_writeup_csv
from radar.workers.runner import run_scheduler_daemon, run_worker_loop

WORKER_ROLE_MAP = {
    "all": [
        "enrich", "verify", "liveness", "classify", "hub_expand", "second_look",
        "collect_brave", "collect_serpapi", "collect_urlscan", "collect_crtsh",
        "collect_feeds", "collect_fofa", "collect_censys",
    ],
    "collector": [
        "collect_brave", "collect_serpapi", "collect_urlscan", "collect_crtsh",
        "collect_feeds", "collect_fofa", "collect_censys", "hub_expand",
    ],
    "enricher": ["enrich"],
    # Browser container: no API keys, restricted DB role. Hands LLM work to the classifier.
    "verifier": ["verify", "liveness"],
    # Holds the LLM keys: first pass (classify) and approved second looks.
    "classifier": ["classify", "second_look"],
}


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    parser = argparse.ArgumentParser(prog="radar", description="Radar anti-illegal-web CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-db", help="Create database tables and load seed YAML files")
    sub.add_parser("seed", help="Reload seeds/*.yaml idempotently")
    sub.add_parser(
        "apply-roles",
        help="Create the restricted radar_verifier DB role (Postgres; run after init-db)",
    )

    p_web = sub.add_parser("web", help="Run the FastAPI review & operations UI")
    p_web.add_argument("--host", default=None)
    p_web.add_argument("--port", type=int, default=None)

    p_worker = sub.add_parser("worker", help="Run a background job worker")
    p_worker.add_argument("--role", choices=list(WORKER_ROLE_MAP.keys()), default="all")
    p_worker.add_argument("--no-browser", action="store_true", help="Use HTTP probe only (skip Playwright)")

    sub.add_parser("scheduler", help="Run the APScheduler collector/recheck scheduler")

    p_collect = sub.add_parser("collect", help="Run a single collector immediately")
    p_collect.add_argument(
        "name",
        choices=["brave", "serpapi", "urlscan", "crtsh", "feeds", "fofa", "censys"],
    )
    p_collect.add_argument("--max-queries", type=int, default=10)
    p_collect.add_argument("--freshness", default=None)

    p_verify = sub.add_parser("verify-url", help="Ingest, enrich, and verify a single URL right now")
    p_verify.add_argument("url")
    p_verify.add_argument("--no-browser", action="store_true")
    p_verify.add_argument("--no-llm", action="store_true")

    p_csv = sub.add_parser("export-csv", help="Print write-up CSV to stdout")
    p_csv.add_argument("--output", "-o", default=None)

    p_rewave = sub.add_parser(
        "reclassify-waves",
        help=(
            "Recheck waves of valid targets: pages whose illegal content is only in hidden HTML "
            "go to Wave 3 (single entry with note); pages with visible illegal content go back "
            "to the bulk waves"
        ),
    )
    p_rewave.add_argument("--dry-run", action="store_true", help="Preview changes without modifying the database")
    p_rewave.add_argument(
        "--csv",
        metavar="PATH",
        default=None,
        help="Write one row per checked target to PATH ('-' for stdout; the summary then goes to stderr)",
    )

    p_harvest = sub.add_parser(
        "harvest-hidden-links",
        help=(
            "Scan saved HTML of verified/manual targets for hidden links and client-side "
            "redirects, and queue newly discovered sites as targets"
        ),
    )
    p_harvest.add_argument(
        "--dry-run", action="store_true", help="Preview extracted entries without modifying the database"
    )
    p_harvest.add_argument(
        "--limit", type=int, default=None, help="Maximum number of parent targets to scan"
    )

    p_cta = sub.add_parser(
        "harvest-cta-links",
        help=(
            "Backfill redirect destinations and visible Login/Daftar/Link-Alternatif CTA button "
            "links from already-confirmed valid targets (passive HTML scan; no clicking)"
        ),
    )
    p_cta.add_argument(
        "--dry-run", action="store_true", help="Preview extracted CTA/redirect entries without writing"
    )
    p_cta.add_argument(
        "--limit", type=int, default=None, help="Maximum number of valid parent targets to scan"
    )

    p_recheck = sub.add_parser(
        "recheck-rejected",
        help=(
            "Give auto-rejected pages the AI never judged (keyword-score rejections, cloaked "
            "pages) a free first pass, then apply today's decision rules"
        ),
    )
    p_recheck.add_argument("--dry-run", action="store_true", help="List what would be queued; change nothing")
    p_recheck.add_argument(
        "--csv",
        metavar="PATH",
        default=None,
        help="Write one row per auto-rejected target to PATH ('-' for stdout; the summary then goes to stderr)",
    )

    p_preflight = sub.add_parser(
        "preflight-check",
        help=(
            "Re-probe valid unsubmitted *.pages.dev targets (or --all / --host-suffix) to catch "
            "redirects to legal sites, cleaned pages, and 404/takedowns before submission"
        ),
    )
    p_preflight.add_argument(
        "--all",
        action="store_true",
        dest="all_targets",
        help="Check all valid unsubmitted targets instead of *.pages.dev only",
    )
    p_preflight.add_argument(
        "--host-suffix",
        default=None,
        help="Optional host suffix filter (default: pages.dev unless --all is passed)",
    )
    p_preflight.add_argument(
        "--enqueue",
        action="store_true",
        help="Enqueue high-priority liveness jobs for the verifier worker instead of probing inline",
    )
    p_preflight.add_argument(
        "--priority",
        type=int,
        default=PREFLIGHT_JOB_PRIORITY,
        help=f"Job priority when used with --enqueue (default: {PREFLIGHT_JOB_PRIORITY})",
    )
    p_preflight.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview how many targets match without probing or modifying the database",
    )

    args = parser.parse_args(argv)
    settings = get_settings()

    if args.cmd in ("init-db", "seed"):
        init_db()
        with get_session() as s:
            counts = seed_all(s)
        print("Seeded:", counts)

    elif args.cmd == "apply-roles":
        from radar.db.roles import apply_db_roles
        from radar.db.session import get_engine

        done = apply_db_roles(get_engine(), settings.verifier_db_password)
        print("radar_verifier role applied" if done else "Skipped (not PostgreSQL)")

    elif args.cmd == "web":
        uvicorn.run(
            "radar.web.app:app",
            host=args.host or settings.web_host,
            port=args.port or settings.web_port,
            reload=False,
        )

    elif args.cmd == "worker":
        init_db()
        asyncio.run(
            run_worker_loop(WORKER_ROLE_MAP[args.role], use_browser=not args.no_browser)
        )

    elif args.cmd == "scheduler":
        init_db()
        run_scheduler_daemon()

    elif args.cmd == "collect":
        init_db()

        async def _run():
            with get_session() as s:
                if args.name == "brave":
                    print(await run_brave_collector(s, max_queries=args.max_queries, freshness_override=args.freshness))
                elif args.name == "serpapi":
                    print(await run_serpapi_collector(s, max_queries=args.max_queries, freshness_override=args.freshness))
                elif args.name == "urlscan":
                    print(await search_urlscan(s))
                elif args.name == "crtsh":
                    print(await run_crtsh_collector(s))
                elif args.name == "feeds":
                    print(await run_feeds_collector(s))
                elif args.name == "fofa":
                    print(await run_fofa_collector(s, max_queries=args.max_queries))
                elif args.name == "censys":
                    print(await run_censys_collector(s, max_queries=args.max_queries))

        asyncio.run(_run())

    elif args.cmd == "verify-url":
        init_db()

        async def _run_one():
            with get_session() as s:
                seed_all(s)
                res = ingest_sighting(s, args.url, collector="cli", enqueue=False)
                if not res.target_id:
                    print("Skipped:", res)
                    return
                t = s.get(Target, res.target_id)
                if t and not t.do_not_fetch:
                    await enrich_target(s, t)
                    await verify_target(
                        s, t, use_browser=not args.no_browser, run_llm=not args.no_llm
                    )
                print(
                    f"Target #{t.id} | {t.submit_url} | status={t.verification_status} | "
                    f"cat={t.category} | score={t.rule_score} ({t.rule_band}) | checks={t.manual_checks}"
                )

        asyncio.run(_run_one())

    elif args.cmd == "export-csv":
        with get_session() as s:
            csv_text = generate_writeup_csv(s)
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(csv_text)
            print(f"Wrote {args.output}")
        else:
            print(csv_text)

    elif args.cmd == "reclassify-waves":
        init_db()
        with get_session() as s:
            result = reclassify_existing_waves(s, dry_run=args.dry_run)
            if args.dry_run:
                s.rollback()  # belt and braces: a preview must never write
        out = sys.stderr if args.csv == "-" else sys.stdout
        if args.csv:
            _write_rows_csv(result["rows"], args.csv)
        _print_reclassify_summary(result, out=out, csv_path=args.csv)

    elif args.cmd == "recheck-rejected":
        init_db()
        with get_session() as s:
            result = recheck_rejected_targets(s, dry_run=args.dry_run)
            if args.dry_run:
                s.rollback()  # a preview must never write
        out = sys.stderr if args.csv == "-" else sys.stdout
        if args.csv:
            _write_rows_csv(result["rows"], args.csv)
        _print_recheck_summary(result, out=out, csv_path=args.csv)

    elif args.cmd == "harvest-hidden-links":
        init_db()
        with get_session() as s:
            result = harvest_hidden_links_from_existing(
                s, dry_run=args.dry_run, limit=args.limit
            )
            if args.dry_run:
                s.rollback()  # belt and braces: a preview must never write
        _print_harvest_summary(result)

    elif args.cmd == "harvest-cta-links":
        init_db()
        with get_session() as s:
            result = harvest_cta_and_redirect_links(
                s, dry_run=args.dry_run, limit=args.limit
            )
            if args.dry_run:
                s.rollback()  # belt and braces: a preview must never write
        _print_harvest_summary(result)

    elif args.cmd == "preflight-check":
        init_db()
        host_suffix = None if args.all_targets else (args.host_suffix or "pages.dev")
        scope_label = f"*.{host_suffix.lstrip('.')}" if host_suffix else "all valid unsubmitted"
        if args.enqueue or args.dry_run:
            with get_session() as s:
                if args.enqueue:
                    res = enqueue_preflight_liveness(
                        s,
                        host_suffix=host_suffix,
                        priority=args.priority,
                        dry_run=args.dry_run,
                    )
                    if args.dry_run:
                        s.rollback()
                    _print_preflight_enqueue_summary(res)
                else:
                    matched = query_preflight_targets(s, host_suffix=host_suffix)
                    s.rollback()
                    print(
                        f"[DRY RUN, nothing changed] Matched {len(matched)} {scope_label} target(s)."
                    )
                    for t in matched[:15]:
                        print(f"  #{t.id} [{t.liveness or 'unknown'}] {t.submit_url}")
                    if len(matched) > 15:
                        print(f"  ... and {len(matched) - 15} more")
        else:
            async def _run_preflight_inline() -> None:
                counts: Counter[str] = Counter()
                flagged: list[tuple[int, str, str]] = []
                with get_session() as s:
                    targets = query_preflight_targets(s, host_suffix=host_suffix)
                    total = len(targets)
                    for t in targets:
                        try:
                            await check_liveness(s, t)
                        except HostDailyCapReached:
                            counts["deferred_daily_cap"] += 1
                            continue
                        status = t.liveness or "unknown"
                        counts[status] += 1
                        if status in NON_LIVE_EXPORT_STATUSES:
                            flagged.append((t.id, status, t.submit_url))
                        s.commit()
                print(f"[APPLIED] Probed {total} {scope_label} target(s).")
                for st, cnt in sorted(counts.items()):
                    print(f"  {cnt:>5}  {st}")
                if flagged:
                    print(f"\nHeld back from /export ({len(flagged)}):")
                    for tid, st, url in flagged[:30]:
                        print(f"  #{tid} [{st}] {url}")
                    if len(flagged) > 30:
                        print(f"  ... and {len(flagged) - 30} more")

            asyncio.run(_run_preflight_inline())


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: object) -> object:
    """Page-derived text must not run as a formula when the report is opened in a spreadsheet."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def _write_rows_csv(rows: list[dict], path: str) -> None:
    fields = list(rows[0]) if rows else ["id", "url", "change"]
    fh = sys.stdout if path == "-" else open(path, "w", encoding="utf-8", newline="")
    try:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _csv_safe(v) for k, v in row.items()})
    finally:
        if fh is not sys.stdout:
            fh.close()


def _print_reclassify_summary(result: dict, *, out, csv_path: str | None) -> None:
    counts = result["counts"]
    rows = result["rows"]
    label = "DRY RUN, nothing changed" if result["dry_run"] else "APPLIED"

    def say(text: str = "") -> None:
        print(text, file=out)

    def wave(w: object) -> str:
        return f"W{w}" if w is not None else "W-"

    say(f"[{label}] Checked {result['scanned']} valid, unsubmitted targets.")
    say(f"  Into Wave 3, single entry with note: {counts.get('to_wave3', 0)}")
    say(f"  Out of Wave 3, back to bulk (illegal content visible): {counts.get('out_of_wave3', 0)}")
    say(f"  Other wave changes: {counts.get('wave_change', 0)}")
    vis = ", ".join(
        f"{k.split(':', 1)[1]} {v}" for k, v in sorted(counts.items()) if k.startswith("visibility:")
    )
    say(f"  Page check: {vis or 'none'}")
    notes = ", ".join(f"{k.split(':', 1)[1]} {v}" for k, v in sorted(counts.items()) if k.startswith("note:"))
    say(f"  Notes: {notes or 'no changes'}")

    for change, title in (
        ("to_wave3", "Into Wave 3"),
        ("out_of_wave3", "Out of Wave 3"),
        ("wave_change", "Other wave changes"),
    ):
        picked = [r for r in rows if r["change"] == change]
        if not picked:
            continue
        say()
        say(f"{title} ({len(picked)}):")
        for r in picked:
            detail = (
                r["hidden_terms"] or r["title_meta_terms"] or r["visible_terms"]
                or (f"redirects to {r['redirects_to']}" if r["redirects_to"] else "")
                or r["visibility_reason"]
            )
            say(f"  #{r['id']} {wave(r['wave_before'])} -> {wave(r['wave_after'])}  {r['wave_reason']} [{detail}]  {r['url']}")

    checked = [r for r in rows if r["check_applies"]]
    flagged = [
        (status, sum(1 for r in checked if r["visibility"] == status), hint)
        for status, hint in (
            ("uncertain", "the page check couldn't decide; look at these by hand"),
            ("no_illegal_text", "no gambling text in the saved HTML; confirm they are still illegal"),
            ("no_html", "no saved HTML to check"),
        )
    ]
    if any(n for _s, n, _h in flagged):
        say()
        say("Left in their bulk wave:")
        for status, n, hint in flagged:
            if n:
                say(f"  {status}: {n} ({hint})")
        say("  " + ("The CSV report lists them." if csv_path else "Rerun with --csv report.csv to list them."))


def _print_harvest_summary(result: dict) -> None:
    label = "DRY RUN, nothing changed" if result["dry_run"] else "APPLIED"
    action = "New targets to queue" if result["dry_run"] else "New targets queued"
    print(
        f"[{label}] Scanned {result['parents_scanned']} targets "
        f"({result['parents_with_html']} with saved HTML; "
        f"{result['parents_with_links']} had hidden/redirect links)."
    )
    print(f"  Candidate URLs extracted: {result['urls_found']}")
    print(f"  {action}: {result['created']}")
    print(f"  Already in database:      {result['existing']}")
    print(f"  Social pivots (t.me/wa):  {result['social_pivot']}")
    print(f"  Safety-gate blocked:      {result['sensitive_blocked']}")
    print(f"  Skipped (excluded/other): {result['skipped']}")
    samples = result.get("samples") or []
    if samples:
        print(f"\nSample new entries (showing {len(samples)}):")
        for item in samples:
            method = item["hide_method"] or item["kind"]
            print(
                f"  #{item['parent_id']} [{item['kind']} / {method}] "
                f"{item['url']}  (from {item['parent_url']})"
            )


def _print_recheck_summary(result: dict, *, out, csv_path: str | None) -> None:
    counts = result["counts"]
    queued = sum(v for k, v in counts.items() if k.startswith("recheck:"))
    left = sum(v for k, v in counts.items() if k.startswith("skip:"))
    label = "DRY RUN, nothing queued" if result["dry_run"] else "APPLIED"

    def say(text: str = "") -> None:
        print(text, file=out)

    say(f"[{label}] Checked {result['scanned']} auto-rejected targets.")
    say(f"  {'Would recheck' if result['dry_run'] else 'Queued for recheck'}: {queued}")
    for key, n in sorted(counts.items()):
        if key.startswith("recheck:"):
            say(f"    {n:>6}  {key.split(':', 1)[1]}")
    say(f"  Left as rejected: {left}")
    for key, n in sorted(counts.items()):
        if key.startswith("skip:"):
            say(f"    {n:>6}  {key.split(':', 1)[1]}")
    if queued and not result["dry_run"]:
        say()
        say("The classifier works through these after new pages (lower priority). Each one ends")
        say("as auto_valid, needs_manual (cloaked or unsure) or auto_rejected (the AI says benign).")
    if not csv_path and result["rows"]:
        say("Rerun with --csv report.csv to list every target.")


def _print_preflight_enqueue_summary(result: dict) -> None:
    label = "DRY RUN, nothing queued" if result["dry_run"] else "APPLIED"
    scope = "all valid unsubmitted" if result["scope"] == "all" else f"*.{result['scope']}"
    print(
        f"[{label}] Preflight liveness ({scope}, priority={result['priority']}): "
        f"{result['matched']} target(s) matched."
    )
    if not result["dry_run"]:
        print(f"  Newly queued:         {result['enqueued']}")
        print(f"  Priority-boosted:     {result['boosted']}")
        print(f"  Already queued/busy:  {result['already_queued']}")


if __name__ == "__main__":
    main()
