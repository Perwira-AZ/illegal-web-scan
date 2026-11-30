"""Command-line interface for Radar (`radar init-db`, `seed`, `web`, `worker`, `scheduler`, `collect`)."""

from __future__ import annotations

import argparse
import asyncio
import logging

import uvicorn

from radar.collectors.brave import run_brave_collector
from radar.collectors.crtsh import run_crtsh_collector
from radar.collectors.feeds import run_feeds_collector
from radar.collectors.urlscan import search_urlscan
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import Target
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.decision import reclassify_existing_waves
from radar.verify.enrich import enrich_target
from radar.verify.pipeline import verify_target
from radar.web.export_service import generate_writeup_csv
from radar.workers.runner import run_scheduler_daemon, run_worker_loop

WORKER_ROLE_MAP = {
    "all": [
        "enrich", "verify", "liveness", "classify", "hub_expand", "second_look",
        "collect_brave", "collect_urlscan", "collect_crtsh", "collect_feeds",
    ],
    "collector": ["collect_brave", "collect_urlscan", "collect_crtsh", "collect_feeds", "hub_expand"],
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
    p_collect.add_argument("name", choices=["brave", "urlscan", "crtsh", "feeds"])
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
        help="Re-evaluate wave assignments for existing valid targets (moves SEO poisoning / hidden HTML to Wave 3 Singles)",
    )
    p_rewave.add_argument("--dry-run", action="store_true", help="Preview changes without modifying the database")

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
                elif args.name == "urlscan":
                    print(await search_urlscan(s))
                elif args.name == "crtsh":
                    print(await run_crtsh_collector(s))
                elif args.name == "feeds":
                    print(await run_feeds_collector(s))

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
        mode_lbl = "DRY RUN" if args.dry_run else "APPLIED"
        print(
            f"[{mode_lbl}] Scanned {result['scanned']} valid targets: "
            f"moved_to_wave3={result['moved_to_wave3']}, moved_other={result['moved_other']}, "
            f"unchanged={result['unchanged']}, notes_drafted={result['notes_drafted']}"
        )
        for sample in result["samples"]:
            print(f"  #{sample['id']} W{sample['from']} -> W{sample['to']} ({sample['reason']}): {sample['url']}")


if __name__ == "__main__":
    main()
