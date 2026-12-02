"""Tests for Stage 0 pages.dev exclusion, decay-aware liveness, priority preflight, and export filtering."""

from __future__ import annotations

import html as html_lib
from datetime import datetime, timedelta

import httpx
import pytest
import respx
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi.testclient import TestClient
from sqlalchemy import select

from radar.cli import main as cli_main
from radar.collectors.urlscan import DEFAULT_URLSCAN_QUERIES
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.jobs import claim_next_job, enqueue_job
from radar.db.models import Dork, Job, Target, utcnow
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.pipeline import (
    PREFLIGHT_JOB_PRIORITY,
    check_liveness,
    enqueue_preflight_liveness,
)
from radar.web.app import create_app
from radar.web.export_service import build_wave_plan
from radar.workers.runner import (
    PREFLIGHT_MISFIRE_GRACE_S,
    SUBMISSION_PREFLIGHT_WIB,
    WIB,
    register_preflight_job,
    run_preflight_liveness_job,
)

CLEAN_LONG_HTML = (
    "<html><head><title>Kopi Nusantara Roastery</title></head>"
    "<body><h1>Kopi Arabika &amp; Robusta Pilihan</h1>"
    "<p>Kami menyajikan biji kopi segar dari petani lokal Gayo, Toraja, dan Kintamani. "
    "Setiap pesanan disangrai setiap minggu untuk menjaga aroma dan cita rasa alami "
    "bagi pecinta kopi rumahan maupun kedai kopi di seluruh Indonesia.</p></body></html>"
)

ACTIVE_GAMBLING_HTML = (
    "<html><head><title>Slot Gacor Maxwin Hari Ini</title></head>"
    "<body><h1>Situs Slot Gacor Pragmatic Play &amp; PG Soft</h1>"
    "<p>Daftar dan login sekarang! Minimal deposit 10k via QRIS dan DANA, "
    "garansi kekalahan dan RTP live tertinggi setiap hari.</p></body></html>"
)


@pytest.fixture()
def evidence_env(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("RADAR_HOST_MIN_INTERVAL_S", "0")
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _valid_target(
    db_session,
    url: str,
    *,
    category: str = "gambling",
    verification_status: str = "auto_valid",
    submission_status: str = "unsubmitted",
    liveness: str = "unknown",
    wave: int = 1,
    cloaking_detected: bool = False,
    judge_visible: bool | None = True,
) -> Target:
    res = ingest_sighting(db_session, url, collector="test", category_hint=category, enqueue=False)
    t = db_session.get(Target, res.target_id)
    assert t is not None
    t.category = category
    t.verification_status = verification_status
    t.submission_status = submission_status
    t.liveness = liveness
    t.wave = wave
    t.cloaking_detected = cloaking_detected
    t.judge_visible = judge_visible
    db_session.flush()
    return t


# --- Stage 0 pages.dev exclusion ----------------------------------------------------------------


def test_pages_dev_excluded_at_stage0_and_collectors_disabled(db_session):
    for url in (
        "https://slot88-promo.pages.dev/",
        "https://a.b.pages.dev/login",
        "https://pages.dev/",
    ):
        res = ingest_sighting(
            db_session, url, collector="urlscan", category_hint="gambling", enqueue=False
        )
        assert res.status == "skipped_excluded"
        assert res.target_id is None
        assert "pages.dev" in (res.reason or "")

    # Other Jamstack hosts (e.g. vercel.app) remain accepted
    ok = ingest_sighting(
        db_session, "https://slot88-promo.vercel.app/", collector="urlscan", enqueue=False
    )
    assert ok.status == "created"

    # Cloudflare Pages dork is disabled in seeds & urlscan no longer queries page.domain:pages.dev
    dork = db_session.execute(
        select(Dork).where(Dork.name == "Cloudflare Pages judol")
    ).scalar_one()
    assert dork.enabled is False
    assert all("pages.dev" not in q for _name, q, _cat in DEFAULT_URLSCAN_QUERIES)


# --- Content- & redirect-aware liveness checks --------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_liveness_detects_redirect_to_known_legal_sites(db_session, evidence_env):
    # 1. Redirect to Google (short page, known clean domain)
    t_google = _valid_target(
        db_session, "https://slot88-promo.vercel.app/", verification_status="manual_valid"
    )
    respx.get("https://slot88-promo.vercel.app/").mock(
        return_value=httpx.Response(302, headers={"location": "https://www.google.com/"})
    )
    respx.get("https://www.google.com/").mock(
        return_value=httpx.Response(
            200, text="<html><head><title>Google</title></head><body>Search the web</body></html>"
        )
    )
    await check_liveness(db_session, t_google)
    assert t_google.liveness == "redirected_clean"
    assert t_google.verification_status == "manual_valid"  # reviewer verdict untouched
    assert t_google.last_live_at is None

    # 2. Redirect to official bank domain (must NOT be confused with F1 phishing impersonation!)
    t_bca = _valid_target(db_session, "https://toto4d-login.vercel.app/")
    respx.get("https://toto4d-login.vercel.app/").mock(
        return_value=httpx.Response(301, headers={"location": "https://www.bca.co.id/"})
    )
    respx.get("https://www.bca.co.id/").mock(
        return_value=httpx.Response(
            200,
            text="<html><head><title>Bank BCA - Senantiasa di Sisi Anda</title></head>"
            "<body>Layanan perbankan resmi Bank Central Asia untuk nasabah individu dan bisnis.</body></html>",
        )
    )
    await check_liveness(db_session, t_bca)
    assert t_bca.liveness == "redirected_clean"

    # 3. Redirect to major legal site that returns an anti-bot challenge
    t_shopee = _valid_target(db_session, "https://gacor77-app.vercel.app/")
    respx.get("https://gacor77-app.vercel.app/").mock(
        return_value=httpx.Response(302, headers={"location": "https://shopee.co.id/"})
    )
    respx.get("https://shopee.co.id/").mock(
        return_value=httpx.Response(
            403,
            text="<html><head><title>Just a moment...</title></head>"
            "<body>Checking your browser before accessing...</body></html>",
        )
    )
    await check_liveness(db_session, t_shopee)
    assert t_shopee.liveness == "redirected_clean"


@pytest.mark.asyncio
@respx.mock
async def test_liveness_distinguishes_unknown_legal_redirect_from_gambling_mirror_and_spa(
    db_session, evidence_env
):
    # 1. Redirect to an unknown benign Indonesian business site (>=100 chars, 0 illegal signals)
    t_clean = _valid_target(db_session, "https://maxwin-v1.vercel.app/")
    respx.get("https://maxwin-v1.vercel.app/").mock(
        return_value=httpx.Response(302, headers={"location": "https://kopi-nusantara.co.id/"})
    )
    respx.get("https://kopi-nusantara.co.id/").mock(
        return_value=httpx.Response(200, text=CLEAN_LONG_HTML)
    )
    await check_liveness(db_session, t_clean)
    assert t_clean.liveness == "redirected_clean"

    # 2. Redirect to a gambling mirror domain -> still LIVE
    t_mirror = _valid_target(db_session, "https://maxwin-v2.vercel.app/")
    respx.get("https://maxwin-v2.vercel.app/").mock(
        return_value=httpx.Response(302, headers={"location": "https://jerukbet77.com/"})
    )
    respx.get("https://jerukbet77.com/").mock(
        return_value=httpx.Response(
            200, text="<html><head><title>Loading...</title></head><body><div id='app'></div></body></html>"
        )
    )
    await check_liveness(db_session, t_mirror)
    assert t_mirror.liveness == "live"
    assert t_mirror.last_live_at is not None

    # 3. Redirect to an unbranded empty JS SPA (<100 chars) -> conservative: stay LIVE
    t_spa = _valid_target(db_session, "https://maxwin-v3.vercel.app/")
    respx.get("https://maxwin-v3.vercel.app/").mock(
        return_value=httpx.Response(302, headers={"location": "https://meraki-portal.com/"})
    )
    respx.get("https://meraki-portal.com/").mock(
        return_value=httpx.Response(
            200, text="<html><head><title>App</title></head><body><div id='root'></div></body></html>"
        )
    )
    await check_liveness(db_session, t_spa)
    assert t_spa.liveness == "live"


@pytest.mark.asyncio
@respx.mock
async def test_liveness_detects_client_side_redirects(db_session, evidence_env):
    t_meta = _valid_target(db_session, "https://doorway-meta.vercel.app/")
    respx.get("https://doorway-meta.vercel.app/").mock(
        return_value=httpx.Response(
            200,
            text='<html><head><meta http-equiv="refresh" content="0; url=https://www.google.com/"></head><body>Redirecting...</body></html>',
        )
    )
    await check_liveness(db_session, t_meta)
    assert t_meta.liveness == "redirected_clean"

    t_js = _valid_target(db_session, "https://doorway-js.vercel.app/")
    respx.get("https://doorway-js.vercel.app/").mock(
        return_value=httpx.Response(
            200,
            text='<html><body><script>window.location.replace("https://www.kompas.com/");</script></body></html>',
        )
    )
    await check_liveness(db_session, t_js)
    assert t_js.liveness == "redirected_clean"

    t_gambling_doorway = _valid_target(db_session, "https://doorway-judol.vercel.app/")
    respx.get("https://doorway-judol.vercel.app/").mock(
        return_value=httpx.Response(
            200,
            text='<html><head><meta http-equiv="refresh" content="0; url=https://slotgacor88.xyz/"></head><body></body></html>',
        )
    )
    await check_liveness(db_session, t_gambling_doorway)
    assert t_gambling_doorway.liveness == "live"


@pytest.mark.asyncio
@respx.mock
async def test_liveness_detects_dead_and_cleaned_while_preserving_live_and_cloaked(
    db_session, evidence_env
):
    # 1. HTTP 404 -> dead
    t_404 = _valid_target(db_session, "https://gone404.vercel.app/")
    respx.get("https://gone404.vercel.app/").mock(return_value=httpx.Response(404, text="Not found"))
    await check_liveness(db_session, t_404)
    assert t_404.liveness == "dead"

    # 2. Platform soft-404 takedown text -> dead
    t_cf = _valid_target(db_session, "https://taken-down.vercel.app/")
    respx.get("https://taken-down.vercel.app/").mock(
        return_value=httpx.Response(
            200, text="<html><head><title>Deployment</title></head><body>Deployment not found.</body></html>"
        )
    )
    await check_liveness(db_session, t_cf)
    assert t_cf.liveness == "dead"

    # 3. Same-site replaced with clean text (>=200 chars, 0 illegal signals) -> cleaned
    t_cleaned = _valid_target(db_session, "https://replaced-clean.vercel.app/")
    respx.get("https://replaced-clean.vercel.app/").mock(
        return_value=httpx.Response(200, text=CLEAN_LONG_HTML)
    )
    await check_liveness(db_session, t_cleaned)
    assert t_cleaned.liveness == "cleaned"

    # 4. Active gambling page -> live
    t_live = _valid_target(db_session, "https://still-active.vercel.app/")
    respx.get("https://still-active.vercel.app/").mock(
        return_value=httpx.Response(200, text=ACTIVE_GAMBLING_HTML)
    )
    await check_liveness(db_session, t_live)
    assert t_live.liveness == "live"
    assert t_live.last_live_at is not None

    # 5. Cloaked Wave-3 target serving clean text on direct probe -> stays live (not false-positive cleaned)
    t_cloaked = _valid_target(
        db_session,
        "https://cloaked-w3.vercel.app/",
        wave=3,
        cloaking_detected=True,
        judge_visible=False,
    )
    respx.get("https://cloaked-w3.vercel.app/").mock(
        return_value=httpx.Response(200, text=CLEAN_LONG_HTML)
    )
    await check_liveness(db_session, t_cloaked)
    assert t_cloaked.liveness == "live"


# --- Priority preflight queueing & scheduler ----------------------------------------------------


def test_enqueue_preflight_liveness_filters_boosts_and_prioritizes(db_session):
    t_v_new = _valid_target(db_session, "https://alpha-slot.vercel.app/")
    t_v_existing = _valid_target(db_session, "https://beta-slot.vercel.app/")
    t_other = _valid_target(db_session, "https://gamma-slot.xyz/")
    _valid_target(
        db_session, "https://done-slot.vercel.app/", submission_status="submitted"
    )
    _valid_target(
        db_session, "https://pending-slot.vercel.app/", verification_status="needs_manual"
    )
    t_blocked = _valid_target(db_session, "https://blocked-slot.vercel.app/")
    t_blocked.do_not_fetch = True
    db_session.flush()

    # Pre-existing low-priority, delayed liveness job on beta-slot.vercel.app
    old_job = enqueue_job(
        db_session,
        "liveness",
        {"target_id": t_v_existing.id},
        priority=35,
        run_after=utcnow() + timedelta(hours=3),
        dedupe_key=("target_id", t_v_existing.id),
    )
    # Normal verify job competing in the queue
    verify_job = enqueue_job(
        db_session,
        "verify",
        {"target_id": t_other.id},
        priority=50,
        dedupe_key=("target_id", t_other.id),
    )

    # Dry run with host_suffix must not insert or mutate anything
    dry = enqueue_preflight_liveness(db_session, host_suffix="vercel.app", dry_run=True)
    assert dry["dry_run"] is True
    assert dry["matched"] == 2
    assert dry["enqueued"] == 0
    assert old_job.priority == 35

    # Real run (filtered to vercel.app) enqueues alpha and boosts beta
    res = enqueue_preflight_liveness(db_session, host_suffix="vercel.app", dry_run=False)
    assert res["matched"] == 2
    assert res["enqueued"] == 1
    assert res["boosted"] == 1
    assert res["already_queued"] == 0
    assert res["priority"] == PREFLIGHT_JOB_PRIORITY

    db_session.refresh(old_job)
    assert old_job.priority == PREFLIGHT_JOB_PRIORITY
    assert old_job.payload.get("preflight") is True

    # Running again is idempotent
    res2 = enqueue_preflight_liveness(db_session, host_suffix="vercel.app", dry_run=False)
    assert res2["enqueued"] == 0 and res2["boosted"] == 0 and res2["already_queued"] == 2

    # Claim order: both priority-95 preflight liveness jobs run BEFORE the priority-50 verify job
    j1 = claim_next_job(db_session, ["verify", "liveness"], "w1")
    j2 = claim_next_job(db_session, ["verify", "liveness"], "w1")
    j3 = claim_next_job(db_session, ["verify", "liveness"], "w1")
    assert {j1.payload["target_id"], j2.payload["target_id"]} == {t_v_new.id, t_v_existing.id}
    assert j1.type == "liveness" and j2.type == "liveness"
    assert j3.id == verify_job.id

    # Default scope (host_suffix=None) picks up all valid unsubmitted targets including gamma-slot.xyz
    res_all = enqueue_preflight_liveness(db_session, dry_run=False)
    assert res_all["scope"] == "all"
    assert res_all["matched"] == 3
    assert res_all["enqueued"] == 1


def test_register_preflight_job_schedules_6h_before_submission_and_skips_after(tmp_path):
    sched = BackgroundScheduler(timezone="Asia/Jakarta")
    db_url = f"sqlite:///{tmp_path / 'sched_preflight.db'}"
    init_db(db_url)
    with get_session(db_url) as s:
        seed_all(s)
        _valid_target(s, "https://sched-test.xyz/")

    before = datetime(2026, 12, 2, 12, 0, 0, tzinfo=WIB)
    assert register_preflight_job(sched, now=before, database_url=db_url) is True
    job = sched.get_job("submission_preflight_liveness")
    assert job is not None
    assert job.trigger.run_date == SUBMISSION_PREFLIGHT_WIB
    assert job.trigger.run_date == datetime(2026, 12, 4, 18, 0, 0, tzinfo=WIB)
    assert job.misfire_grace_time == PREFLIGHT_MISFIRE_GRACE_S

    # Execute the callback directly to confirm it enqueues priority-95 liveness jobs
    summary = run_preflight_liveness_job(database_url=db_url)
    assert summary["matched"] == 1 and summary["enqueued"] == 1
    with get_session(db_url) as s:
        queued = s.execute(select(Job).where(Job.type == "liveness")).scalar_one()
        assert queued.priority == PREFLIGHT_JOB_PRIORITY

    # After the grace window passes, registration returns False
    sched2 = BackgroundScheduler(timezone="Asia/Jakarta")
    after = datetime(2026, 12, 4, 19, 30, 0, tzinfo=WIB)
    assert register_preflight_job(sched2, now=after, database_url=db_url) is False
    assert sched2.get_job("submission_preflight_liveness") is None


# --- /export filtering & inspect toggle ---------------------------------------------------------


def test_export_excludes_non_live_targets_by_default_and_allows_inspect(tmp_path):
    db_url = f"sqlite:///{tmp_path / 'export_live.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    with get_session(db_url) as s:
        _valid_target(s, "https://ok-live.vercel.app/", liveness="live", wave=1)
        _valid_target(s, "https://ok-unknown.vercel.app/", liveness="unknown", wave=1)
        _valid_target(s, "https://ok-challenge.vercel.app/", liveness="challenge", wave=1)
        _valid_target(s, "https://bad-redir.vercel.app/", liveness="redirected_clean", wave=1)
        _valid_target(s, "https://bad-cleaned.vercel.app/", liveness="cleaned", wave=1)
        _valid_target(s, "https://bad-dead.vercel.app/", liveness="dead", wave=1)

        plan_default = build_wave_plan(s)
        assert plan_default["total_ready"] == 3
        assert plan_default["non_live_excluded"] == 3
        assert plan_default["non_live_counts"] == {
            "cleaned": 1,
            "dead": 1,
            "redirected_clean": 1,
        }

        plan_all = build_wave_plan(s, exclude_non_live=False)
        assert plan_all["total_ready"] == 6
        assert plan_all["non_live_excluded"] == 0
        assert plan_all["non_live_total"] == 3

    # Default /export hides non-live URLs and shows warning banner with inspect toggle
    r = client.get("/export")
    assert r.status_code == 200
    body = html_lib.unescape(r.text)
    assert "ok-live.vercel.app" in body
    assert "ok-unknown.vercel.app" in body
    assert "ok-challenge.vercel.app" in body
    assert "bad-redir.vercel.app" not in body
    assert "bad-cleaned.vercel.app" not in body
    assert "bad-dead.vercel.app" not in body
    assert "3 valid targets held back" in body
    assert "/export?include_non_live=1" in body

    # ?include_non_live=1 reveals them with warning banner + badges
    r2 = client.get("/export?include_non_live=1")
    assert r2.status_code == 200
    body2 = html_lib.unescape(r2.text)
    assert "bad-redir.vercel.app" in body2
    assert "bad-cleaned.vercel.app" in body2
    assert "bad-dead.vercel.app" in body2
    assert "Showing 3 non-live targets" in body2
    assert "redirected_clean" in body2
    assert "/export?wave=1&include_non_live=1" in body2


# --- CLI preflight-check ------------------------------------------------------------------------


def test_cli_preflight_check_dry_run_and_enqueue(tmp_path, monkeypatch, capsys):
    db_url = f"sqlite:///{tmp_path / 'cli_preflight.db'}"
    monkeypatch.setenv("RADAR_DATABASE_URL", db_url)
    get_settings.cache_clear()
    try:
        init_db(db_url)
        with get_session(db_url) as s:
            seed_all(s)
            _valid_target(s, "https://cli-pd.vercel.app/")
            _valid_target(s, "https://cli-other.xyz/")

        cli_main(["preflight-check", "--dry-run"])
        out_dry = capsys.readouterr().out
        assert "DRY RUN" in out_dry
        assert "Matched 2 all valid unsubmitted target(s)" in out_dry
        assert "cli-pd.vercel.app" in out_dry
        assert "cli-other.xyz" in out_dry

        cli_main(["preflight-check", "--host-suffix", "vercel.app", "--enqueue"])
        out_enq = capsys.readouterr().out
        assert "Newly queued:         1" in out_enq
        assert "priority=95" in out_enq

        with get_session(db_url) as s:
            jobs = s.execute(select(Job).where(Job.type == "liveness")).scalars().all()
            assert len(jobs) == 1
            assert jobs[0].priority == PREFLIGHT_JOB_PRIORITY
    finally:
        get_settings.cache_clear()
