"""Regression tests for the pre-deploy review fixes (job queue, safety, liveness, roles, pool)."""

from __future__ import annotations

import asyncio
import os
import time
from datetime import timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.core.safety import HostRateLimiter, check_fetch_url_safety
from radar.db.jobs import claim_next_job, enqueue_job, reclaim_stale_jobs
from radar.db.models import Fetch, Job, Target, utcnow
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.browser import is_safety_blocked, quick_http_probe
from radar.verify.classifier import _purge_prohibited_evidence
from radar.verify.enrich import DohUnavailableError, enrich_target
from radar.verify.pipeline import check_liveness, verify_target
from radar.workers.runner import process_one_job

SAFE_HTML = "<html><head><title>Toko Online</title></head><body>" + ("produk " * 400) + "</body></html>"


@pytest.fixture()
def evidence_env(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("RADAR_HOST_MIN_INTERVAL_S", "0")
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _target(db_session, url: str, **kw) -> Target:
    res = ingest_sighting(db_session, url, collector="test", enqueue=False, **kw)
    return db_session.get(Target, res.target_id)


# --- job queue -------------------------------------------------------------------------------


def test_enqueue_dedupe_matches_in_sql_by_int_and_str(db_session):
    a = enqueue_job(db_session, "verify", {"target_id": 7}, dedupe_key=("target_id", 7))
    b = enqueue_job(db_session, "verify", {"target_id": 7}, dedupe_key=("target_id", 7))
    c = enqueue_job(db_session, "verify", {"target_id": 8}, dedupe_key=("target_id", 8))
    k1 = enqueue_job(db_session, "collect_feeds", {"kind": "collect_feeds"}, dedupe_key=("kind", "collect_feeds"))
    k2 = enqueue_job(db_session, "collect_feeds", {"kind": "collect_feeds"}, dedupe_key=("kind", "collect_feeds"))
    assert a.id == b.id and c.id != a.id and k1.id == k2.id


def test_reclaim_requeues_orphaned_running_jobs(db_session):
    job = enqueue_job(db_session, "verify", {"target_id": 1})
    claim_next_job(db_session, ["verify"], "dead-worker")
    job.locked_at = utcnow() - timedelta(hours=1)
    db_session.flush()
    failed = reclaim_stale_jobs(db_session)
    assert failed == []
    assert job.status == "queued" and job.locked_by is None and "reclaimed" in job.last_error


@pytest.mark.asyncio
async def test_failed_job_is_recorded_after_rollback_and_second_look_returns_to_pool(
    tmp_path, evidence_env, monkeypatch
):
    url = f"sqlite:///{tmp_path / 'jobs.db'}"
    init_db(url)
    with get_session(url) as s:
        seed_all(s)
        t = Target(
            event_key="pool-fail.xyz", loose_key="pool-fail.xyz", submit_url="https://pool-fail.xyz/",
            host="pool-fail.xyz", registered_domain="pool-fail.xyz", path="", tld="xyz",
            target_type="dedicated_domain", verification_status="awaiting_second_look",
            second_look_status="running",
        )
        s.add(t)
        s.flush()
        s.add(Fetch(target_id=t.id, profile="mobile_direct", started_at=utcnow(), text_excerpt="x"))
        enqueue_job(s, "second_look", {"target_id": t.id}, max_attempts=1)
        tid = t.id

    async def boom(*a, **k):
        raise RuntimeError("provider exploded")

    monkeypatch.setattr("radar.workers.runner.run_classification", boom)
    assert await process_one_job(["second_look"], database_url=url) is True

    with get_session(url) as s:
        job = s.execute(select(Job).where(Job.type == "second_look")).scalar_one()
        t = s.get(Target, tid)
        # 'running' was accepted (retry path), the failure was recorded, and the target is
        # back on the Pool page instead of stuck in 'running'
        assert job.status == "failed" and "provider exploded" in job.last_error
        assert t.second_look_status == "pooled"
        assert t.verification_status == "awaiting_second_look"


# --- safety ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url,blocked",
    [
        ("https://judol.xyz/", False),
        ("https://judol.xyz/wp-admin/", True),
        ("https://judol.xyz/app/slot.apk", True),
        ("http://169.254.169.254/computeMetadata/v1/", True),
        ("http://web:8080/api/internal/sighting", True),
        ("http://localhost/x", True),
        ("http://10.0.0.5/", True),
        ("http://8.8.8.8/", False),
    ],
)
def test_check_fetch_url_safety(url, blocked):
    assert (check_fetch_url_safety(url) is not None) is blocked


@pytest.mark.asyncio
@respx.mock
async def test_probe_blocks_redirect_to_webshell_and_skips_binary_body(db_session, evidence_env):
    t = _target(db_session, "https://redir-judol.xyz/")
    respx.get("https://redir-judol.xyz/").mock(
        return_value=httpx.Response(302, headers={"location": "/wp-admin/shell.php"})
    )
    shell = respx.get("https://redir-judol.xyz/wp-admin/shell.php").mock(
        return_value=httpx.Response(200, text="never fetch me")
    )
    f = await quick_http_probe(db_session, t)
    assert is_safety_blocked(f) and not shell.called

    t2 = _target(db_session, "https://apk-drop.xyz/")
    respx.get("https://apk-drop.xyz/").mock(
        return_value=httpx.Response(
            200, headers={"content-type": "application/vnd.android.package-archive"}, content=b"PK" * 1000
        )
    )
    f2 = await quick_http_probe(db_session, t2)
    assert is_safety_blocked(f2) and f2.html_uri is None


@pytest.mark.asyncio
@respx.mock
async def test_verify_marks_target_do_not_fetch_when_redirected_to_sensitive_path(db_session, evidence_env):
    t = _target(db_session, "https://sneaky.xyz/")
    respx.get("https://sneaky.xyz/").mock(
        return_value=httpx.Response(301, headers={"location": "https://sneaky.xyz/filemanager/"})
    )
    await verify_target(db_session, t, use_browser=False)
    assert t.do_not_fetch and t.do_not_submit
    assert t.verification_status == "on_hold" and t.manual_checks == ["SENSITIVE_DO_NOT_OPEN"]


@pytest.mark.asyncio
async def test_rate_limiter_spaces_same_host_and_enforces_daily_cap():
    lim = HostRateLimiter(min_interval_s=0.2, max_daily_loads=3, max_concurrent=2)
    start = time.monotonic()
    ok = await asyncio.gather(lim.acquire("a.xyz"), lim.acquire("a.xyz"))
    elapsed = time.monotonic() - start
    lim.release()
    lim.release()
    assert all(ok) and elapsed >= 0.18  # second caller waited for its own slot (no race)
    lim.record_loads("a.xyz", 3)
    assert await lim.acquire("a.xyz") is False


# --- verification flow -----------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_verifier_defers_llm_to_classifier_job(db_session, evidence_env):
    t = _target(db_session, "https://bank-login-check.xyz/", category_hint="phishing")
    respx.get("https://bank-login-check.xyz/").mock(return_value=httpx.Response(200, text=SAFE_HTML))
    await verify_target(db_session, t, use_browser=False, defer_llm=True)
    jobs = db_session.execute(select(Job).where(Job.type == "classify")).scalars().all()
    assert len(jobs) == 1 and jobs[0].payload["target_id"] == t.id
    assert t.verification_status == "new"  # decided later by the classifier container


@pytest.mark.asyncio
@respx.mock
async def test_liveness_never_overwrites_a_manual_verdict(db_session, evidence_env):
    t = _target(db_session, "https://reviewed-judol.xyz/")
    t.verification_status = "manual_valid"
    t.manual_checks = []
    db_session.flush()
    respx.get("https://reviewed-judol.xyz/").mock(return_value=httpx.Response(200, text=SAFE_HTML))
    await check_liveness(db_session, t)
    assert t.verification_status == "manual_valid" and t.liveness == "live"
    assert db_session.execute(select(Job)).scalars().all() == []  # no LLM / classify job


@pytest.mark.asyncio
@respx.mock
async def test_enrich_retries_on_doh_outage(db_session, evidence_env):
    t = _target(db_session, "https://doh-down.xyz/")
    respx.get(url__startswith=get_settings().doh_url).mock(side_effect=httpx.ConnectError("down"))
    with pytest.raises(DohUnavailableError):
        await enrich_target(db_session, t)
    assert t.resolves is None and t.liveness != "dead"


@pytest.mark.asyncio
async def test_enrich_job_enqueues_verify_only_after_dns(tmp_path, evidence_env, monkeypatch):
    url = f"sqlite:///{tmp_path / 'enrich.db'}"
    init_db(url)
    with get_session(url) as s:
        seed_all(s)
        res = ingest_sighting(s, "https://fresh-judol.xyz/", collector="test", priority=70)
        tid = res.target_id
        types = sorted(j.type for j in s.execute(select(Job)).scalars())
        assert types == ["enrich"]  # verify waits for DNS

    async def fake_enrich(session, target, **kw):
        target.resolves = True
        return target

    monkeypatch.setattr("radar.workers.runner.enrich_target", fake_enrich)
    await process_one_job(["enrich"], database_url=url)
    with get_session(url) as s:
        verify = s.execute(select(Job).where(Job.type == "verify")).scalar_one()
        assert verify.payload["target_id"] == tid and verify.priority == 70


# --- evidence purge & web --------------------------------------------------------------------


def test_prohibited_purge_deletes_evidence_of_every_fetch(db_session, tmp_path):
    t = _target(db_session, "https://purge-me.xyz/")
    files = []
    for prof in ("http_probe", "mobile_direct", "desktop_direct"):
        shot, html = tmp_path / f"{prof}.jpg", tmp_path / f"{prof}.html.gz"
        shot.write_bytes(b"x")
        html.write_bytes(b"x")
        files += [shot, html]
        db_session.add(Fetch(target_id=t.id, profile=prof, screenshot_uri=str(shot), html_uri=str(html)))
    db_session.flush()
    one = db_session.execute(select(Fetch).where(Fetch.target_id == t.id)).scalars().first()
    _purge_prohibited_evidence(db_session, t, one)
    assert not any(os.path.exists(f) for f in files)
    assert t.do_not_fetch and t.do_not_submit and t.verification_status == "on_hold"


def test_internal_sighting_requires_token_when_configured(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_INTERNAL_TOKEN", "s3cret")
    get_settings.cache_clear()
    try:
        client = TestClient(create_app_for(tmp_path))
        body = {"raw_url": "https://token-test.vercel.app", "collector": "ctstream"}
        assert client.post("/api/internal/sighting", json=body).status_code == 401
        assert client.post("/api/internal/sighting", json=body, headers={"X-Radar-Token": "nope"}).status_code == 401
        ok = client.post("/api/internal/sighting", json=body, headers={"X-Radar-Token": "s3cret"})
        assert ok.status_code == 200 and ok.json()["status"] == "created"
    finally:
        get_settings.cache_clear()


def create_app_for(tmp_path):
    from radar.web.app import create_app

    return create_app(database_url=f"sqlite:///{tmp_path / 'web_token.db'}")
