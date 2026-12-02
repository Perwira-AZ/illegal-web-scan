"""Tests for free-tier quota-gated collectors: SerpApi, FOFA, and Censys Platform v3."""

from __future__ import annotations

import base64

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from radar.collectors.censys import run_censys_collector
from radar.collectors.fofa import run_fofa_collector
from radar.collectors.serpapi import run_serpapi_collector
from radar.config import get_settings
from radar.core.budget import check_api_quota, record_api_quota
from radar.db.models import CollectorRun, Pivot, Target
from radar.web.app import create_app


@pytest.fixture(autouse=True)
def _clear_collector_env(monkeypatch):
    for var in (
        "RADAR_SERPAPI_API_KEY",
        "RADAR_SERPAPI_MONTHLY_LIMIT",
        "RADAR_FOFA_EMAIL",
        "RADAR_FOFA_KEY",
        "RADAR_FOFA_MONTHLY_LIMIT",
        "RADAR_CENSYS_API_TOKEN",
        "RADAR_CENSYS_ORG_ID",
        "RADAR_CENSYS_MONTHLY_LIMIT",
    ):
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_api_quota_monthly_enforcement(db_session):
    ok, _ = check_api_quota(db_session, "serpapi", monthly_limit=2, period="2026-12")
    assert ok is True

    record_api_quota(db_session, "serpapi", monthly_limit=2, units=2, period="2026-12")
    ok, reason = check_api_quota(db_session, "serpapi", monthly_limit=2, period="2026-12")
    assert ok is False
    assert "2/2" in reason

    # Next month starts fresh
    ok_next, _ = check_api_quota(db_session, "serpapi", monthly_limit=2, period="2027-01")
    assert ok_next is True


@pytest.mark.asyncio
async def test_serpapi_collector_ingests_and_enforces_quota(db_session, monkeypatch):
    # Blank key -> early return with zero CollectorRun rows
    res_unconf = await run_serpapi_collector(db_session, max_queries=2)
    assert res_unconf.error and "RADAR_SERPAPI_API_KEY" in res_unconf.error
    assert db_session.execute(select(CollectorRun).where(CollectorRun.collector == "serpapi")).scalars().all() == []

    monkeypatch.setenv("RADAR_SERPAPI_API_KEY", "test-serp-key")
    monkeypatch.setenv("RADAR_SERPAPI_MONTHLY_LIMIT", "1")
    get_settings.cache_clear()

    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(
            200,
            json={
                "organic_results": [
                    {
                        "position": 1,
                        "title": "Slot Gacor Maxwin Hari Ini",
                        "link": "https://serp-judol88.vercel.app/daftar",
                        "snippet": "Situs toto slot gacor resmi",
                    },
                    {
                        "position": 2,
                        "title": "Berita Detik",
                        "link": "https://www.detik.com/news/berita-judol",
                        "snippet": "Berita nasional",
                    },
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        summary = await run_serpapi_collector(db_session, max_queries=3, http_client=client)

    # Monthly limit=1 stops before the 2nd query
    assert summary.queries_executed == 1
    assert summary.new_targets == 1
    assert summary.skipped_quota is True
    assert len(seen_requests) == 1
    assert seen_requests[0].url.params["engine"] == "google"
    assert seen_requests[0].url.params["gl"] == "id"
    assert seen_requests[0].url.params["api_key"] == "test-serp-key"

    target = db_session.execute(select(Target).where(Target.host == "serp-judol88.vercel.app")).scalar_one()
    assert target.first_source == "serpapi"
    run = db_session.execute(select(CollectorRun).where(CollectorRun.collector == "serpapi")).scalar_one()
    assert run.status == "paused_quota" and run.api_units == 1


@pytest.mark.asyncio
async def test_serpapi_zero_results_error_continues_to_next_dork(db_session, monkeypatch):
    monkeypatch.setenv("RADAR_SERPAPI_API_KEY", "test-serp-key")
    monkeypatch.setenv("RADAR_SERPAPI_MONTHLY_LIMIT", "10")
    get_settings.cache_clear()

    call_num = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal call_num
        call_num += 1
        if call_num == 1:
            return httpx.Response(
                200, json={"error": "Google hasn't returned any results for this query."}
            )
        return httpx.Response(
            200,
            json={
                "organic_results": [
                    {
                        "position": 1,
                        "title": "Toto 4D Resmi",
                        "link": "https://serp-second-dork.xyz/daftar",
                        "snippet": "Slot gacor",
                    }
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        summary = await run_serpapi_collector(db_session, max_queries=2, http_client=client)

    assert summary.error is None
    assert summary.queries_executed == 2
    assert summary.new_targets == 1
    assert db_session.execute(select(Target).where(Target.host == "serp-second-dork.xyz")).scalar_one() is not None


@pytest.mark.asyncio
async def test_fofa_collector_ingests_filters_ips_and_expands_favicon_pivots(db_session, monkeypatch):
    res_unconf = await run_fofa_collector(db_session, max_queries=2)
    assert res_unconf.error and "RADAR_FOFA_KEY" in res_unconf.error

    monkeypatch.setenv("RADAR_FOFA_EMAIL", "dev@example.com")
    monkeypatch.setenv("RADAR_FOFA_KEY", "test-fofa-key")
    monkeypatch.setenv("RADAR_FOFA_MONTHLY_LIMIT", "10")
    get_settings.cache_clear()

    # Add one valid favicon pivot and one stoplisted WordPress default favicon
    fav_ok = Pivot(type="favicon_mmh3", value="198273645", expansion_status="pending")
    fav_stop = Pivot(type="favicon_mmh3", value="-1166125415", expansion_status="pending")
    db_session.add_all([fav_ok, fav_stop])
    db_session.flush()

    decoded_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        q = base64.b64decode(request.url.params["qbase64"]).decode("utf-8")
        decoded_queries.append(q)
        assert request.url.params["email"] == "dev@example.com"
        assert request.url.params["key"] == "test-fofa-key"
        return httpx.Response(
            200,
            json={
                "error": False,
                "results": [
                    ["https://fofa-slot88.xyz", "fofa-slot88.xyz", "https", "443", "Slot Gacor 88", "1.2.3.4"],
                    ["1.2.3.5:443", "fofa-fallback-toto.vip", "https", "443", "Situs Toto", "1.2.3.5"],
                    ["1.2.3.6:443", "", "https", "443", "Bare IP only", "1.2.3.6"],
                    ["https://customport-slot.xyz:8080", "customport-slot.xyz", "https", "8080", "Bad port", "1.2.3.7"],
                ],
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        summary = await run_fofa_collector(db_session, max_queries=2, http_client=client)

    assert summary.queries_executed == 2
    assert summary.new_targets == 2
    assert summary.skipped_quota is False
    # First query was the non-stoplist favicon pivot; stoplisted favicon was skipped
    assert decoded_queries[0] == 'icon_hash="198273645"'
    assert all("-1166125415" not in q for q in decoded_queries)
    assert fav_ok.expansion_status == "done"

    hosts = {t.host for t in db_session.execute(select(Target)).scalars().all()}
    assert hosts == {"fofa-slot88.xyz", "fofa-fallback-toto.vip"}


@pytest.mark.asyncio
async def test_fofa_handles_quota_error_payload(db_session, monkeypatch):
    monkeypatch.setenv("RADAR_FOFA_KEY", "test-fofa-key")
    get_settings.cache_clear()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": True, "errmsg": "[820031] F-coin insufficient"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        summary = await run_fofa_collector(db_session, max_queries=3, http_client=client)

    assert summary.queries_executed == 0
    assert summary.skipped_quota is True
    assert "F-coin" in (summary.error or "")


@pytest.mark.asyncio
async def test_censys_v3_collector_parses_web_and_host_hits_and_enforces_quota(db_session, monkeypatch):
    res_unconf = await run_censys_collector(db_session, max_queries=2)
    assert res_unconf.error and "RADAR_CENSYS_API_TOKEN" in res_unconf.error

    monkeypatch.setenv("RADAR_CENSYS_API_TOKEN", "censys_pat_test")
    monkeypatch.setenv("RADAR_CENSYS_ORG_ID", "org-123")
    monkeypatch.setenv("RADAR_CENSYS_MONTHLY_LIMIT", "1")
    get_settings.cache_clear()

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "result": {
                    "total_hits": 3,
                    "hits": [
                        {
                            "web_property_v1": {
                                "resource": {
                                    "hostname": "censys-maxwin.xyz",
                                    "port": 443,
                                    "endpoints": [{"http": {"html_title": "Maxwin Slot Gacor"}}],
                                }
                            }
                        },
                        {
                            "web_property_v1": {
                                "hostname": "badport-censys.xyz",
                                "port": 8443,
                                "endpoints": {"http": {"html_title": "Custom port"}},
                            }
                        },
                        {
                            "host_v1": {
                                "resource": {
                                    "ip": "203.0.113.10",
                                    "dns": {"names": ["censys-dns-toto.top"]},
                                    "services": [
                                        {
                                            "port": 443,
                                            "endpoints": {"http": {"html_title": "Situs Toto 4D"}},
                                        }
                                    ],
                                }
                            }
                        },
                    ],
                }
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        summary = await run_censys_collector(db_session, max_queries=3, http_client=client)

    assert summary.queries_executed == 1
    assert summary.new_targets == 2
    assert summary.skipped_quota is True
    assert len(captured) == 1
    assert captured[0].headers["authorization"] == "Bearer censys_pat_test"
    assert captured[0].url.params["organization_id"] == "org-123"

    hosts = {t.host for t in db_session.execute(select(Target)).scalars().all()}
    assert hosts == {"censys-maxwin.xyz", "censys-dns-toto.top"}


def test_settings_page_and_manual_collector_endpoints(tmp_path):
    db_url = f"sqlite:///{tmp_path / 'settings_collectors.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    r = client.get("/settings")
    assert r.status_code == 200
    assert "Free-Tier Monthly Quotas" in r.text
    assert "Run SerpApi" in r.text
    assert "Run FOFA" in r.text
    assert "Run Censys" in r.text

    for name in ("serpapi", "fofa", "censys"):
        resp = client.post(f"/collectors/run/{name}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["collector"] == name
        assert body["queries"] == 0
        assert "not configured" in (body["error"] or "")


@pytest.mark.asyncio
async def test_urlscan_caps_single_host_path_spraying_across_runs(db_session):
    from radar.collectors.urlscan import search_urlscan

    results_batch = (
        [
            {"_id": f"m{i}", "page": {"url": f"https://maduratotologin.com/satelit-reff1/site{i}.com", "title": "Slot"}}
            for i in range(1, 9)
        ]
        + [
            {"_id": f"k{i}", "page": {"url": f"https://kampus-contoh.ac.id/ojs/slot-{i}", "title": "Slot Gacor"}}
            for i in range(1, 7)
        ]
        + [
            {"_id": f"p{i}", "page": {"url": f"https://judol-site-{i}.vercel.app/", "title": "Slot Gacor"}}
            for i in range(1, 5)
        ]
    )

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": results_batch})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        s1 = await search_urlscan(
            db_session,
            queries=[("test_q", "page.title:Slot", "gambling")],
            max_per_host=3,
            http_client=client,
        )
        # Second run with new paths on the same sprayed host must still respect DB count cap
        results_batch.append(
            {"_id": "m99", "page": {"url": "https://maduratotologin.com/satelit-reff1/site99.com", "title": "Slot"}}
        )
        s2 = await search_urlscan(
            db_session,
            queries=[("test_q", "page.title:Slot", "gambling")],
            max_per_host=3,
            http_client=client,
        )

    assert s1.new_targets == 3 + 6 + 4  # 3 capped on maduratotologin + 6 .ac.id + 4 pages.dev
    assert s2.new_targets == 0  # site99 skipped because DB already has 3 for maduratotologin.com

    madura = db_session.execute(
        select(Target).where(Target.host == "maduratotologin.com")
    ).scalars().all()
    assert len(madura) == 3

    kampus = db_session.execute(
        select(Target).where(Target.host == "kampus-contoh.ac.id")
    ).scalars().all()
    assert len(kampus) == 6
