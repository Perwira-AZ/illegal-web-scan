"""Tests for Rp 500,000 hard budget cap enforcement and Brave dork translator (§4.2 & §13)."""

from __future__ import annotations

from decimal import Decimal

import httpx
import pytest
import respx

from radar.collectors.brave import run_brave_collector
from radar.collectors.dork_translator import (
    build_engine_links,
    matches_post_filters,
    translate_for_brave,
)
from radar.core.budget import (
    check_budget_available,
    compute_llm_cost_usd,
    get_budget_summary,
    record_spend,
)
from radar.db.models import Budget


def test_budget_seed_totals_500k_idr(db_session):
    summary = get_budget_summary(db_session)
    assert summary["total_cap_idr"] == 500_000
    assert summary["usd_idr_rate"] == 18_000
    by_prov = {it.provider: it for it in summary["items"]}
    assert by_prov["gcp_vm"].cap_usd == 9.0
    assert by_prov["brave"].cap_usd == 4.0
    assert by_prov["gemini_first"].cap_usd == 8.0
    assert by_prov["gemini_second"].cap_usd == 3.0
    assert by_prov["reserve"].cap_usd == 3.78

    # Reserve can never be spent by the app
    allowed, _ = check_budget_available(db_session, "reserve", Decimal("0.01"))
    assert allowed is False


def test_brave_free_credit_then_hard_pause(db_session):
    # First 1,000 Brave requests are free ($0 spent)
    record_spend(db_session, "brave", units=1000)
    b = db_session.get(Budget, "brave")
    assert b.units_used == 1000
    assert b.spent_usd == Decimal("0")
    assert b.paused is False

    # Next 400 paid requests = $2.00 (50% alert)
    record_spend(db_session, "brave", units=400)
    assert b.spent_usd == Decimal("2.000000")
    assert b.alert_sent_50 is True
    assert b.alert_sent_80 is False

    # Next 400 paid requests = $4.00 total (100% -> auto-paused)
    record_spend(db_session, "brave", units=400)
    assert b.spent_usd == Decimal("4.000000")
    assert b.alert_sent_80 is True
    assert b.alert_sent_100 is True
    assert b.paused is True

    allowed, reason = check_budget_available(db_session, "brave", units=1)
    assert allowed is False
    assert "paused" in reason


def test_gemini_cost_computation_standard_vs_batch():
    # Matches DESIGN.md §6.5 table (~$0.0060 std / $0.0030 batch for gemini-3.8-flash low)
    std = compute_llm_cost_usd(
        "gemini-3.8-flash",
        prompt_tokens=5550,
        cached_tokens=2000,
        thought_tokens=500,
        output_tokens=350,
        mode="standard",
    )
    batch = compute_llm_cost_usd(
        "gemini-3.8-flash",
        prompt_tokens=5550,
        cached_tokens=2000,
        thought_tokens=500,
        output_tokens=350,
        mode="batch",
    )
    assert Decimal("0.0055") <= std <= Decimal("0.0065")
    assert batch == (std / Decimal("2")).quantize(Decimal("0.000001"))


def test_dork_translator_extracts_inurl_and_builds_engine_links():
    canonical = 'site:.ac.id (inurl:ojs OR inurl:ejournal OR inurl:"public/journals") ("slot gacor" OR "toto 4d") after:2026-11-01'
    tx = translate_for_brave(canonical, freshness="pm")
    assert "site:ac.id" in tx.brave_query
    assert "inurl:" not in tx.brave_query
    assert "after:" not in tx.brave_query
    assert set(tx.url_contains_any) == {"ojs", "ejournal", "public/journals"}

    assert matches_post_filters("https://jurnal.univ.ac.id/ojs/slot.html", {"url_contains_any": tx.url_contains_any})
    assert not matches_post_filters("https://univ.ac.id/about", {"url_contains_any": tx.url_contains_any})

    links = build_engine_links(canonical, freshness="pd")
    assert set(links.keys()) == {"google", "bing", "yandex", "ddg", "brave"}
    assert "tbs=qdr%3Ad" in links["google"]


@pytest.mark.asyncio
async def test_brave_collector_respects_budget_and_pagination(db_session, monkeypatch):
    monkeypatch.setenv("RADAR_BRAVE_API_KEY", "test-brave-key")
    from radar.config import get_settings

    get_settings.cache_clear()
    try:
        with respx.mock(assert_all_called=False) as mock:
            mock.get("https://api.search.brave.com/res/v1/web/search").mock(
                side_effect=[
                    httpx.Response(
                        200,
                        json={
                            "web": {
                                "results": [
                                    {
                                        "url": "https://slotgacor99.vercel.app/",
                                        "title": "SLOT GACOR MAXWIN",
                                        "description": "Min depo 10k QRIS",
                                    }
                                ]
                            }
                        },
                    ),
                    httpx.Response(200, json={"web": {"results": []}}),
                ]
            )
            summary = await run_brave_collector(db_session, max_queries=2, family="A")
            assert summary.queries_executed == 2
            assert summary.new_targets == 1
            assert summary.skipped_budget is False

            # Now exhaust budget & confirm Brave stops immediately
            b = db_session.get(Budget, "brave")
            b.paused = True
            db_session.flush()
            summary2 = await run_brave_collector(db_session, max_queries=2, family="A")
            assert summary2.queries_executed == 0
            assert summary2.skipped_budget is True
    finally:
        get_settings.cache_clear()
