"""End-to-end tests for FastAPI web UI, intake, pool approvals, review, and 20-URL export gate."""

from __future__ import annotations

from fastapi.testclient import TestClient

from radar.web.app import create_app


def test_web_app_full_workflow(tmp_path):
    db_url = f"sqlite:///{tmp_path / 'web_test.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # 1. Dashboard loads with seeded Rp 500,000 budget
    r = client.get("/")
    assert r.status_code == 200
    assert "500,000" in r.text

    # 2. Dork sheet renders all seeded families A-F
    r = client.get("/dorks")
    assert r.status_code == 200
    assert "Cloudflare Pages judol" in r.text
    assert "BRImo phishing" in r.text

    # 3. Manual intake deduplicates, routes social link to pivot, blocks webshell
    bulk = "\n".join(
        [
            "https://www.slotgacor123.xyz/?ref=fb",
            "http://slotgacor123.xyz/",
            "https://t.me/slot_channel_id",
            "https://example.ac.id/uploads/shell.php",
            "https://127.0.0.1/bad",
        ]
    )
    r = client.post(
        "/intake",
        data={"urls": bulk, "collector": "dork_google", "category_hint": "gambling"},
    )
    assert r.status_code == 200
    assert "Created: 1" in r.text
    assert "Existing (deduped): 1" in r.text
    assert "Social Pivots: 1" in r.text
    assert "Safety Blocked: 1" in r.text
    assert "Invalid: 1" in r.text

    # 4. Internal sighting API (used by Go ctstream)
    r = client.post(
        "/api/internal/sighting",
        json={
            "raw_url": "https://toto4d-fresh.vercel.app",
            "collector": "ctstream",
            "category_hint": "gambling",
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "created"
    tid = data["target_id"]

    # 5. Target detail & manual valid decision
    r = client.get(f"/targets/{tid}")
    assert r.status_code == 200
    assert "toto4d-fresh.vercel.app" in r.text

    r = client.post(
        f"/targets/{tid}/decide",
        data={
            "decision": "valid",
            "category": "gambling",
            "judge_visible": "true",
            "notes": "Confirmed slot lobby",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303

    # 6. Export page shows the valid target (and NEVER shows the blocked shell.php)
    r = client.get("/export")
    assert r.status_code == 200
    assert "https://toto4d-fresh.vercel.app" in r.text
    assert "shell.php" not in r.text

    # 7. Create batch, mark submitted, import event status, export write-up CSV
    r = client.post(
        "/export/batch/create",
        data={"target_ids": [str(tid)], "wave": "2", "mode": "bulk"},
        follow_redirects=False,
    )
    assert r.status_code == 303

    r = client.post("/export/batch/1/submitted", follow_redirects=False)
    assert r.status_code == 303

    r = client.post(
        "/export/import-status",
        data={"raw_statuses": "https://toto4d-fresh.vercel.app,valid,verified by judge"},
        follow_redirects=False,
    )
    assert r.status_code == 303

    r = client.get("/export/writeup.csv")
    assert r.status_code == 200
    assert "toto4d-fresh.vercel.app" in r.text
    assert ",valid," in r.text


def test_adult_and_piracy_wave4_export_separation(tmp_path):
    db_url = f"sqlite:///{tmp_path / 'wave4_test.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # Create one core gambling target (with an LLM note) + one piracy target + one adult target
    r1 = client.post(
        "/api/internal/sighting",
        json={"raw_url": "https://slot-core88.xyz", "collector": "brave", "category_hint": "gambling"},
    )
    r2 = client.post(
        "/api/internal/sighting",
        json={"raw_url": "https://lk21-mirror.xyz", "collector": "brave", "category_hint": "piracy"},
    )
    r3 = client.post(
        "/api/internal/sighting",
        json={"raw_url": "https://bokep-stream.xyz", "collector": "brave", "category_hint": "adult"},
    )
    id_core, id_piracy, id_adult = r1.json()["target_id"], r2.json()["target_id"], r3.json()["target_id"]

    # Mark all 3 valid (even with a 140-char note, direct-visit Wave 2/4 targets stay in Bulk Batches)
    client.post(
        f"/targets/{id_core}/decide",
        data={"decision": "valid", "category": "gambling", "judge_visible": "true", "submission_note": "Situs slot gacor aktif."},
        follow_redirects=False,
    )
    client.post(
        f"/targets/{id_piracy}/decide",
        data={"decision": "valid", "category": "piracy", "judge_visible": "true", "submission_note": "Streaming film bajakan."},
        follow_redirects=False,
    )
    client.post(
        f"/targets/{id_adult}/decide",
        data={"decision": "valid", "category": "adult", "judge_visible": "true", "submission_note": "Konten dewasa."},
        follow_redirects=False,
    )

    # Default /export (Core Ready W1-W3) shows ONLY core gambling, NEVER Wave 4 adult/piracy
    r_core = client.get("/export")
    assert r_core.status_code == 200
    assert "https://slot-core88.xyz" in r_core.text
    assert "https://lk21-mirror.xyz" not in r_core.text
    assert "https://bokep-stream.xyz" not in r_core.text
    # Direct-visit gambling with LLM note stays in Bulk Batches (not forced to Singles)
    assert "Ready Bulk Batches (max 20 URLs each) — 1 URLs" in r_core.text

    # Separate /export?wave=4 shows ONLY Adult & Piracy in bulk batches
    r_w4 = client.get("/export?wave=4")
    assert r_w4.status_code == 200
    assert "https://lk21-mirror.xyz" in r_w4.text
    assert "https://bokep-stream.xyz" in r_w4.text
    assert "https://slot-core88.xyz" not in r_w4.text
    assert "Ready Bulk Batches (max 20 URLs each) — 2 URLs" in r_w4.text

    # /export?wave=all shows all 3
    r_all = client.get("/export?wave=all")
    assert r_all.status_code == 200
    assert "https://slot-core88.xyz" in r_all.text
    assert "https://lk21-mirror.xyz" in r_all.text
    assert "https://bokep-stream.xyz" in r_all.text


def test_review_queue_priority_sort_and_pagination(tmp_path):
    from radar.db.models import Target
    from radar.db.session import get_session

    db_url = f"sqlite:///{tmp_path / 'review_sort_page.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # Insert 15 needs_manual targets with distinct priorities (10..150) and rule scores
    for i in range(1, 16):
        r = client.post(
            "/api/internal/sighting",
            json={"raw_url": f"https://manual-item-{i:02d}.xyz", "collector": "brave"},
        )
        tid = r.json()["target_id"]
        with get_session(db_url) as s:
            t = s.get(Target, tid)
            t.verification_status = "needs_manual"
            t.manual_priority = i * 5
            t.rule_score = 16 - i
            t.manual_checks = ["AMBIGUOUS_CONTENT"]

    # Default sort (prio_desc), page 1 with per_page=10 -> items 15 down to 06
    r1 = client.get("/review?status=needs_manual&per_page=10&page=1")
    assert r1.status_code == 200
    assert "Showing <strong>1–10</strong> of <strong>15</strong>" in r1.text
    assert "https://manual-item-15.xyz" in r1.text
    assert "https://manual-item-06.xyz" in r1.text
    assert "https://manual-item-05.xyz" not in r1.text
    assert r1.text.index("manual-item-15.xyz") < r1.text.index("manual-item-06.xyz")

    # Page 2 -> items 05 down to 01
    r2 = client.get("/review?status=needs_manual&per_page=10&page=2")
    assert r2.status_code == 200
    assert "Showing <strong>11–15</strong> of <strong>15</strong>" in r2.text
    assert "https://manual-item-05.xyz" in r2.text
    assert "https://manual-item-01.xyz" in r2.text
    assert "https://manual-item-15.xyz" not in r2.text

    # Sort by priority ascending (prio_asc) -> items 01..10 on page 1
    r_asc = client.get("/review?status=needs_manual&sort=prio_asc&per_page=10&page=1")
    assert r_asc.status_code == 200
    assert "https://manual-item-01.xyz" in r_asc.text
    assert "https://manual-item-10.xyz" in r_asc.text
    assert "https://manual-item-11.xyz" not in r_asc.text
    assert r_asc.text.index("manual-item-01.xyz") < r_asc.text.index("manual-item-10.xyz")
    assert "sort=prio_asc" in r_asc.text  # preserved in pagination links

    # Sort by rule_score descending -> item 01 has highest rule_score (15)
    r_score = client.get("/review?status=needs_manual&sort=score_desc&per_page=10&page=1")
    assert r_score.status_code == 200
    assert r_score.text.index("manual-item-01.xyz") < r_score.text.index("manual-item-02.xyz")

    # Out-of-range page clamps gracefully to last page (page 2)
    r_clamp = client.get("/review?status=needs_manual&per_page=10&page=99")
    assert r_clamp.status_code == 200
    assert "(page 2 / 2)" in r_clamp.text
    assert "https://manual-item-01.xyz" in r_clamp.text


def test_manual_judge_visible_yes_moves_wave3_to_bulk_wave(tmp_path, monkeypatch):
    from radar.config import get_settings
    from radar.db.models import Fetch, Target
    from radar.db.session import get_session
    from radar.verify.browser import parse_html_evidence, save_html_artifact
    from radar.verify.decision import assign_dup_risk_and_wave

    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    get_settings.cache_clear()
    db_url = f"sqlite:///{tmp_path / 'wave3_override.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # 1) Hidden-only auto_valid target in Wave 3 (would be forced back to Wave 3 by HTML visibility check)
    r1 = client.post(
        "/api/internal/sighting",
        json={"raw_url": "https://toko-hidden-contoh.co.id/", "collector": "brave", "category_hint": "gambling"},
    )
    tid_hidden = r1.json()["target_id"]
    hidden_html = (
        "<html><head><title>Toko</title></head><body>"
        + "<p>" + ("Toko roti segar harian dengan bahan alami pilihan. " * 6) + "</p>"
        + '<div style="display:none">slot gacor maxwin situs toto togel 4d pragmatic play</div>'
        + "</body></html>"
    )
    with get_session(db_url) as s:
        t = s.get(Target, tid_hidden)
        t.verification_status = "auto_valid"
        t.category = "compromised_site"
        sha, uri = save_html_artifact(hidden_html, get_settings().evidence_dir)
        parsed = parse_html_evidence(hidden_html, t.submit_url, status_code=200)
        s.add(
            Fetch(
                target_id=t.id,
                profile="mobile_direct",
                http_status=200,
                final_url=t.submit_url,
                html_sha256=sha,
                html_uri=uri,
                title=parsed.title,
                text_excerpt=parsed.text_excerpt,
                has_hidden_links=parsed.has_hidden_links,
            )
        )
        s.flush()
        assign_dup_risk_and_wave(t, session=s)
        assert t.wave == 3
        assert (t.submission_note or "").startswith("Konten judol disembunyikan")

    # 2) Cloaked auto_valid target from urlscan (high dup risk) in Wave 3
    r2 = client.post(
        "/api/internal/sighting",
        json={"raw_url": "https://cloaked-slot88.xyz", "collector": "urlscan", "category_hint": "gambling"},
    )
    tid_cloaked = r2.json()["target_id"]
    with get_session(db_url) as s:
        t = s.get(Target, tid_cloaked)
        t.verification_status = "auto_valid"
        t.cloaking_detected = True
        t.judge_visible = False
        assign_dup_risk_and_wave(t, session=s)
        assert t.wave == 3

    # Reviewer overrides both to judge_visible=true -> Valid
    resp1 = client.post(
        f"/targets/{tid_hidden}/decide",
        data={
            "decision": "valid",
            "judge_visible": "true",
            "submission_note": "Konten judol disembunyikan di kode HTML (display:none), tidak tampak di layar.",
        },
        follow_redirects=False,
    )
    assert resp1.status_code == 303

    resp2 = client.post(
        f"/targets/{tid_cloaked}/decide",
        data={"decision": "valid", "judge_visible": "true"},
        follow_redirects=False,
    )
    assert resp2.status_code == 303

    with get_session(db_url) as s:
        t_hidden = s.get(Target, tid_hidden)
        assert t_hidden.verification_status == "manual_valid"
        assert t_hidden.judge_visible is True
        assert t_hidden.wave == 2  # medium dup risk -> bulk Wave 2
        assert not (t_hidden.submission_note or "").startswith("Konten judol disembunyikan")

        t_cloaked = s.get(Target, tid_cloaked)
        assert t_cloaked.verification_status == "manual_valid"
        assert t_cloaked.judge_visible is True
        assert t_cloaked.cloaking_detected is False
        assert t_cloaked.wave == 1  # urlscan high dup risk -> bulk Wave 1

    # Export page now puts BOTH into Ready Bulk Batches (0 singles left)
    r_exp = client.get("/export")
    assert r_exp.status_code == 200
    assert "Ready Bulk Batches (max 20 URLs each) — 2 URLs" in r_exp.text
    assert "Single Entries with 140-char Indonesian Notes (0)" in r_exp.text
    get_settings.cache_clear()


def test_target_detail_and_decide_follow_active_review_filter_and_sort(tmp_path):
    import html

    from radar.db.models import Target
    from radar.db.session import get_session

    db_url = f"sqlite:///{tmp_path / 'filter_next.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    def _make(url: str, *, prio: int, cat: str, check: str, status: str = "needs_manual", wave: int | None = None) -> int:
        r = client.post("/api/internal/sighting", json={"raw_url": url, "collector": "brave"})
        tid = r.json()["target_id"]
        with get_session(db_url) as s:
            t = s.get(Target, tid)
            t.verification_status = status
            t.manual_priority = prio
            t.category = cat
            t.manual_checks = [check] if check else []
            if wave is not None:
                t.wave = wave
        return tid

    # Highest-priority distractor that does NOT match our filter
    tid_hi = _make("https://highest-prio-gambling.xyz", prio=95, cat="gambling", check="CLOAKING")
    # Three matching phishing targets with ascending priorities
    tid_1 = _make("https://phish-one.xyz", prio=20, cat="phishing", check="BRAND_IMPERSONATION")
    tid_2 = _make("https://phish-two.xyz", prio=40, cat="phishing", check="BRAND_IMPERSONATION")
    tid_3 = _make("https://phish-three.xyz", prio=60, cat="phishing", check="BRAND_IMPERSONATION")

    # 1) Filtered review queue passes filter+sort query params onto target links
    qs = "status=needs_manual&check=BRAND_IMPERSONATION&category=phishing&sort=prio_asc&per_page=50"
    r_list = client.get(f"/review?{qs}")
    assert r_list.status_code == 200
    assert f"/targets/{tid_1}?{qs}" in html.unescape(r_list.text)
    assert "highest-prio-gambling.xyz" not in r_list.text

    # 2) Opening target #1 with those filters picks target #2 (NOT highest-prio distractor!)
    r_det = client.get(f"/targets/{tid_1}?{qs}")
    assert r_det.status_code == 200
    det_html = html.unescape(r_det.text)
    assert f'name="next_id" value="{tid_2}"' in det_html
    assert f'href="/targets/{tid_2}?{qs}"' in det_html
    assert f'href="/targets/{tid_hi}' not in det_html

    # 3) Deciding target #1 redirects to target #2 while preserving the exact filter & sort
    r_dec = client.post(
        f"/targets/{tid_1}/decide",
        data={
            "decision": "valid",
            "next_id": str(tid_2),
            "q_status": "needs_manual",
            "q_check": "BRAND_IMPERSONATION",
            "q_category": "phishing",
            "q_sort": "prio_asc",
            "q_per_page": "50",
        },
        follow_redirects=False,
    )
    assert r_dec.status_code == 303
    assert r_dec.headers["location"] == f"/targets/{tid_2}?{qs}"

    # 4) If target #3 was not next_id (e.g. teammate already judged #2), fallback picks #3, still not #hi
    with get_session(db_url) as s:
        s.get(Target, tid_2).verification_status = "manual_valid"
    r_dec2 = client.post(
        f"/targets/{tid_1}/decide",
        data={
            "decision": "valid",
            "next_id": str(tid_2),  # stale — already decided by teammate
            "q_status": "needs_manual",
            "q_check": "BRAND_IMPERSONATION",
            "q_category": "phishing",
            "q_sort": "prio_asc",
            "q_per_page": "50",
        },
        follow_redirects=False,
    )
    assert r_dec2.status_code == 303
    assert r_dec2.headers["location"] == f"/targets/{tid_3}?{qs}"

    # 5) Wave filter on /review works too (e.g. reviewing auto_valid Wave 3 targets)
    tid_w3 = _make("https://wave3-auto.xyz", prio=10, cat="gambling", check="", status="auto_valid", wave=3)
    tid_w2 = _make("https://wave2-auto.xyz", prio=90, cat="gambling", check="", status="auto_valid", wave=2)
    r_w3 = client.get("/review?status=auto_valid&wave=3")
    assert r_w3.status_code == 200
    assert f"/targets/{tid_w3}?" in r_w3.text
    assert f"/targets/{tid_w2}?" not in r_w3.text


def test_pool_review_next_target_stays_in_filtered_second_look_pool(tmp_path):
    import html
    from decimal import Decimal

    from radar.db.models import Target
    from radar.db.session import get_session

    db_url = f"sqlite:///{tmp_path / 'pool_next.db'}"
    app = create_app(database_url=db_url)
    client = TestClient(app)

    def _make_target(url: str, **fields) -> int:
        r = client.post("/api/internal/sighting", json={"raw_url": url, "collector": "brave"})
        tid = r.json()["target_id"]
        with get_session(db_url) as s:
            t = s.get(Target, tid)
            for k, v in fields.items():
                setattr(t, k, v)
        return tid

    # High-priority needs_manual distractor (must NEVER be picked when reviewing from /pool)
    tid_manual = _make_target(
        "https://manual-distractor.xyz",
        verification_status="needs_manual",
        manual_priority=99,
    )
    # Pooled item with different reason (must NOT be picked when filtered by SL_LOW_CONF)
    tid_other_reason = _make_target(
        "https://pool-fraud.xyz",
        verification_status="awaiting_second_look",
        second_look_status="pooled",
        second_look_reasons=["SL_FRAUD_REVIEW"],
        rule_score=Decimal("8"),
    )
    # Two matching pooled items (ordered by rule_score desc: p1=7, p2=5)
    tid_p1 = _make_target(
        "https://pool-low-1.xyz",
        verification_status="awaiting_second_look",
        second_look_status="pooled",
        second_look_reasons=["SL_LOW_CONF"],
        rule_score=Decimal("7"),
    )
    tid_p2 = _make_target(
        "https://pool-low-2.xyz",
        verification_status="awaiting_second_look",
        second_look_status="pooled",
        second_look_reasons=["SL_LOW_CONF"],
        rule_score=Decimal("5"),
    )

    # 1) /pool passes from_pool=1 and active pool filters onto target links
    r_pool = client.get("/pool?reason=SL_LOW_CONF&min_score=4")
    assert r_pool.status_code == 200
    pool_html = html.unescape(r_pool.text)
    assert f"/targets/{tid_p1}?from_pool=1&reason=SL_LOW_CONF&min_score=4.0" in pool_html
    assert "pool-fraud.xyz" not in pool_html

    # 2) Opening p1 from /pool sets next_id = p2 (not manual distractor, not other reason)
    r_det = client.get(f"/targets/{tid_p1}?from_pool=1&reason=SL_LOW_CONF&min_score=4")
    assert r_det.status_code == 200
    det_html = html.unescape(r_det.text)
    assert "← Back to Pool" in det_html
    assert 'href="/pool?reason=SL_LOW_CONF&min_score=4.0"' in det_html
    assert f'name="next_id" value="{tid_p2}"' in det_html
    assert f'href="/targets/{tid_p2}?from_pool=1&reason=SL_LOW_CONF&min_score=4.0"' in det_html
    assert f"/targets/{tid_manual}" not in det_html
    assert f"/targets/{tid_other_reason}" not in det_html

    # 3) Deciding p1 redirects straight to p2 inside the same filtered pool
    r_dec = client.post(
        f"/targets/{tid_p1}/decide",
        data={
            "decision": "valid",
            "next_id": str(tid_p2),
            "q_from_pool": "1",
            "q_reason": "SL_LOW_CONF",
            "q_min_score": "4.0",
        },
        follow_redirects=False,
    )
    assert r_dec.status_code == 303
    assert r_dec.headers["location"] == f"/targets/{tid_p2}?from_pool=1&reason=SL_LOW_CONF&min_score=4.0"
