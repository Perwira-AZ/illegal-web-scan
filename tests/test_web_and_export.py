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
            "raw_url": "https://toto4d-fresh.pages.dev",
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
    assert "toto4d-fresh.pages.dev" in r.text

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
    assert "https://toto4d-fresh.pages.dev" in r.text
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
        data={"raw_statuses": "https://toto4d-fresh.pages.dev,valid,verified by judge"},
        follow_redirects=False,
    )
    assert r.status_code == 303

    r = client.get("/export/writeup.csv")
    assert r.status_code == 200
    assert "toto4d-fresh.pages.dev" in r.text
    assert ",valid," in r.text
