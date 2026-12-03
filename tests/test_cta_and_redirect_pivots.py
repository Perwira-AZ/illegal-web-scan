"""Tests for visible gambling CTA button extraction, redirect/final_url pivots, and manual_valid triggers."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from radar.cli import main as cli_main
from radar.collectors.pivots import extract_pivots_from_fetch, harvest_cta_and_redirect_links
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import Fetch, Target, utcnow
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.browser import save_html_artifact
from radar.verify.decision import record_manual_decision
from radar.verify.visibility import extract_cta_entry_urls


@pytest.fixture()
def evidence_env(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _attach_fetch(
    session,
    target: Target,
    html: str,
    *,
    profile: str = "mobile_direct",
    final_url: str | None = None,
    redirect_chain: list[dict] | None = None,
) -> Fetch:
    settings = get_settings()
    settings.ensure_dirs()
    sha, uri = save_html_artifact(html, settings.evidence_dir)
    f = Fetch(
        target_id=target.id,
        profile=profile,
        started_at=utcnow(),
        finished_at=utcnow(),
        http_status=200,
        final_url=final_url or target.submit_url,
        redirect_chain=redirect_chain or [],
        html_sha256=sha,
        html_uri=uri,
    )
    session.add(f)
    session.flush()
    return f


def test_extract_cta_entry_urls_catches_login_daftar_and_skips_noise():
    html = """
    <html><body>
      <header>
        <a href="https://chill.ly/daftarkayutogel" rel="nofollow noopener">LOGIN</a>
        <a href="https://mirror-slot88.xyz/reg" class="btn-daftar"><img src="/daftar.png" alt="Daftar Sekarang"></a>
        <button onclick="window.open('https://alt-toto99.vip/masuk')">Link Alternatif</button>
        <a href="https://pusat-rtp-slot.pages.dev/login">Same Site Login</a>
        <a href="https://t.me/cs_judol">Login CS Telegram</a>
        <a href="https://tawk.to/chat/12345">Livechat Login</a>
        <a href="https://play.google.com/store/apps/details?id=x">Daftar App</a>
        <a href="https://cdn.example.com/banner.png">Login Banner</a>
        <a href="https://www.dmca.com/protection">DMCA Protected</a>
        <div style="display:none"><a href="https://hidden-only88.xyz/">Login Hidden</a></div>
      </header>
    </body></html>
    """
    entries = extract_cta_entry_urls(
        html,
        base_url="https://pusat-rtp-slot.pages.dev/",
        parent_host="pusat-rtp-slot.pages.dev",
    )
    urls = [e["url"] for e in entries]
    assert urls == [
        "https://chill.ly/daftarkayutogel",
        "https://mirror-slot88.xyz/reg",
        "https://alt-toto99.vip/masuk",
    ]
    assert all(e["source_kind"] == "visible_cta" for e in entries)


def test_redirect_to_pages_dev_and_login_cta_chain_with_recursion_guard(db_session, evidence_env):
    # 1. pusatrtpslot.com -> redirects to pusat-rtp-slot.pages.dev -> Login button -> chill.ly/daftarkayutogel
    res = ingest_sighting(
        db_session, "https://pusatrtpslot.com", collector="urlscan", category_hint="gambling", enqueue=False
    )
    t_root = db_session.get(Target, res.target_id)
    assert t_root is not None
    t_root.verification_status = "auto_valid"
    t_root.category = "gambling"
    db_session.flush()

    pages_html = """
    <html><head><title>PUSAT RTP SLOT GACOR</title></head><body>
      <h1>RTP Slot Live Hari Ini</h1>
      <a class="btn-login" href="https://chill.ly/daftarkayutogel">LOGIN</a>
    </body></html>
    """
    f_root = _attach_fetch(
        db_session,
        t_root,
        pages_html,
        final_url="https://pusat-rtp-slot.pages.dev/",
        redirect_chain=[
            {"url": "https://pusatrtpslot.com/", "status": 301},
            {"url": "https://pusat-rtp-slot.pages.dev/", "status": 200},
        ],
    )
    extract_pivots_from_fetch(db_session, t_root, f_root)

    # Parent target itself must NOT have been re-ingested from the trailing-slash hop
    assert t_root.source_count == 1

    t_pages = db_session.execute(
        select(Target).where(Target.event_key == "pusat-rtp-slot.pages.dev")
    ).scalar_one()
    assert t_pages.first_source == "pivot_direct"

    t_cta = db_session.execute(
        select(Target).where(Target.event_key == "chill.ly/daftarkayutogel")
    ).scalar_one()
    assert t_cta.first_source == "pivot_cta"

    # 2. When chill.ly/daftarkayutogel (pivot_cta) is verified, its HTTP redirect still gets extracted
    #    via pivot_direct, but visible CTA links on it do NOT recurse into another pivot_cta wave.
    t_cta.verification_status = "auto_valid"
    t_cta.category = "gambling"
    db_session.flush()
    kayutogel_html = """
    <html><body>
      <a href="https://infinite-chain-next.xyz/daftar">DAFTAR</a>
    </body></html>
    """
    f_cta = _attach_fetch(
        db_session,
        t_cta,
        kayutogel_html,
        final_url="https://kayutogel88.xyz/",
        redirect_chain=[
            {"url": "https://chill.ly/daftarkayutogel", "status": 302},
            {"url": "https://kayutogel88.xyz/", "status": 200},
        ],
    )
    extract_pivots_from_fetch(db_session, t_cta, f_cta)

    t_dest = db_session.execute(
        select(Target).where(Target.event_key == "kayutogel88.xyz")
    ).scalar_one()
    assert t_dest.first_source == "pivot_direct"

    # No recursive pivot_cta child from a pivot_cta parent
    t_next = db_session.execute(
        select(Target).where(Target.event_key == "infinite-chain-next.xyz/daftar")
    ).scalar_one_or_none()
    assert t_next is None


def test_visible_cta_not_extracted_from_compromised_site(db_session, evidence_env):
    res = ingest_sighting(
        db_session,
        "https://kampus-contoh.ac.id/ojs/slot-gacor",
        collector="brave",
        category_hint="compromised_site",
        enqueue=False,
    )
    t_comp = db_session.get(Target, res.target_id)
    assert t_comp is not None
    t_comp.verification_status = "auto_valid"
    t_comp.category = "compromised_site"
    db_session.flush()

    html = '<html><body><a href="https://portal-resmi-kampus.or.id/login">Login Mahasiswa</a></body></html>'
    f = _attach_fetch(db_session, t_comp, html)
    extract_pivots_from_fetch(db_session, t_comp, f)

    leaked = db_session.execute(
        select(Target).where(Target.host == "portal-resmi-kampus.or.id")
    ).scalar_one_or_none()
    assert leaked is None


def test_manual_valid_decision_extracts_redirect_and_cta_pivots(db_session, evidence_env):
    res = ingest_sighting(
        db_session, "https://manual-judol.xyz/", collector="urlscan", category_hint="gambling", enqueue=False
    )
    t = db_session.get(Target, res.target_id)
    assert t is not None
    t.verification_status = "needs_manual"
    db_session.flush()

    html = '<html><body><a href="https://chill.ly/daftarslot99">DAFTAR SEKARANG</a></body></html>'
    _attach_fetch(
        db_session,
        t,
        html,
        final_url="https://manual-landing.pages.dev/",
    )

    record_manual_decision(
        db_session,
        t,
        reviewer="tester",
        decision="valid",
        category="gambling",
        judge_visible=True,
    )

    t_redir = db_session.execute(
        select(Target).where(Target.event_key == "manual-landing.pages.dev")
    ).scalar_one_or_none()
    t_cta = db_session.execute(
        select(Target).where(Target.event_key == "chill.ly/daftarslot99")
    ).scalar_one_or_none()
    assert t_redir is not None and t_redir.first_source == "pivot_direct"
    assert t_cta is not None and t_cta.first_source == "pivot_cta"


def test_harvest_cta_and_redirect_links_dry_run_apply_and_cli(tmp_path, monkeypatch, capsys):
    db_url = f"sqlite:///{tmp_path / 'cta_harvest.db'}"
    monkeypatch.setenv("RADAR_DATABASE_URL", db_url)
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    get_settings.cache_clear()
    try:
        init_db(db_url)
        with get_session(db_url) as s:
            seed_all(s)
            res = ingest_sighting(
                s, "https://pusatrtpslot.com/", collector="urlscan", category_hint="gambling", enqueue=False
            )
            t = s.get(Target, res.target_id)
            assert t is not None
            t.verification_status = "manual_valid"
            t.category = "gambling"
            s.flush()
            _attach_fetch(
                s,
                t,
                '<html><body><a href="https://chill.ly/daftarkayutogel">Login</a></body></html>',
                final_url="https://pusat-rtp-slot.pages.dev/",
                redirect_chain=[
                    {"url": "https://pusatrtpslot.com/", "status": 302},
                    {"url": "https://pusat-rtp-slot.pages.dev/", "status": 200},
                ],
            )

        # Dry run must NOT write any targets
        cli_main(["harvest-cta-links", "--dry-run"])
        out_dry = capsys.readouterr().out
        assert "DRY RUN" in out_dry
        assert "New targets to queue: 2" in out_dry
        with get_session(db_url) as s:
            assert len(s.execute(select(Target)).scalars().all()) == 1

        # Real run ingests both redirect destination and Login CTA button
        cli_main(["harvest-cta-links"])
        out_apply = capsys.readouterr().out
        assert "APPLIED" in out_apply
        assert "New targets queued: 2" in out_apply
        with get_session(db_url) as s:
            keys = set(s.execute(select(Target.event_key)).scalars().all())
            assert keys == {
                "pusatrtpslot.com",
                "pusat-rtp-slot.pages.dev",
                "chill.ly/daftarkayutogel",
            }
            # Re-running is idempotent
            again = harvest_cta_and_redirect_links(s, dry_run=False)
            assert again["created"] == 0 and again["existing"] == 2
    finally:
        get_settings.cache_clear()
