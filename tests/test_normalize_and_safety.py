"""Tests for exact hackathon URL normalization, validation, and Stage 0 safety gate (§5, §6.1)."""

from __future__ import annotations

from radar.core.normalize import (
    deobfuscate_slang,
    normalize_text,
    normalize_url,
    unwrap_url,
    validate_submission_url,
)
from radar.core.safety import evaluate_safety_gate


def test_exact_event_dedup_normalization():
    # Strip scheme, strip ONE leading www., lowercase host, keep path case, strip trailing /, drop query/fragment
    a = normalize_url("https://WWW.SlotGacor88.XYZ/Daftar/Promo/?ref=123#top")
    b = normalize_url("http://slotgacor88.xyz/Daftar/Promo")
    c = normalize_url("slotgacor88.xyz/daftar/promo")

    assert a.event_key == "slotgacor88.xyz/Daftar/Promo"
    assert a.event_key == b.event_key
    # Path case is preserved!
    assert a.event_key != c.event_key
    assert a.submit_url == "https://slotgacor88.xyz/Daftar/Promo"
    assert a.is_valid_event_url is True


def test_strip_only_one_www_and_distinct_subdomains():
    n1 = normalize_url("https://www.www.example.xyz/")
    assert n1.host == "www.example.xyz"

    s1 = normalize_url("https://a.pages.dev/")
    s2 = normalize_url("https://b.pages.dev/")
    assert s1.event_key != s2.event_key
    assert s1.target_type == "platform_hosted"
    assert s1.hosting_platform == "pages.dev"
    assert s1.registered_domain == "a.pages.dev"


def test_loose_key_collapses_index_and_slashes():
    n = normalize_url("https://example.xyz//slot//index.php")
    assert n.loose_key == "example.xyz/slot"


def test_unwrap_amp_and_redirect_wrappers():
    amp = unwrap_url("https://slotgacor-xyz.cdn.ampproject.org/c/s/slotgacor.xyz/amp/daftar")
    assert amp == "https://slotgacor.xyz/amp/daftar"

    goog = unwrap_url("https://www.google.com/url?q=https://toto4d.vip/login&sa=U")
    assert goog == "https://toto4d.vip/login"

    fb = unwrap_url("https://l.facebook.com/l.php?u=https%3A%2F%2Fbrimo-hadiah.my.id%2Fklaim")
    assert fb == "https://brimo-hadiah.my.id/klaim"


def test_format_validator_rejects_disallowed_urls():
    for bad in [
        "https://127.0.0.1/slot",
        "http://localhost/slot",
        "https://example.xyz:8443/slot",
        "https://user:pass@example.xyz/slot",
        "ftp://example.xyz/slot",
        "https://example.xyz/" + "a" * 300,
        "https://t.me/slotgacor_channel",
        "https://wa.me/628123456789",
    ]:
        ok, errs = validate_submission_url(bad)
        assert not ok, f"Expected {bad} to fail validation"
        assert errs


def test_unicode_and_leetspeak_deobfuscation():
    assert "slot" in normalize_text("𝐒𝐋𝐎𝐓 𝙂𝘼𝘾𝙊𝙍")
    folded = deobfuscate_slang("𝐒𝐋𝐎𝐓 g4c0r m4xw1n")
    assert "gacor" in folded
    assert "maxwin" in folded


def test_safety_gate_blocks_webshells_dumps_and_legit_roots():
    # Webshell / admin / APK must set do_not_fetch + SENSITIVE_DO_NOT_OPEN
    for url in [
        "https://univ.ac.id/wp-content/uploads/alfa.php",
        "https://pinjol-ilegal.xyz/download/pinjam-kilat.apk",
        "https://site.go.id/phpmyadmin/",
        "https://site.go.id/backup.sql",
        "https://univ.ac.id/wp-login.php",
    ]:
        verdict = evaluate_safety_gate(normalize_url(url))
        assert verdict.do_not_fetch is True
        assert verdict.do_not_submit is True
        assert verdict.manual_check == "SENSITIVE_DO_NOT_OPEN"

    # Official bank root excluded
    bank_root = evaluate_safety_gate(
        normalize_url("https://bri.co.id/"),
        official_brand_domains={"bri.co.id"},
    )
    assert bank_root.allow_ingest is False

    # Compromised path on institutional site allowed with gambling context
    comp = evaluate_safety_gate(
        normalize_url("https://ejournal.univ.ac.id/public/journals/1/slot-gacor.html"),
        context_text="Slot Gacor Maxwin Hari Ini",
    )
    assert comp.allow_ingest is True
    assert comp.do_not_fetch is False

    # Bare institutional root without path excluded
    inst_root = evaluate_safety_gate(normalize_url("https://univ.ac.id/"))
    assert inst_root.allow_ingest is False


def test_hub_expand_blocks_vendor_subdomains_and_recursion(db_session):
    from sqlalchemy import select

    from radar.collectors.hubs import extract_hub_outbound_urls
    from radar.core.intake import ingest_sighting
    from radar.db.models import Job

    # Vendor corporate subdomains, vendor paths, CDN image assets & bare hub root are excluded at Stage 0
    for vendor_url in (
        "https://blog.s.id/pl/post/2024/06/27/what-is-meant-by-s-id-user-community-4ea0t1q6t",
        "https://cdn.s.id/images/d04bb763-c10e-4881-8c99-70e53377d3de_1080x1080.webp.jpeg",
        "https://example-slot88.xyz/assets/banner.png",
        "https://help.linktr.ee/en/articles/123",
        "https://help.beacons.ai/en/articles/4806401",
        "https://beacons.ai/i/blog/how-to-get-verified-on-twitter",
        "https://beacons.ai/i/privacy-policy",
        "https://beacons.ai/cdn-cgi/l/email-protection",
        "https://s.id/docapi",
        "https://s.id/nwsltr",
        "https://linktr.ee/s/pricing",
        "https://s.id/",
    ):
        res = ingest_sighting(db_session, vendor_url, collector="hub_expand")
        assert res.status == "skipped_excluded", f"expected excluded: {vendor_url}"

    # Real user hub profiles are still allowed as hub_page
    user_hub = ingest_sighting(db_session, "https://s.id/slotgacor88", collector="brave")
    assert user_hub.status == "created"
    beacons_user = ingest_sighting(db_session, "https://beacons.ai/slotgacor88", collector="brave")
    assert beacons_user.status == "created"
    hub_jobs = db_session.execute(select(Job).where(Job.type == "hub_expand")).scalars().all()
    assert len(hub_jobs) == 2

    # A hub link discovered BY hub_expand must NOT enqueue recursive hub_expand jobs
    nested_hub = ingest_sighting(db_session, "https://linktr.ee/nested-slot88", collector="hub_expand")
    assert nested_hub.status == "created"
    hub_jobs_after = db_session.execute(select(Job).where(Job.type == "hub_expand")).scalars().all()
    assert len(hub_jobs_after) == 2  # no recursive hub_expand!

    # extract_hub_outbound_urls skips s.id / blog.s.id / other hubs / static assets with query
    html = """
    <html><body>
      <a href="https://blog.s.id/jv/post/2024/06/27/foo">Blog</a>
      <a href="https://s.id/other-profile">Other s.id</a>
      <a href="https://linktr.ee/other">Linktree</a>
      <a href="https://cdn.example.com/app.js?v=123">Asset</a>
      <a href="https://slotgacor88-real.xyz/daftar">Daftar Slot</a>
    </body></html>
    """
    links = extract_hub_outbound_urls(html, "https://s.id/slotgacor88")
    assert links == ["https://slotgacor88-real.xyz/daftar"]
