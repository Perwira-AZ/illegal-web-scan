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
