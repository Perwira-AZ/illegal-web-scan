"""Wave 3 is only for pages whose illegal content is hidden in the HTML (§9, SEO spam/poisoning).

A page that visibly shows gambling stays in the bulk waves, even when it is a compromised site
or also carries hidden spam. The backfill (`radar reclassify-waves`) fixes old entries in both
directions, and its dry run changes nothing.
"""

from __future__ import annotations

import csv
import gzip
from decimal import Decimal

import pytest
from sqlalchemy import select

from radar.cli import main as cli_main
from radar.collectors.pivots import (
    HIDDEN_LINK_MAX_PER_PIVOT,
    extract_pivots_from_fetch,
    harvest_hidden_links_from_existing,
)
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import Classification, Fetch, Pivot, Review, Target
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.browser import parse_html_evidence, save_html_artifact
from radar.verify.decision import (
    apply_decision_table,
    assign_dup_risk_and_wave,
    reclassify_existing_waves,
)
from radar.verify.rules import evaluate_rules
from radar.verify.visibility import (
    analyze_html,
    assess_target_visibility,
    extract_hidden_entry_urls,
)

LEGIT = "<p>" + "Kampus Contoh menggelar seminar nasional pendidikan dan riset terapan. " * 6 + "</p>"
SPAM = "slot gacor maxwin situs toto togel 4d rtp live pragmatic play bonus new member"
VISIBLE_JUDOL = (
    "<h1>Slot Gacor Maxwin Hari Ini</h1><p>Situs toto togel 4d, RTP live Pragmatic Play, "
    "bonus new member, min depo 10k via QRIS DANA. " + "Main sekarang dan menang besar. " * 5 + "</p>"
)
OLD_AUTO_NOTE = (
    "Situs tersusup (SEO poisoning/parasite SEO) dengan konten/link judol di path atau HTML; "
    "cek isi halaman & source HTML."
)


def page(body: str, *, head: str = "<title>Kampus Contoh</title>") -> str:
    return f"<html><head>{head}</head><body>{body}</body></html>"


@pytest.fixture()
def evidence(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    get_settings.cache_clear()
    yield tmp_path / "evidence"
    get_settings.cache_clear()


def add_fetch(
    db, target: Target, html: str, *, profile: str = "mobile_direct", final_url: str | None = None
) -> Fetch:
    sha, uri = save_html_artifact(html, get_settings().evidence_dir)
    parsed = parse_html_evidence(html, final_url or target.submit_url, status_code=200)
    f = Fetch(
        target_id=target.id,
        profile=profile,
        http_status=200,
        final_url=final_url or target.submit_url,
        html_sha256=sha,
        html_uri=uri,
        title=parsed.title,
        meta_description=parsed.meta_description,
        text_excerpt=parsed.text_excerpt,
        outbound_domains=parsed.outbound_domains,
        has_hidden_links=parsed.has_hidden_links,
    )
    db.add(f)
    db.flush()
    return f


def valid_target(db, url: str, html: str | None = None, *, wave: int | None = 2, **fields) -> Target:
    t = db.get(Target, ingest_sighting(db, url, collector="test", enqueue=False).target_id)
    t.verification_status = "auto_valid"
    t.category = fields.pop("category", "gambling")
    t.wave = wave
    for key, value in fields.items():
        setattr(t, key, value)
    if html is not None:
        add_fetch(db, t, html)
    db.flush()
    return t


def add_llm_note(db, target: Target, note: str) -> None:
    db.add(
        Classification(
            target_id=target.id,
            classifier="deepseek",
            category="gambling",
            in_scope=True,
            confidence=Decimal("0.9"),
            submission_note=note,
        )
    )
    db.flush()


# --- page analysis ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hidden_block",
    [
        f'<div style="display:none">{SPAM}</div>',
        f'<div style="position:absolute; left:-9999px">{SPAM}</div>',
        f'<div style="font-size:0px">{SPAM}</div>',
        f'<div style="height:0;overflow:hidden">{SPAM}</div>',
        f'<style>.xj3k{{position:absolute;top:-10000px}}</style><div class="xj3k">{SPAM}</div>',
        f'<div class="sr-only">{SPAM}</div>',
        f"<noscript>{SPAM}</noscript>",
        f"<div hidden><a href='https://gacor88.example'>{SPAM}</a></div>",
    ],
)
def test_hidden_spam_is_separated_from_visible_text(hidden_block):
    result = analyze_html(page(LEGIT + hidden_block))
    assert result.visible_terms == []
    assert "slot gacor" in result.hidden_terms
    assert result.hidden_methods and result.visible_chars >= 200


@pytest.mark.parametrize(
    "block",
    [
        f'<div class="d-none d-md-block">{SPAM}</div>',  # visible on desktop
        f"<style>@media (max-width:600px){{.desk{{display:none}}}}</style><div class='desk'>{SPAM}</div>",
        f'<style>.box{{display:none}}</style><div class="box" style="display:block">{SPAM}</div>',
        f'<div style="opacity:0">{SPAM}</div>',  # fade-in animations: treated as visible
    ],
)
def test_conditional_or_animated_hiding_counts_as_visible(block):
    result = analyze_html(page(LEGIT + block))
    assert "slot gacor" in result.visible_terms
    assert result.hidden_terms == []


def test_title_and_meta_terms_are_kept_apart_from_the_page():
    head = '<title>Slot Gacor Maxwin - Kampus Contoh</title><meta name="description" content="situs toto">'
    result = analyze_html(page(LEGIT, head=head))
    assert result.visible_terms == [] and result.hidden_terms == []
    assert {"slot gacor", "situs toto"} <= set(result.head_terms)


# --- live wave assignment -----------------------------------------------------------------------


def _classify_and_decide(db, target: Target, fetch: Fetch, category: str) -> None:
    rules = evaluate_rules(db, target, fetch)
    clf = Classification(
        target_id=target.id,
        classifier="deepseek",
        pass_type="first_pass",
        category=category,
        in_scope=True,
        confidence=Decimal("0.92"),
    )
    db.add(clf)
    db.flush()
    apply_decision_table(db, target, rules, latest_clf=clf, fetch=fetch, allow_pooling=False)


def test_clean_page_with_hidden_spam_goes_to_wave3_with_a_source_note(db_session, evidence):
    t = db_session.get(
        Target, ingest_sighting(db_session, "https://tokoroti-contoh.co.id/", collector="urlscan", enqueue=False).target_id
    )
    f = add_fetch(db_session, t, page(LEGIT + f'<div style="display:none">{SPAM}</div>'))
    _classify_and_decide(db_session, t, f, "compromised_site")

    assert t.verification_status == "auto_valid"
    assert t.wave == 3
    assert t.submission_note.startswith("Konten judol disembunyikan di kode HTML (display:none)")
    assert 'cari "slot gacor"' in t.submission_note and len(t.submission_note) <= 140


def test_compromised_page_showing_gambling_stays_in_bulk_wave(db_session, evidence):
    t = db_session.get(
        Target,
        ingest_sighting(db_session, "https://kampus-contoh.ac.id/ojs/slot-gacor/", collector="urlscan", enqueue=False).target_id,
    )
    f = add_fetch(db_session, t, page(VISIBLE_JUDOL + f'<div style="display:none">{SPAM}</div>'))
    _classify_and_decide(db_session, t, f, "compromised_site")

    assert t.verification_status == "auto_valid" and t.category == "compromised_site"
    assert t.wave == 2  # compromised path: low duplicate risk, bulk
    assert not (t.submission_note or "").startswith("Konten judol disembunyikan")


@pytest.mark.parametrize(
    "url,html,status",
    [
        # one ambiguous visible word ("gacor" is also everyday slang)
        ("https://kicau-contoh.com/", page(LEGIT + "<p>Suara burung gacor</p>" + f'<div hidden>{SPAM}</div>'), "uncertain"),
        # too little visible text to call the page clean (image-only or script-rendered page)
        ("https://sepi-contoh.com/", page(f'<p>Selamat datang</p><div hidden>{SPAM}</div>'), "uncertain"),
        # the domain itself is a gambling brand
        ("https://slotgacor77-contoh.xyz/", page(LEGIT + f'<div hidden>{SPAM}</div>'), "visible"),
        # nothing to check
        ("https://tanpa-html-contoh.com/", None, "no_html"),
    ],
)
def test_undecided_pages_stay_in_their_bulk_wave(db_session, evidence, url, html, status):
    t = valid_target(db_session, url, html, wave=1, first_source="urlscan")
    assert assess_target_visibility(db_session, t).status == status
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 1 and t.submission_note is None


def test_latest_browser_load_decides_not_the_raw_probe(db_session, evidence):
    t = valid_target(db_session, "https://dinas-contoh.go.id/berita/", wave=2)
    # Raw server HTML shows the spam; the page's script hides it, so the browser DOM has it hidden
    add_fetch(db_session, t, page(LEGIT + f"<div>{SPAM}</div>"), profile="http_probe")
    add_fetch(db_session, t, page(LEGIT + f"<div>{SPAM}</div>"), profile="mobile_direct")
    add_fetch(db_session, t, page(LEGIT + f'<div style="display: none;">{SPAM}</div>'), profile="mobile_direct")
    verdict = assess_target_visibility(db_session, t)
    assert verdict.status == "hidden_only" and verdict.profiles == ["mobile_direct"]


def test_raw_probe_html_alone_cannot_prove_the_page_looks_clean(db_session, evidence):
    t = valid_target(db_session, "https://probe-only-contoh.co.id/", wave=2)
    add_fetch(db_session, t, page(LEGIT + f'<div style="display:none">{SPAM}</div>'), profile="http_probe")
    assert assess_target_visibility(db_session, t).status == "uncertain"
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 2


def test_phishing_page_with_hidden_gambling_links_stays_in_bulk(db_session, evidence):
    phishing = page(
        LEGIT + "<form><input name='nik'><input type='password' name='pin'></form>"
        + f'<div style="display:none">{SPAM}</div>'
    )
    t = valid_target(db_session, "https://bri-kaget-contoh.com/", phishing, wave=2, category="phishing")
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 2
    result = reclassify_existing_waves(db_session, dry_run=True)
    assert [(r["change"], r["visibility"]) for r in result["rows"]] == [("none", "not_checked")]


def test_html_outside_the_evidence_folder_is_never_read(db_session, evidence, tmp_path):
    t = valid_target(db_session, "https://luar-contoh.com/", wave=2)
    outside = tmp_path / "outside.html.gz"
    with gzip.open(outside, "wb") as gz:
        gz.write(page(LEGIT + f"<div hidden>{SPAM}</div>").encode())
    db_session.add(Fetch(target_id=t.id, profile="mobile_direct", html_uri=str(outside)))
    db_session.flush()
    assert assess_target_visibility(db_session, t).status == "no_html"


@pytest.mark.parametrize(
    "url,fields,head",
    [
        # Each of these alone sent a page to Wave 3 in the previous release
        ("https://cuisine-contoh.com/lebanon", {"submission_note": "Situs memuat konten judi online SOMATOTO yang disusupkan pada web ini."}, ""),
        ("https://apple-contoh.com/", {"category": "compromised_site"}, ""),
        ("https://kampus-contoh.ac.id/wp-content/uploads/slot.html", {"category": "compromised_site"}, ""),
        ("https://amp-contoh.com/amp/", {}, '<link rel="amphtml" href="https://amp-contoh.com/amp/">'),
        ("https://meta-contoh.com/", {}, "<title>SLOT GACOR MAXWIN</title>"),
    ],
)
def test_previous_seo_triggers_alone_no_longer_move_visible_gambling(db_session, evidence, url, fields, head):
    html = page(VISIBLE_JUDOL + f'<div style="display:none">{SPAM}</div>', head=head or "<title>x</title>")
    t = valid_target(db_session, url, html, wave=2, **fields)
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 2


@pytest.mark.parametrize(
    "url,fields,expected_prefix",
    [
        ("https://cloak-contoh.com/", {"cloaking_detected": True}, "Halaman memakai cloaking"),
        ("https://linktr.ee/judol-contoh", {}, "Halaman hub/pengalih"),
    ],
)
def test_cloaked_and_hub_singles_get_a_generic_note_when_they_have_none(db_session, evidence, url, fields, expected_prefix):
    t = valid_target(db_session, url, page(VISIBLE_JUDOL), wave=None, **fields)
    if "linktr.ee" in url:
        assert t.target_type == "hub_page"
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 3 and t.submission_note.startswith(expected_prefix)


# --- redirects ----------------------------------------------------------------------------------

# Writeup entry #755: a fake retail page that sends real visitors on to the JERUKBET site.
# Worst case for us: the gambling links on the saved page are hidden, the store text visible.
BRODERICK = "https://2853broderick.com"
BRODERICK_NOTE = (
    "Situs judi online JERUKBET menyamarkan konten dengan SEO spam toko ritel, menyediakan "
    "link slot gacor dan deposit IDR."
)
STORE = "<h1>Toko Ritel</h1><p>" + "Belanja perlengkapan rumah, diskon akhir tahun dan gratis ongkir. " * 5 + "</p>"
JERUK_HIDDEN = (
    '<div style="display:none"><a href="https://jerukbet-fresh.com/daftar">slot gacor JERUKBET</a> '
    "situs toto togel 4d</div>"
)
JERUK_B64 = "aHR0cHM6Ly9qZXJ1a2JldC1mcmVzaC5jb20v"  # https://jerukbet-fresh.com/


def broderick(db, html: str, final_url: str | None = None) -> Target:
    t = valid_target(
        db, BRODERICK, wave=2, category="compromised_site", first_source="pivot_direct",
        submission_note=BRODERICK_NOTE,
    )
    add_llm_note(db, t, BRODERICK_NOTE)
    add_fetch(db, t, html, final_url=final_url)
    return t


@pytest.mark.parametrize(
    "head,final_url",
    [
        ("", "https://jerukbet-fresh.com/"),  # the fetch followed the redirect
        ('<script>window.location.href = "https://jerukbet-fresh.com/";</script>', None),
        ("<script>setTimeout(function(){location.replace('https://jerukbet-fresh.com/')}, 3000)</script>", None),
        (f'<script>var u = atob("{JERUK_B64}"); window.location = u;</script>', None),
        ("<meta http-equiv='refresh' content=\"0; url=https://jerukbet-fresh.com/\">", None),
    ],
)
def test_page_redirecting_to_a_gambling_site_stays_in_bulk(db_session, evidence, head, final_url):
    t = broderick(db_session, page(STORE + JERUK_HIDDEN, head=f"<title>Toko</title>{head}"), final_url)
    verdict = assess_target_visibility(db_session, t)
    assert verdict.status == "visible" and "jerukbet-fresh.com" in verdict.reason
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 2 and t.submission_note == BRODERICK_NOTE


def test_same_doorway_without_a_redirect_is_hidden_only(db_session, evidence):
    # Control for the test above: the redirect is what keeps that page out of Wave 3
    t = broderick(db_session, page(STORE + JERUK_HIDDEN))
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 3


def test_redirect_to_an_unknown_site_is_left_for_a_person(db_session, evidence):
    t = broderick(db_session, page(STORE + JERUK_HIDDEN, head='<script>location.href="https://www.google.com/"</script>'))
    verdict = assess_target_visibility(db_session, t)
    assert verdict.status == "uncertain" and verdict.redirects_to == ["www.google.com"]
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == 2


@pytest.mark.parametrize(
    "url,final_url,expected_wave",
    [
        # http -> https://www. on the same site is not a redirect to somewhere else
        ("https://tokoroti-contoh.co.id/", "https://www.tokoroti-contoh.co.id/home", 3),
        # one vercel.app project sending visitors to another is
        ("https://doorway-contoh.vercel.app/", "https://jerukbet-landing.vercel.app/", 2),
    ],
)
def test_redirects_are_compared_by_site(db_session, evidence, url, final_url, expected_wave):
    t = valid_target(db_session, url, wave=2)
    add_fetch(db_session, t, page(LEGIT + f'<div style="display:none">{SPAM}</div>'), final_url=final_url)
    assign_dup_risk_and_wave(t, session=db_session)
    assert t.wave == expected_wave


# --- backfill -----------------------------------------------------------------------------------


def test_reclassify_dry_run_matches_apply_and_fixes_both_directions(db_session, evidence):
    db = db_session
    hidden = page(LEGIT + f'<div style="display:none">{SPAM}</div>')
    shows = page(VISIBLE_JUDOL)

    to_w3 = valid_target(db, "https://hidden-a.co.id/", hidden, wave=2)
    back_to_bulk = valid_target(db, "https://kampus-b.ac.id/ojs/x/", shows, wave=3, submission_note=OLD_AUTO_NOTE)
    restore_llm = valid_target(db, "https://shows-c.com/", shows, wave=3, submission_note=OLD_AUTO_NOTE)
    add_llm_note(db, restore_llm, "Situs judi slot online dengan deposit QRIS.")
    cloaked = valid_target(db, "https://cloak-d.com/", shows, wave=3, cloaking_detected=True,
                           submission_note="Halaman memakai cloaking (konten ilegal muncul lewat pencarian Google/mobile); cek lewat Google atau source HTML.")
    human = valid_target(db, "https://hidden-e.co.id/", hidden, wave=2, submission_note="Cek footer, ada link judol tersembunyi.")
    llm_plain = valid_target(db, "https://hidden-f.co.id/", hidden, wave=2, submission_note="Situs memuat judi online.")
    add_llm_note(db, llm_plain, "Situs memuat judi online.")
    llm_source = valid_target(db, "https://hidden-g.co.id/", hidden, wave=2, submission_note="Link judol disisipkan, cek View Source.")
    add_llm_note(db, llm_source, "Link judol disisipkan, cek View Source.")
    unsure = valid_target(db, "https://kicau-h.com/", page(LEGIT + "<p>burung gacor</p><div hidden>" + SPAM + "</div>"),
                          wave=1, first_source="urlscan")

    before = {t.id: (t.wave, t.submission_note) for t in db.execute(select(Target)).scalars()}
    preview = reclassify_existing_waves(db, dry_run=True)
    assert not db.dirty and not db.new
    assert {t.id: (t.wave, t.submission_note) for t in db.execute(select(Target)).scalars()} == before
    assert preview["counts"]["to_wave3"] == 4  # a, e, f, g
    assert preview["counts"]["out_of_wave3"] == 2  # b, c

    applied = reclassify_existing_waves(db, dry_run=False)
    assert applied["counts"] == preview["counts"]
    assert [r for r in applied["rows"] if r["change"] != "none"] == [
        r for r in preview["rows"] if r["change"] != "none"
    ]

    assert to_w3.wave == 3 and to_w3.submission_note.startswith("Konten judol disembunyikan di kode HTML")
    assert back_to_bulk.wave == 2 and back_to_bulk.submission_note is None
    assert restore_llm.wave in (1, 2) and restore_llm.submission_note == "Situs judi slot online dengan deposit QRIS."
    assert cloaked.wave == 3 and cloaked.submission_note.startswith("Halaman memakai cloaking")
    assert human.wave == 3 and human.submission_note == "Cek footer, ada link judol tersembunyi."
    assert llm_plain.wave == 3 and llm_plain.submission_note.startswith("Konten judol disembunyikan")
    assert llm_source.wave == 3 and llm_source.submission_note == "Link judol disisipkan, cek View Source."
    assert unsure.wave == 1

    audit = db.execute(select(Review).where(Review.action == "wave_reclassify")).scalars().all()
    assert {r.target_id for r in audit} == {to_w3.id, back_to_bulk.id, restore_llm.id, human.id, llm_plain.id, llm_source.id}

    # Running it again finds nothing left to change
    again = reclassify_existing_waves(db, dry_run=True)
    assert again["counts"].get("to_wave3", 0) == 0 and again["counts"].get("out_of_wave3", 0) == 0


def test_cli_dry_run_writes_report_and_changes_nothing(tmp_path, evidence, monkeypatch, capsys):
    db_url = f"sqlite:///{tmp_path / 'cli.db'}"
    monkeypatch.setenv("RADAR_DATABASE_URL", db_url)
    get_settings.cache_clear()
    init_db(db_url)
    with get_session(db_url) as s:
        seed_all(s)
        tid = valid_target(s, "https://hidden-cli.co.id/", page(LEGIT + f"<div hidden>{SPAM}</div>"), wave=2).id

    report = tmp_path / "preview.csv"
    cli_main(["reclassify-waves", "--dry-run", "--csv", str(report)])
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "Into Wave 3, single entry with note: 1" in out
    rows = list(csv.DictReader(report.open(encoding="utf-8")))
    assert [(r["id"], r["change"], r["visibility"]) for r in rows] == [(str(tid), "to_wave3", "hidden_only")]
    with get_session(db_url) as s:
        assert s.get(Target, tid).wave == 2

    cli_main(["reclassify-waves"])
    assert "APPLIED" in capsys.readouterr().out
    with get_session(db_url) as s:
        assert s.get(Target, tid).wave == 3


# --- hidden link & client-redirect entry harvesting ---------------------------------------------


def test_extract_hidden_entry_urls_captures_spam_links_iframes_and_redirects():
    html = page(
        LEGIT
        + '<a href="https://visible-slot.xyz/play">Slot Gacor Visible</a>'
        + '<div class="sr-only">'
        + '  <a href="https://wordpress.org/">Powered by WordPress</a>'
        + '  <a href="https://betterhelp.com/">Support</a>'
        + "</div>"
        + '<div style="display:none">'
        + '  <a href="https://opaque-mirror-contoh.xyz/daftar#top">Situs Toto 4D Resmi</a>'
        + '  <a href="https://jerukbet-fresh.com/login">Daftar</a>'
        + '  <a href="https://kampus-contoh.ac.id/berita">Slot Gacor Internal</a>'
        + '  <a href="https://cdn.slot88.xyz/banner.png">Slot Gacor Image</a>'
        + '  <a href="https://slot88.xyz/style.css">Slot Gacor CSS</a>'
        + '  <a href="https://lk21-baru.xyz/nonton">Nonton</a>'
        + "</div>"
        + '<div style="position:absolute;left:-9999px">Daftar Slot Gacor Maxwin: '
        + '  <a href="https://clean-doorway-contoh.net/go">Klik Disini</a>'
        + "</div>"
        + '<iframe src="https://slotmaxwin88.vip/embed" width="0" height="0"></iframe>',
        head=(
            "<title>Kampus Contoh</title>"
            f'<script>var u = atob("{JERUK_B64}"); window.location = u;</script>'
            '<meta http-equiv="refresh" content="0; url=https://meta-doorway-contoh.com/go">'
        ),
    )

    items = extract_hidden_entry_urls(
        html,
        base_url="https://kampus-contoh.ac.id/ojs/promo/",
        parent_host="kampus-contoh.ac.id",
    )
    by_url = {item["url"]: item for item in items}

    assert "https://jerukbet-fresh.com/" in by_url
    assert by_url["https://jerukbet-fresh.com/"]["source_kind"] == "client_redirect"
    assert "https://meta-doorway-contoh.com/go" in by_url
    assert by_url["https://meta-doorway-contoh.com/go"]["source_kind"] == "client_redirect"

    assert "https://opaque-mirror-contoh.xyz/daftar" in by_url
    assert by_url["https://opaque-mirror-contoh.xyz/daftar"]["source_kind"] == "hidden_link"
    assert "https://jerukbet-fresh.com/login" in by_url
    assert "https://lk21-baru.xyz/nonton" in by_url
    assert "https://clean-doorway-contoh.net/go" in by_url
    assert by_url["https://slotmaxwin88.vip/embed"]["source_kind"] == "hidden_iframe"

    # Must NOT extract visible links, same-site links, static assets, or benign hidden links
    assert "https://visible-slot.xyz/play" not in by_url
    assert "https://kampus-contoh.ac.id/berita" not in by_url
    assert "https://cdn.slot88.xyz/banner.png" not in by_url
    assert "https://slot88.xyz/style.css" not in by_url
    assert "https://wordpress.org/" not in by_url
    assert "https://betterhelp.com/" not in by_url


def test_extract_pivots_from_fetch_ingests_hidden_links_and_redirects_with_guardrails(
    db_session, evidence
):
    html = page(
        LEGIT
        + '<div style="display:none">Slot Gacor Maxwin: '
        + '  <a href="https://opaque-mirror-contoh.xyz/daftar">Situs Toto 4D</a>'
        + '  <a href="https://t.me/judol_cs_contoh">CS Resmi</a>'
        + '  <a href="https://evil-drop-contoh.xyz/slotgacor.apk">Download APK</a>'
        + '  <a href="https://evil-drop-contoh.xyz/wp-content/shell.php">Panel</a>'
        + "</div>",
        head=f'<title>Kampus</title><script>var u = atob("{JERUK_B64}"); window.location = u;</script>',
    )
    parent = valid_target(
        db_session,
        "https://kampus-contoh.ac.id/ojs/promo/",
        category="compromised_site",
    )
    fetch = add_fetch(db_session, parent, html)
    extract_pivots_from_fetch(db_session, parent, fetch)

    mirror = db_session.execute(
        select(Target).where(Target.host == "opaque-mirror-contoh.xyz")
    ).scalar_one()
    assert mirror.first_source == "pivot_hidden_link"
    assert mirror.category is None  # compromised_site hint must not bleed onto gambling mirrors
    assert mirror.do_not_fetch is False
    assert assign_dup_risk_and_wave(mirror).dup_risk == "low"

    redir = db_session.execute(
        select(Target).where(Target.host == "jerukbet-fresh.com")
    ).scalar_one()
    assert redir.first_source == "pivot_redirect"
    assert redir.category is None
    assert assign_dup_risk_and_wave(redir).dup_risk == "low"

    # Social link routes to pivots, never targets
    assert db_session.execute(select(Target).where(Target.host == "t.me")).scalar_one_or_none() is None
    pivot = db_session.execute(
        select(Pivot).where(Pivot.type == "social_link", Pivot.value.like("%judol_cs_contoh%"))
    ).scalar_one()
    assert pivot is not None

    # APK and webshell are caught by Stage 0 safety gate
    blocked = db_session.execute(
        select(Target).where(Target.host == "evil-drop-contoh.xyz")
    ).scalars().all()
    assert len(blocked) == 2
    assert all(b.do_not_fetch and b.do_not_submit and b.verification_status == "on_hold" for b in blocked)

    # Recursion cap: a target already discovered via pivot_hidden_link fans out at most HIDDEN_LINK_MAX_PER_PIVOT
    many_links = "".join(
        f'<a href="https://fanout-{i}-slot.xyz/">Slot Gacor {i}</a>' for i in range(12)
    )
    fanout_parent = valid_target(
        db_session,
        "https://pivot-parent-contoh.xyz/",
        first_source="pivot_hidden_link",
    )
    fanout_fetch = add_fetch(
        db_session, fanout_parent, page(LEGIT + f'<div style="display:none">{many_links}</div>')
    )
    extract_pivots_from_fetch(db_session, fanout_parent, fanout_fetch)
    created_fanout = db_session.execute(
        select(Target).where(Target.host.like("fanout-%-slot.xyz"))
    ).scalars().all()
    assert len(created_fanout) == HIDDEN_LINK_MAX_PER_PIVOT


def test_harvest_hidden_links_dry_run_matches_apply(db_session, evidence):
    db = db_session
    existing = valid_target(db, "https://already-known-slot.xyz/", page(VISIBLE_JUDOL))

    p1_html = page(
        LEGIT
        + '<div style="display:none">Slot Gacor Maxwin: '
        + '  <a href="https://new-mirror-one.xyz/daftar">Situs Toto</a>'
        + f'  <a href="{existing.submit_url}">Existing</a>'
        + '  <a href="https://wa.me/6281234567890">WA CS</a>'
        + '  <a href="https://evil-apk-contoh.xyz/gacor.apk">APK</a>'
        + '  <a href="https://www.google.com/search?q=slot">Google</a>'
        + "</div>"
    )
    valid_target(db, "https://parent-one.co.id/", p1_html, category="compromised_site")

    # needs_manual parent with atob redirect + duplicate link already seen on parent 1
    p2_html = page(
        LEGIT + '<div style="display:none"><a href="https://new-mirror-one.xyz/daftar">Slot Gacor</a></div>',
        head=f'<title>Manual</title><script>var u = atob("{JERUK_B64}"); window.location = u;</script>',
    )
    p2 = db.get(Target, ingest_sighting(db, "https://parent-two.co.id/", collector="test", enqueue=False).target_id)
    p2.verification_status = "needs_manual"
    add_fetch(db, p2, p2_html)

    # auto_rejected target must be ignored by harvest
    rejected = db.get(
        Target, ingest_sighting(db, "https://rejected-parent.co.id/", collector="test", enqueue=False).target_id
    )
    rejected.verification_status = "auto_rejected"
    add_fetch(
        db,
        rejected,
        page(LEGIT + '<div style="display:none"><a href="https://should-not-harvest-slot.xyz/">Slot Gacor</a></div>'),
    )
    db.flush()

    target_count_before = len(db.execute(select(Target)).scalars().all())
    preview = harvest_hidden_links_from_existing(db, dry_run=True)
    assert not db.dirty and not db.new
    assert len(db.execute(select(Target)).scalars().all()) == target_count_before
    assert preview["parents_scanned"] == 3  # existing, parent-one, parent-two (not rejected)
    assert preview["created"] == 2  # new-mirror-one.xyz + jerukbet-fresh.com
    assert preview["existing"] == 2  # already-known-slot.xyz + deduped new-mirror-one.xyz on parent-two
    assert preview["social_pivot"] == 1
    assert preview["sensitive_blocked"] == 1
    assert preview["skipped"] == 1  # google.com excluded by never_submit

    applied = harvest_hidden_links_from_existing(db, dry_run=False)
    for key in (
        "parents_scanned",
        "parents_with_html",
        "parents_with_links",
        "urls_found",
        "created",
        "existing",
        "social_pivot",
        "sensitive_blocked",
        "skipped",
    ):
        assert applied[key] == preview[key], f"mismatch on {key}: {applied[key]} vs {preview[key]}"

    assert db.execute(select(Target).where(Target.host == "new-mirror-one.xyz")).scalar_one().first_source == "pivot_hidden_link"
    assert db.execute(select(Target).where(Target.host == "jerukbet-fresh.com")).scalar_one().first_source == "pivot_redirect"
    assert db.execute(select(Target).where(Target.host == "should-not-harvest-slot.xyz")).scalar_one_or_none() is None
    assert db.execute(select(Target).where(Target.host == "www.google.com")).scalar_one_or_none() is None

    # Idempotent: running again queues nothing new
    again = harvest_hidden_links_from_existing(db, dry_run=True)
    assert again["created"] == 0


def test_cli_harvest_hidden_links_dry_run_and_apply(tmp_path, evidence, monkeypatch, capsys):
    db_url = f"sqlite:///{tmp_path / 'harvest_cli.db'}"
    monkeypatch.setenv("RADAR_DATABASE_URL", db_url)
    get_settings.cache_clear()
    init_db(db_url)
    with get_session(db_url) as s:
        seed_all(s)
        valid_target(
            s,
            "https://hidden-parent-cli.co.id/",
            page(
                LEGIT
                + '<div style="display:none"><a href="https://harvested-cli-slot.xyz/daftar">Slot Gacor Maxwin</a></div>'
            ),
        )

    cli_main(["harvest-hidden-links", "--dry-run"])
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "New targets to queue: 1" in out
    with get_session(db_url) as s:
        assert s.execute(select(Target).where(Target.host == "harvested-cli-slot.xyz")).scalar_one_or_none() is None

    cli_main(["harvest-hidden-links", "--limit", "10"])
    out = capsys.readouterr().out
    assert "APPLIED" in out and "New targets queued: 1" in out
    with get_session(db_url) as s:
        t = s.execute(select(Target).where(Target.host == "harvested-cli-slot.xyz")).scalar_one()
        assert t.first_source == "pivot_hidden_link"
