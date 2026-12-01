"""The keyword rules may approve a page on their own, never reject one something points at.

A page a collector labelled (gambling dork, urlscan query, CT token...) or that fired any keyword
rule is only auto-rejected after the free first pass saw it and called it benign. Cloaked pages
go to a person. `radar recheck-rejected` gives pages rejected under the old rules that AI look.
"""

from __future__ import annotations

from decimal import Decimal

import pytest
from sqlalchemy import select

from radar.cli import main as cli_main
from radar.config import get_settings
from radar.core.intake import ingest_sighting
from radar.db.models import Classification, Fetch, Job, Review, Signal, Target
from radar.db.seed import seed_all
from radar.db.session import get_session, init_db
from radar.verify.browser import detect_cloaking, parse_html_evidence
from radar.verify.classifier import (
    ClassifierVerdict,
    FirstPassUnavailable,
    ProviderResponse,
    needs_first_pass_llm,
    run_classification,
)
from radar.verify.decision import apply_decision_table
from radar.verify.pipeline import classify_target
from radar.verify.recheck import RECHECK_MAX_ATTEMPTS, RECHECK_PRIORITY, recheck_rejected_targets
from radar.verify.rules import evaluate_rules

CAFE = "<p>" + "Meraki Cafeteria menyajikan kopi, roti dan menu sarapan setiap hari. " * 8 + "</p>"
ONE_TERM = CAFE + "<p>Promo slot gacor hari ini</p>"


class FakeProvider:
    def __init__(self, verdict: ClassifierVerdict | None, *, error: str | None = None):
        self.verdict, self.error, self.calls = verdict, error, []

    async def classify(self, user_prompt, screenshot_path, *, model, thinking_level):
        self.calls.append(model)
        return ProviderResponse(
            verdict=self.verdict,
            model=model,
            thinking_level=thinking_level,
            finish_reason="STOP" if self.verdict else None,
            error=self.error,
        )


def verdict(category: str, confidence: float, *, in_scope: bool | None = None) -> ClassifierVerdict:
    return ClassifierVerdict(
        category=category,
        in_scope=category in ("gambling", "compromised_site") if in_scope is None else in_scope,
        targets_indonesia=True,
        confidence=confidence,
        summary="test",
    )


def target(db, url: str, html: str | None, *, hint: str | None = "gambling", source: str = "urlscan") -> Target:
    t = db.get(Target, ingest_sighting(db, url, collector=source, enqueue=False, category_hint=hint).target_id)
    if html is not None:
        parsed = parse_html_evidence(html, url, status_code=200)
        db.add(
            Fetch(
                target_id=t.id, profile="mobile_direct", http_status=200, final_url=url,
                title=parsed.title, text_excerpt=parsed.text_excerpt,
            )
        )
    db.flush()
    return t


def fetch_of(db, t: Target) -> Fetch:
    return db.execute(select(Fetch).where(Fetch.target_id == t.id)).scalars().first()


def add_clf(db, t: Target, category: str, confidence: float) -> Classification:
    clf = Classification(
        target_id=t.id,
        fetch_id=fetch_of(db, t).id,
        classifier="deepseek/deepseek-v4.1-flash:free",
        pass_type="first_pass",
        category=category,
        in_scope=category in ("gambling", "compromised_site"),
        confidence=Decimal(str(confidence)),
    )
    db.add(clf)
    db.flush()
    return clf


# --- decision table -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,html",
    [
        ("one-term", ONE_TERM),  # one strong term: 3 points, below the uncertain band
        ("banners", "<a href='/daftar'><img src='/b1.jpg'></a><a href='/login'><img src='/b2.jpg'></a><p>Daftar Login</p>"),
        # hacked campus journal: academic words take 5 points off
        ("journal", "<p>Jurnal Ilmiah Universitas Contoh, ISSN 1234-5678. Abstrak: penelitian pendidikan.</p>"
         "<p>Slot gacor maxwin, RTP live pragmatic play, bonus new member, min depo 10k.</p>"),
    ],
)
def test_low_score_gambling_lead_is_never_rejected_without_the_ai(db_session, name, html):
    t = target(db_session, f"https://lead-{name}-contoh.com/", html)
    rules = evaluate_rules(db_session, t, fetch_of(db_session, t))
    assert rules.band == "weak"
    assert needs_first_pass_llm(t, rules)  # the free first pass looks at it now

    # If the AI couldn't run (budget cap, provider off), a person decides instead of the score
    apply_decision_table(db_session, t, rules, latest_clf=None, fetch=fetch_of(db_session, t))
    assert t.verification_status == "needs_manual" and t.manual_checks == ["LOW_CONFIDENCE"]


def test_page_nothing_points_at_is_still_rejected_without_the_ai(db_session):
    t = target(db_session, "https://resep-contoh.com/", CAFE, hint=None, source="manual")
    rules = evaluate_rules(db_session, t, fetch_of(db_session, t))
    assert not needs_first_pass_llm(t, rules)
    apply_decision_table(db_session, t, rules, latest_clf=None, fetch=fetch_of(db_session, t))
    assert t.verification_status == "auto_rejected"


@pytest.mark.parametrize(
    "category,confidence,expected",
    [
        ("gambling", 0.95, "auto_valid"),
        ("gambling", 0.86, "needs_manual"),  # below the 0.90 bar for weak keyword scores
        ("benign_other", 0.90, "auto_rejected"),  # the AI saw it and called it benign
        ("benign_other", 0.60, "awaiting_second_look"),  # unsure: pooled for a person, as before
    ],
)
def test_low_score_page_follows_the_ai_verdict(db_session, category, confidence, expected):
    t = target(db_session, f"https://verdict-{category}-{int(confidence * 100)}-contoh.com/", ONE_TERM)
    rules = evaluate_rules(db_session, t, fetch_of(db_session, t))
    clf = add_clf(db_session, t, category, confidence)
    apply_decision_table(db_session, t, rules, latest_clf=clf, fetch=fetch_of(db_session, t))
    assert t.verification_status == expected


@pytest.mark.parametrize("confidence", [0.95, 0.55])
def test_cloaked_page_goes_to_a_person_even_when_the_ai_calls_it_benign(db_session, confidence):
    # urlscan's scan saw a gambling title; our visit got the cafe page
    t = target(db_session, f"https://merakicafe-{int(confidence * 100)}-contoh.com/about.html", CAFE)
    f = fetch_of(db_session, t)
    t.cloaking_detected, t.judge_visible = detect_cloaking([f], snippet_text="SLOT GACOR MAXWIN Hari Ini")
    assert t.cloaking_detected
    rules = evaluate_rules(db_session, t, f)
    clf = add_clf(db_session, t, "benign_other", confidence)
    apply_decision_table(db_session, t, rules, latest_clf=clf, fetch=f)
    assert t.verification_status == "needs_manual" and t.manual_checks == ["CLOAKING"]
    assert t.second_look_status != "pooled"  # a stronger model would see the same clean page


# --- recheck of old rejections ------------------------------------------------------------------


def rejected(db, url: str, html: str | None = ONE_TERM, *, status: str = "auto_rejected", **fields) -> Target:
    t = target(db, url, html)
    t.verification_status = status
    t.category = fields.pop("category", "benign_other")
    for key, value in fields.items():
        setattr(t, key, value)
    db.flush()
    return t


def test_recheck_picks_keyword_only_and_cloaked_rejections(db_session):
    db = db_session
    keyword_only = rejected(db, "https://keyword-only-contoh.com/")
    cloaked = rejected(db, "https://cloaked-contoh.com/", CAFE, cloaking_detected=True)
    add_clf(db, cloaked, "benign_other", 0.9)
    ai_benign = rejected(db, "https://ai-benign-contoh.com/", CAFE)
    add_clf(db, ai_benign, "benign_other", 0.95)
    lender = rejected(db, "https://kredit-contoh.co.id/", CAFE, category="illegal_lending")
    db.add(Signal(target_id=lender.id, code="L6", category="illegal_lending", weight=Decimal("-6")))
    no_page = rejected(db, "https://no-page-contoh.com/", None)
    reviewer = rejected(db, "https://reviewer-contoh.com/", status="manual_rejected")
    db.flush()

    preview = recheck_rejected_targets(db, dry_run=True)
    actions = {r["id"]: r["action"] for r in preview["rows"]}
    assert actions == {
        keyword_only.id: "recheck",
        cloaked.id: "recheck",
        ai_benign.id: "skip",
        lender.id: "skip",
        no_page.id: "skip",
    }
    assert reviewer.id not in actions
    assert db.execute(select(Job)).scalars().all() == [] and not db.new

    recheck_rejected_targets(db)
    jobs = db.execute(select(Job).where(Job.type == "classify")).scalars().all()
    assert sorted(j.payload["target_id"] for j in jobs) == sorted([keyword_only.id, cloaked.id])
    assert all(
        j.payload["recheck"] is True and j.priority == RECHECK_PRIORITY and j.max_attempts == RECHECK_MAX_ATTEMPTS
        for j in jobs
    )
    audit = db.execute(select(Review).where(Review.action == "recheck_rejected")).scalars().all()
    assert len(audit) == 2


@pytest.mark.asyncio
async def test_recheck_job_approves_a_page_the_ai_confirms(db_session):
    t = rejected(db_session, "https://approve-me-contoh.com/")
    sure = FakeProvider(verdict("gambling", 0.95))
    # A normal classify job leaves settled targets alone
    await classify_target(db_session, t, fetch_of(db_session, t).id, llm_provider=sure)
    assert t.verification_status == "auto_rejected" and sure.calls == []
    await classify_target(db_session, t, fetch_of(db_session, t).id, llm_provider=sure, recheck=True)
    assert t.verification_status == "auto_valid" and t.category == "gambling"


@pytest.mark.asyncio
async def test_recheck_job_retries_later_when_deepseek_has_no_answer(db_session):
    t = rejected(db_session, "https://deepseek-down-contoh.com/")
    with pytest.raises(FirstPassUnavailable):
        await classify_target(
            db_session, t, fetch_of(db_session, t).id,
            llm_provider=FakeProvider(None, error="429 rate limited"), recheck=True,
        )
    assert t.verification_status == "auto_rejected"  # unchanged until the AI answers


@pytest.mark.asyncio
async def test_rechecks_never_spend_the_gemini_budget(db_session, monkeypatch):
    t = rejected(db_session, "https://free-only-contoh.com/")
    f = fetch_of(db_session, t)
    rules = evaluate_rules(db_session, t, f, persist=False)
    gemini = FakeProvider(verdict("gambling", 0.95))
    clf = await run_classification(
        db_session, t, f, rules, provider=FakeProvider(None, error="500"), fallback_provider=gemini,
        allow_paid=False,
    )
    assert clf.category is None and gemini.calls == []  # no paid fallback

    monkeypatch.setenv("RADAR_FIRST_PASS_PROVIDER", "gemini")  # only a paid first pass configured
    get_settings.cache_clear()
    try:
        with pytest.raises(FirstPassUnavailable):
            await run_classification(db_session, t, f, rules, allow_paid=False)
    finally:
        get_settings.cache_clear()


def test_cli_recheck_dry_run_lists_without_queueing(tmp_path, monkeypatch, capsys):
    db_url = f"sqlite:///{tmp_path / 'recheck.db'}"
    monkeypatch.setenv("RADAR_DATABASE_URL", db_url)
    monkeypatch.setenv("RADAR_EVIDENCE_DIR", str(tmp_path / "evidence"))
    get_settings.cache_clear()
    try:
        init_db(db_url)
        with get_session(db_url) as s:
            seed_all(s)
            rejected(s, "https://cli-recheck-contoh.com/")

        cli_main(["recheck-rejected", "--dry-run"])
        out = capsys.readouterr().out
        assert "DRY RUN, nothing queued" in out and "Would recheck: 1" in out
        with get_session(db_url) as s:
            assert s.execute(select(Job)).scalars().all() == []

        cli_main(["recheck-rejected"])
        assert "Queued for recheck: 1" in capsys.readouterr().out
        with get_session(db_url) as s:
            assert len(s.execute(select(Job).where(Job.type == "classify")).scalars().all()) == 1
    finally:
        get_settings.cache_clear()
