"""Second-look pool gating (§6.5.1), decision table (§6.6), manual checks (§7), and waves (§9)."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.budget import (
    BudgetExceededError,
    check_budget_available,
    estimate_second_look_cost_usd,
)
from radar.db.jobs import enqueue_job
from radar.db.models import Classification, Fetch, ManualCheckType, Review, Target, utcnow
from radar.verify.rules import RuleEvalResult
from radar.verify.visibility import VisibilityVerdict, assess_target_visibility

OUT_OF_SCOPE_CATEGORIES = {"other_illegal"}
ADULT_PIRACY_CATEGORIES = {"adult", "piracy"}
BENIGN_CATEGORIES = {"benign_news", "benign_education", "benign_official", "benign_other"}
FRAUD_CATEGORIES = {"phishing", "investment_fraud", "scam_other"}
ILLEGAL_IN_SCOPE = {
    "gambling",
    "illegal_lending",
    "phishing",
    "investment_fraud",
    "scam_other",
    "compromised_site",
    "adult",
    "piracy",
}

RECHECK_DELAYS_HOURS = (1, 6, 24, 72)

# Row 14c: a weak keyword score plus a confident AI verdict is enough to approve judol. The bar is
# higher than row 10's 0.85 because the keyword rules found little to back the AI up.
WEAK_BAND_AUTO_VALID_CONFIDENCE = 0.90

VALID_STATUSES = ("auto_valid", "manual_valid")
HOLD_STATUSES = ("on_hold", "dead", "auto_rejected", "manual_rejected")
PAGES_DEV_WAVE = 6
# Categories whose illegal content can be hidden SEO spam. A phishing or pinjol page that also
# carries hidden gambling links still shows its own illegal content, so it stays in bulk.
HIDDEN_CHECK_CATEGORIES = ("gambling", "compromised_site")

# Notes the previous release drafted for every page that merely looked SEO-related. Most of those
# pages show gambling openly, so these drafts may be replaced or cleared when a wave is rechecked.
_OLD_AUTO_NOTES = frozenset(
    {
        "Halaman memuat tautan/elemen HTML judol tersembunyi (display:none/off-screen); cek Inspect Element / View Source.",
        "SEO poisoning: kata kunci judol ada di path/title/meta HTML walau tampilan tampak normal; cek View Source HTML.",
        "Halaman AMP/doorway SEO spam yang mengarahkan ke situs judol; periksa link tujuan atau tag amphtml di source HTML.",
        "Situs tersusup (SEO poisoning/parasite SEO) dengan konten/link judol di path atau HTML; cek isi halaman & source HTML.",
        "Halaman memakai cloaking (konten ilegal muncul lewat pencarian Google/mobile); cek lewat Google atau source HTML.",
        "Konten ilegal disamarkan/tersembunyi pada halaman; cek elemen HTML, link keluar, atau source halaman.",
    }
)
_CLOAKING_NOTE = (
    "Halaman memakai cloaking (konten ilegal muncul lewat pencarian Google/mobile); cek lewat Google atau source HTML."
)
_HUB_NOTE = "Halaman hub/pengalih yang mengarah ke situs ilegal; cek link keluar atau tujuan redirect-nya."
_HIDDEN_NOTE_PREFIXES = ("Konten judol disembunyikan di kode HTML", "Kata kunci judol hanya ada di tag")
# An existing note that already sends the judge to the page source is good enough to keep
_NOTE_POINTS_TO_SOURCE_RE = re.compile(
    r"view.?source|source|sumber|inspect|ctrl\s*\+?\s*u|html|tersembunyi|elemen", re.IGNORECASE
)
_METHOD_LABELS = (
    ("display:none", "display:none"),
    ("visibility:hidden", "visibility:hidden"),
    ("off-screen", "di luar layar"),
    ("font-size:0", "font-size 0"),
    ("zero-size", "ukuran 0"),
    ("noscript", "noscript"),
    ("clip", "clip"),
    ("scale(0)", "scale 0"),
    ("transparent", "teks transparan"),
    ("sr-only", "sr-only"),
    ("screen-reader", "screen-reader-text"),
)


def has_illegal_lead(target: Target, rule_result: RuleEvalResult) -> bool:
    """Something points at the page: a collector found it under an in-scope label (a gambling
    dork, urlscan query, CT token, pivot) or at least one keyword rule fired.

    Such a page is never rejected on its keyword score alone: a cloaked page, a page made of
    images, or one using words our keyword list lacks all score low. The AI looks first.
    """
    return target.category in ILLEGAL_IN_SCOPE or any(s.weight > 0 for s in rule_result.signals)


def evaluate_second_look_pool_triggers(
    target: Target,
    rule_result: RuleEvalResult,
    first_pass: Classification,
) -> list[str]:
    """
    Determine whether a target should enter the approval-gated second-look pool (§6.5.1).
    Returns a list of reason codes (`SL_LOW_CONF`, `SL_RULES_CONFLICT`, `SL_FRAUD_REVIEW`)
    or `[]` if it must NOT be pooled.
    """
    # Exclusions: never pool cases where a stronger model cannot help (§6.5.1)
    if target.do_not_fetch:
        return []
    if first_pass.block_reason or (
        first_pass.finish_reason
        and any(b in first_pass.finish_reason.upper() for b in ("SAFETY", "PROHIBITED"))
    ):
        return []
    if first_pass.category in ("error_or_challenge", "parked"):
        return []
    # A failed call (provider error, unparseable JSON) is not a hard case: per §6.5 it goes to a
    # person as LOW_CONFIDENCE instead of costing a paid second look.
    if first_pass.category is None:
        return []
    if rule_result.band == "stopped":
        return []
    # Cloaked: a stronger model would see the same clean page; a person checks it (row 14b)
    if target.cloaking_detected:
        return []
    # Pure OJK / Bappebti license lookups need portal check, not a second LLM
    if first_pass.category == "illegal_lending" and rule_result.top_category == "illegal_lending":
        return []

    reasons: list[str] = []
    conf = float(first_pass.confidence) if first_pass.confidence is not None else 0.0
    cat = first_pass.category

    if cat is None or conf < 0.70:
        reasons.append("SL_LOW_CONF")

    # Rules conflict: strong rules band says illegal, classifier says benign or low-conf or disagrees
    if rule_result.band == "strong" and (
        cat in BENIGN_CATEGORIES or first_pass.in_scope is False
    ):
        reasons.append("SL_RULES_CONFLICT")

    # Fraud review: fraud category with conf < 0.85, or impersonated brand without all strong F signals
    fired_codes = {s.code for s in rule_result.signals}
    strong_phish_combo = {"F1", "F2"}.issubset(fired_codes) and bool({"F4", "F6"} & fired_codes)
    if cat in FRAUD_CATEGORIES and conf < 0.85:
        reasons.append("SL_FRAUD_REVIEW")
    elif first_pass.impersonated_brand and not strong_phish_combo:
        if "SL_FRAUD_REVIEW" not in reasons:
            reasons.append("SL_FRAUD_REVIEW")

    return reasons


def pool_for_second_look(
    session: Session,
    target: Target,
    reasons: list[str],
) -> Target:
    """Park target in `awaiting_second_look` without spending any Hydrogen budget (§6.5.1)."""
    target.verification_status = "awaiting_second_look"
    target.second_look_status = "pooled"
    target.second_look_reasons = reasons
    target.second_look_est_cost_usd = estimate_second_look_cost_usd("standard")
    target.second_look_pooled_at = utcnow()
    session.flush()
    return target


def approve_second_look(
    session: Session,
    target: Target,
    *,
    reviewer: str,
    mode: str = "standard",
) -> Target:
    """Human approval on the Pool page; enforces the $3 (Rp 54,000) second-look cap (§6.5.1, §13)."""
    if target.second_look_status != "pooled":
        raise ValueError(f"Target {target.id} is not in pooled state ({target.second_look_status})")
    est = estimate_second_look_cost_usd(mode)
    allowed, reason = check_budget_available(session, "gemini_second", est)
    if not allowed:
        raise BudgetExceededError(reason)

    now = utcnow()
    target.second_look_status = "approved"
    target.second_look_mode = mode
    target.second_look_est_cost_usd = est
    target.second_look_decided_by = reviewer
    target.second_look_decided_at = now

    session.add(
        Review(
            target_id=target.id,
            reviewer=reviewer,
            action="second_look_approve",
            decision=mode,
            notes=f"Approved second look ({mode}, est ${est:.4f})",
        )
    )
    enqueue_job(
        session,
        "second_look",
        {"target_id": target.id, "mode": mode},
        priority=85 if mode == "standard" else 40,
        dedupe_key=("target_id", target.id),
    )
    session.flush()
    return target


def decline_second_look(
    session: Session,
    target: Target,
    *,
    reviewer: str,
    rule_result: RuleEvalResult | None = None,
    first_pass: Classification | None = None,
    fetch: Fetch | None = None,
    notes: str = "",
) -> Target:
    """Decline paid second look and route through decision table on first-pass verdict (§6.5.1)."""
    now = utcnow()
    target.second_look_status = "declined"
    target.second_look_decided_by = reviewer
    target.second_look_decided_at = now

    session.add(
        Review(
            target_id=target.id,
            reviewer=reviewer,
            action="second_look_decline",
            decision="declined",
            notes=notes or "Declined paid second look; routed to manual queue",
        )
    )

    if rule_result is not None:
        apply_decision_table(
            session,
            target,
            rule_result,
            latest_clf=first_pass,
            fetch=fetch,
            allow_pooling=False,
        )
    else:
        checks = ["CONFLICT"] if "SL_RULES_CONFLICT" in (target.second_look_reasons or []) else ["LOW_CONFIDENCE"]
        if first_pass and first_pass.suggested_checks:
            for c in first_pass.suggested_checks:
                if c not in checks:
                    checks.append(c)
        target.verification_status = "needs_manual"
        target.manual_checks = checks
        target.manual_instructions = render_manual_instructions(session, target, checks, fetch=fetch)
        target.manual_priority = compute_manual_priority(session, target, checks)

    session.flush()
    return target


def record_manual_decision(
    session: Session,
    target: Target,
    *,
    reviewer: str,
    decision: str,  # valid | reject | hold
    notes: str = "",
    judge_visible: bool | None = None,
    submission_note: str | None = None,
    category: str | None = None,
    checks_done: list[str] | None = None,
    evidence_uri: str | None = None,
) -> Target:
    """Record a human reviewer's final verdict (works from Review Queue or directly from Pool)."""
    now = utcnow()
    was_pooled = target.second_look_status == "pooled"
    if was_pooled:
        target.second_look_status = "skipped"
        target.second_look_decided_by = reviewer
        target.second_look_decided_at = now

    status_map = {
        "valid": "manual_valid",
        "reject": "manual_rejected",
        "hold": "on_hold",
    }
    if decision not in status_map:
        raise ValueError(f"Invalid decision: {decision}")

    target.verification_status = status_map[decision]
    target.review_decision = decision
    target.reviewed_by = reviewer
    target.reviewed_at = now
    if notes:
        target.review_notes = notes
    if judge_visible is not None:
        target.judge_visible = judge_visible
        if judge_visible is True:
            # Reviewer explicitly confirmed direct visibility: clear automated cloaking flag
            target.cloaking_detected = False
    if submission_note is not None:
        target.submission_note = submission_note.strip()[:140] or None
    if category:
        target.category = category

    assign_dup_risk_and_wave(
        target,
        session=session,
        force_visible=(judge_visible is True),
    )

    session.add(
        Review(
            target_id=target.id,
            reviewer=reviewer,
            action="second_look_skip" if was_pooled else "decision",
            decision=decision,
            checks_done=checks_done or list(target.manual_checks or []),
            notes=notes,
            evidence_uri=evidence_uri,
        )
    )
    session.flush()

    # Manually confirmed targets should also trigger pivot extraction (redirect hops, hidden links,
    # and visible gambling CTA buttons) just like auto_valid targets.
    if decision == "valid" and target.id is not None:
        best_fetch = _best_fetch_for_pivots(session, target.id)
        if best_fetch is not None:
            from radar.collectors.pivots import extract_pivots_from_fetch

            extract_pivots_from_fetch(session, target, best_fetch)

    return target


def _best_fetch_for_pivots(session: Session, target_id: int) -> Fetch | None:
    rows = (
        session.execute(
            select(Fetch)
            .where(Fetch.target_id == target_id, Fetch.error.is_(None))
            .order_by(Fetch.id.desc())
        )
        .scalars()
        .all()
    )
    latest_by_profile: dict[str, Fetch] = {}
    for f in rows:
        latest_by_profile.setdefault(f.profile, f)
    for pref in ("mobile_direct", "desktop_direct", "mobile_google", "http_probe"):
        if pref in latest_by_profile:
            return latest_by_profile[pref]
    return rows[0] if rows else None


def render_manual_instructions(
    session: Session,
    target: Target,
    check_codes: list[str],
    *,
    fetch: Fetch | None = None,
    rule_result: RuleEvalResult | None = None,
    latest_clf: Classification | None = None,
    snippet_summary: str = "",
    profile_diff: str = "",
) -> str:
    """Generate target-specific manual verification steps from `manual_check_types` templates (§7.1)."""
    sig_str = (
        ", ".join(f"{s.code} ({s.evidence})" for s in rule_result.signals[:6])
        if rule_result and rule_result.signals
        else "none"
    )
    llm_str = (
        f"{latest_clf.category} (conf={latest_clf.confidence}): {latest_clf.summary}"
        if latest_clf
        else "not run"
    )
    ctx = {
        "submit_url": target.submit_url,
        "host": target.host,
        "registered_domain": target.registered_domain,
        "title": (fetch.title if fetch else "") or "N/A",
        "http_status": (fetch.http_status if fetch else None) or "N/A",
        "trustpositif_status": target.trustpositif_status,
        "ips": ", ".join(target.ips or []) or "none",
        "signals_summary": sig_str,
        "impersonated_brand": (
            (latest_clf.impersonated_brand if latest_clf else None)
            or (rule_result.impersonated_brand if rule_result else None)
            or "unknown"
        ),
        "domain_age_info": str(target.domain_created_at or "unknown"),
        "outbound_summary": ", ".join((fetch.outbound_domains or [])[:6]) if fetch else "none",
        "safety_reason": target.do_not_submit_reason or "sensitive pattern",
        "llm_category": target.llm_category or "unknown",
        "rule_band": target.rule_band,
        "rule_score": str(target.rule_score),
        "llm_summary": llm_str,
        "snippet_summary": snippet_summary or "N/A",
        "profile_diff": profile_diff or ("profiles diverged" if target.cloaking_detected else "N/A"),
    }

    blocks: list[str] = []
    for code in check_codes:
        mct = session.get(ManualCheckType, code)
        if mct is not None:
            try:
                rendered = mct.instructions_template.format_map(ctx).strip()
            except Exception:
                rendered = mct.instructions_template.strip()
            blocks.append(f"[{code} — {mct.title}]\n{rendered}")
        else:
            blocks.append(f"[{code}] Inspect {target.submit_url} manually.")
    return "\n\n".join(blocks)


def compute_manual_priority(session: Session, target: Target, check_codes: list[str]) -> int:
    """Expected value divided by estimated minutes (§7.1), scaled 1..100."""
    total_min = 0
    for code in check_codes:
        mct = session.get(ManualCheckType, code)
        total_min += mct.est_minutes if mct else 2
    denom = max(total_min, 1)
    base_value = 50.0 + min(float(target.rule_score or 0) * 4.0, 40.0)
    if target.dup_risk == "low":
        base_value += 15.0
    if target.target_type in ("platform_hosted", "compromised_path"):
        base_value += 10.0
    return max(1, min(100, int(round(base_value / denom))))


@dataclass
class WavePlan:
    """Where a target goes and why (§9). Computed without touching the target, so a dry run
    and the real run share one code path."""

    dup_risk: str
    wave: int | None
    priority: Decimal
    reason: str
    hidden_only: bool = False


def _dup_risk(target: Target) -> str:
    if target.first_source in (
        "ctstream",
        "crtsh",
        "pivot_direct",
        "pivot_cta",
        "pivot_hidden_link",
        "pivot_redirect",
        "hub_expand",
    ):
        return "low"
    if target.target_type in ("platform_hosted", "compromised_path", "subdomain"):
        return "low"
    if target.source_count >= 3 or target.first_source in ("urlscan", "openphish", "urlhaus"):
        return "high"
    return "medium"


def _single_entry_reason(target: Target) -> str | None:
    """Wave 3 reasons from DESIGN.md §9 that don't depend on the page HTML."""
    if target.cloaking_detected:
        return "cloaking detected"
    if target.judge_visible is False:
        return "not visible to the judge on a direct visit"
    if target.target_type in ("hub_page", "redirector"):
        return target.target_type
    return None


def is_pages_dev_target(target: Target) -> bool:
    """True when the target is hosted on Cloudflare Pages (`*.pages.dev`)."""
    host = (target.host or "").lower().rstrip(".")
    return (
        target.hosting_platform == "pages.dev"
        or host == "pages.dev"
        or host.endswith(".pages.dev")
    )


def _visibility_matters(target: Target) -> bool:
    """True when the hidden-content check can change this target's wave."""
    return (
        target.verification_status in VALID_STATUSES
        and not target.do_not_submit
        and target.trustpositif_status != "listed"
        and not is_pages_dev_target(target)
        and target.category in HIDDEN_CHECK_CATEGORIES
        and _single_entry_reason(target) is None
    )


def plan_wave(
    target: Target,
    visibility: VisibilityVerdict | None = None,
    *,
    force_visible: bool = False,
) -> WavePlan:
    """Compute `dup_risk`, `priority` and submission `wave` per DESIGN.md §9.

    - Wave 1 / 2: Core bulk waves (high / low-or-medium duplicate risk).
    - Wave 3: Single entries with a 140-char note (cloaked, hubs, redirectors, hidden-only HTML).
    - Wave 4: Adult & Piracy (separate opt-in tab).
    - Wave 5: Hold (rejected, dead, on_hold, do_not_submit, TrustPositif listed; never exported).
    - Wave 6: Cloudflare Pages (`*.pages.dev`), isolated so ephemeral deployments can be
      preflight-checked and submitted separately from core waves.

    When `force_visible=True` (human reviewer explicitly marked `judge_visible=True`), single-entry
    Wave 3 heuristics are bypassed so non-`pages.dev` targets move to bulk Wave 1/2.
    """
    dup_risk = _dup_risk(target)
    if target.do_not_submit or target.verification_status in HOLD_STATUSES:
        return WavePlan(dup_risk, 5, Decimal("0"), "hold")
    if target.verification_status not in VALID_STATUSES:
        return WavePlan(dup_risk, target.wave, target.priority, "not verified yet")
    if target.trustpositif_status == "listed":
        return WavePlan(dup_risk, 5, Decimal("20"), "hold: already on TrustPositif")
    if is_pages_dev_target(target):
        return WavePlan(dup_risk, PAGES_DEV_WAVE, Decimal("75"), "pages.dev wave")
    if target.category in ADULT_PIRACY_CATEGORIES:
        return WavePlan(dup_risk, 4, Decimal("60"), "adult/piracy wave")
    if not force_visible:
        single = _single_entry_reason(target)
        if single:
            return WavePlan(dup_risk, 3, Decimal("70"), single)
        if visibility is not None and visibility.hidden_only and target.category in HIDDEN_CHECK_CATEGORIES:
            return WavePlan(dup_risk, 3, Decimal("70"), f"hidden-only: {visibility.reason}", True)
    if dup_risk == "high":
        return WavePlan(dup_risk, 1, Decimal("95"), "high duplicate risk")
    return WavePlan(dup_risk, 2, Decimal("85"), f"{dup_risk} duplicate risk")


def _method_label(methods: list[str]) -> str:
    for method in methods:
        for needle, label in _METHOD_LABELS:
            if needle in method:
                return label
    return "elemen tersembunyi"


def draft_hidden_content_note(visibility: VisibilityVerdict) -> str:
    """A <=140-char Indonesian note telling the judge where the hidden content is."""
    hidden = bool(visibility.hidden_terms or visibility.hidden_link_hosts)
    term = (visibility.hidden_terms or visibility.hidden_link_hosts or visibility.head_terms or ["slot"])[0]
    term = term[:24]
    if not hidden and visibility.head_terms:
        note = (
            "Kata kunci judol hanya ada di tag title/meta HTML, tidak tampak di halaman. "
            f'Buka view-source (Ctrl+U), cari "{term}".'
        )
    else:
        note = (
            f"Konten judol disembunyikan di kode HTML ({_method_label(visibility.hidden_methods)}), "
            f'tidak tampak di layar. Buka view-source (Ctrl+U), cari "{term}".'
        )
    return note[:140]


def _is_auto_note(note: str | None) -> bool:
    return bool(note) and (
        note in _OLD_AUTO_NOTES or note == _HUB_NOTE or note.startswith(_HIDDEN_NOTE_PREFIXES)
    )


def _llm_notes(session: Session | None, target: Target) -> list[str]:
    """Notes the classifier wrote for this target, oldest first (`run_classification` copies the
    first one onto the target)."""
    if session is None or target.id is None:
        return []
    return list(
        session.execute(
            select(Classification.submission_note)
            .where(
                Classification.target_id == target.id,
                Classification.submission_note.is_not(None),
            )
            .order_by(Classification.id.asc())
        ).scalars()
    )


def plan_submission_note(
    target: Target,
    plan: WavePlan,
    visibility: VisibilityVerdict | None,
    llm_notes: list[str],
) -> str | None:
    """The note a target should carry after (re)assigning its wave.

    - Hidden-only Wave 3 pages get a note pointing to the page source, unless they already have
      one written by a reviewer, or a classifier note that already points to the source.
    - Other Wave 3 singles (cloaked pages, hubs, redirectors) get a generic note if they have none.
    - Automatic notes left on pages that are no longer Wave 3 singles are removed (the
      classifier's own note comes back if it wrote one).
    - Reviewer-written notes are never changed.
    """
    note = target.submission_note
    if target.verification_status not in VALID_STATUSES:
        return note
    if plan.hidden_only and visibility is not None:
        machine_written = not note or _is_auto_note(note) or note in llm_notes
        if machine_written and not (note in llm_notes and _NOTE_POINTS_TO_SOURCE_RE.search(note)):
            return draft_hidden_content_note(visibility)
        return note
    if plan.wave == 3 or (
        plan.wave == PAGES_DEV_WAVE
        and (target.cloaking_detected or target.judge_visible is False)
    ):
        if note:
            return note
        if target.target_type in ("hub_page", "redirector") and not target.cloaking_detected:
            return _HUB_NOTE
        return _CLOAKING_NOTE
    if _is_auto_note(note):
        return llm_notes[0][:140] if llm_notes else None
    return note


def assign_dup_risk_and_wave(
    target: Target,
    *,
    session: Session | None = None,
    visibility: VisibilityVerdict | None = None,
    force_visible: bool = False,
) -> WavePlan:
    """Assign `dup_risk`, `priority`, `wave` and the submission note per DESIGN.md §9.

    With a session, valid targets get the hidden-content check (`radar.verify.visibility`) so a
    page whose illegal content is only in hidden HTML goes to Wave 3 with a note, unless
    `force_visible=True` (explicit reviewer override).
    """
    if (
        not force_visible
        and visibility is None
        and session is not None
        and target.id is not None
        and _visibility_matters(target)
    ):
        visibility = assess_target_visibility(session, target)
    plan = plan_wave(target, visibility, force_visible=force_visible)
    target.dup_risk = plan.dup_risk
    target.wave = plan.wave
    target.priority = plan.priority
    llm_notes = _llm_notes(session, target) if target.verification_status in VALID_STATUSES else []
    target.submission_note = plan_submission_note(target, plan, visibility, llm_notes)
    return plan


def _note_action(before: str | None, after: str | None) -> str:
    if before == after:
        return "keep"
    if not after:
        return "clear"
    if not before:
        return "draft"
    return "replace"


def reclassify_existing_waves(session: Session, *, dry_run: bool = False) -> dict[str, Any]:
    """Recheck the wave of every valid, unsubmitted target with the hidden-content check.

    - Pages whose illegal content is only in hidden HTML move to Wave 3 with a note.
    - Pages that are in Wave 3 only because of the previous, over-broad SEO rule move back to
      their bulk wave, and that rule's automatic note is removed.
    - Pages the check can't decide stay where they are and are listed for a person to look at.

    The dry run computes exactly what the real run would do and changes nothing. The real run
    records each change as a `wave_reclassify` review on the target.
    """
    targets = (
        session.execute(
            select(Target)
            .where(
                Target.verification_status.in_(VALID_STATUSES),
                Target.do_not_submit.is_(False),
                Target.submission_status != "submitted",
            )
            .order_by(Target.id)
        )
        .scalars()
        .all()
    )

    counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for t in targets:
        check_applies = _visibility_matters(t)
        visibility = (
            assess_target_visibility(session, t)
            if check_applies
            else VisibilityVerdict(status="not_checked", reason="wave doesn't depend on the page check")
        )
        plan = plan_wave(t, visibility)
        new_note = plan_submission_note(t, plan, visibility, _llm_notes(session, t))
        old_wave, old_note = t.wave, t.submission_note

        if plan.wave == old_wave:
            change = "none"
        elif plan.wave == 3:
            change = "to_wave3"
        elif old_wave == 3:
            change = "out_of_wave3"
        else:
            change = "wave_change"
        note_action = _note_action(old_note, new_note)
        counts[change] += 1
        counts[f"visibility:{visibility.status}"] += 1
        if note_action != "keep":
            counts[f"note:{note_action}"] += 1

        rows.append(
            {
                "id": t.id,
                "url": t.submit_url,
                "category": t.category or "",
                "target_type": t.target_type,
                "wave_before": old_wave,
                "wave_after": plan.wave,
                "change": change,
                "wave_reason": plan.reason,
                "visibility": visibility.status,
                "visibility_reason": visibility.reason,
                # False when the wave doesn't depend on the page check (hold, adult/piracy, cloaked...)
                "check_applies": check_applies,
                "visible_terms": ", ".join(visibility.visible_terms[:6]),
                "hidden_terms": ", ".join(visibility.hidden_terms[:6]),
                "title_meta_terms": ", ".join(visibility.head_terms[:6]),
                "hidden_via": ", ".join(visibility.hidden_methods[:4]),
                "redirects_to": ", ".join((visibility.landed_on + visibility.redirects_to)[:3]),
                "profiles": ", ".join(visibility.profiles),
                "note_action": note_action,
                "note_after": new_note or "",
            }
        )

        if dry_run:
            continue
        t.dup_risk, t.wave, t.priority, t.submission_note = (
            plan.dup_risk,
            plan.wave,
            plan.priority,
            new_note,
        )
        if change != "none" or note_action != "keep":
            session.add(
                Review(
                    target_id=t.id,
                    reviewer="reclassify-waves",
                    action="wave_reclassify",
                    decision=f"W{old_wave or '-'}->W{plan.wave or '-'}",
                    notes=f"{plan.reason}; {visibility.describe()}; note {note_action}",
                )
            )

    if not dry_run:
        session.flush()
    return {"dry_run": dry_run, "scanned": len(targets), "counts": dict(counts), "rows": rows}


def apply_decision_table(
    session: Session,
    target: Target,
    rule_result: RuleEvalResult,
    *,
    latest_clf: Classification | None = None,
    prior_clf: Classification | None = None,
    fetch: Fetch | None = None,
    allow_pooling: bool = True,
    snippet_summary: str = "",
    profile_diff: str = "",
) -> Target:
    """
    Apply DESIGN.md §6.5.1 (pooling) and §6.6 (decision table) to set `verification_status`,
    `manual_checks`, `manual_instructions`, `manual_priority`, and `wave`.
    """
    def _assign_wave() -> None:
        assign_dup_risk_and_wave(target, session=session)

    def _send_manual(checks: list[str]) -> Target:
        uniq = list(dict.fromkeys(checks))
        target.verification_status = "needs_manual"
        target.manual_checks = uniq
        target.manual_instructions = render_manual_instructions(
            session,
            target,
            uniq,
            fetch=fetch,
            rule_result=rule_result,
            latest_clf=latest_clf,
            snippet_summary=snippet_summary,
            profile_diff=profile_diff,
        )
        target.manual_priority = compute_manual_priority(session, target, uniq)
        _assign_wave()
        session.flush()
        return target

    # 1. Safety gate tripped
    if target.do_not_fetch:
        target.verification_status = "on_hold"
        target.manual_checks = ["SENSITIVE_DO_NOT_OPEN"]
        target.manual_instructions = render_manual_instructions(
            session, target, ["SENSITIVE_DO_NOT_OPEN"], fetch=fetch
        )
        assign_dup_risk_and_wave(target)
        session.flush()
        return target

    # 2. Stopped by N5: challenge, parked, or error
    if rule_result.band == "stopped":
        if rule_result.stopped_reason == "challenge":
            target.liveness = "challenge"
            return _send_manual(["BOT_CHALLENGE"])
        if rule_result.stopped_reason == "parked":
            target.liveness = "parked"
            if target.recheck_count < len(RECHECK_DELAYS_HOURS):
                delay_h = RECHECK_DELAYS_HOURS[target.recheck_count]
                target.recheck_count += 1
                target.verification_status = "pending_recheck"
                enqueue_job(
                    session,
                    "verify",
                    {"target_id": target.id},
                    priority=20,
                    run_after=utcnow() + timedelta(hours=delay_h),
                )
            else:
                target.verification_status = "dead"
            assign_dup_risk_and_wave(target)
            session.flush()
            return target
        # Fetch error when DNS resolved -> possible geo/ISP block
        target.liveness = "error"
        if target.resolves:
            return _send_manual(["GEO_OR_ISP_BLOCK"])
        target.verification_status = "dead"
        assign_dup_risk_and_wave(target)
        session.flush()
        return target

    target.liveness = "live"
    target.last_live_at = utcnow()
    target.last_checked_at = utcnow()

    # 3. Prompt injection suspected -> force manual review (§6.5)
    if rule_result.prompt_injection_suspected:
        return _send_manual(["LOW_CONFIDENCE"])

    # 4. Strong judge-visible judol without classifier (§6.6 row 1)
    if (
        latest_clf is None
        and rule_result.band == "strong"
        and rule_result.top_category == "gambling"
        and target.judge_visible
        and not target.cloaking_detected
    ):
        target.category = "gambling"
        target.verification_status = "auto_valid"
        target.manual_checks = []
        _assign_wave()
        session.flush()
        return target

    # 5. If first pass just ran and pooling is allowed, check second-look pool triggers (§6.5.1)
    if latest_clf is not None and latest_clf.pass_type == "first_pass" and allow_pooling:
        pool_reasons = evaluate_second_look_pool_triggers(target, rule_result, latest_clf)
        if pool_reasons:
            return pool_for_second_look(session, target, pool_reasons)

    # 6. Classifier block/refusal/error -> LOW_CONFIDENCE (or on_hold if PROHIBITED_CONTENT)
    if latest_clf is not None and latest_clf.category is None:
        if target.verification_status == "on_hold" and target.do_not_submit:
            assign_dup_risk_and_wave(target)
            session.flush()
            return target
        return _send_manual(["LOW_CONFIDENCE"])

    # 7. Second-look vs first-pass disagreement or low confidence -> CONFLICT (§6.5.1 step 4)
    if latest_clf is not None and latest_clf.pass_type == "second_look":
        sl_conf = float(latest_clf.confidence or 0)
        if sl_conf < 0.70 or (
            prior_clf is not None and prior_clf.in_scope != latest_clf.in_scope
        ):
            return _send_manual(["CONFLICT"])

    # 8. Out-of-scope category -> on_hold + OUT_OF_SCOPE
    clf_cat = latest_clf.category if latest_clf else None
    clf_conf = float(latest_clf.confidence or 0) if latest_clf else 0.0
    clf_in_scope = bool(latest_clf.in_scope) if latest_clf else False

    if clf_cat in OUT_OF_SCOPE_CATEGORIES:
        target.category = clf_cat
        target.verification_status = "on_hold"
        target.manual_checks = ["OUT_OF_SCOPE"]
        target.manual_instructions = render_manual_instructions(
            session, target, ["OUT_OF_SCOPE"], fetch=fetch, latest_clf=latest_clf
        )
        assign_dup_risk_and_wave(target)
        session.flush()
        return target

    # 9. Compromised site rows (§6.6 rows 3-4)
    if rule_result.top_category == "compromised_site" or clf_cat == "compromised_site":
        target.category = "compromised_site"
        if target.cloaking_detected or target.judge_visible is False:
            return _send_manual(["CLOAKING"])
        if latest_clf is not None and clf_in_scope and clf_cat in ("compromised_site", "gambling") and clf_conf >= 0.80:
            target.verification_status = "auto_valid"
            target.manual_checks = []
            _assign_wave()
            session.flush()
            return target
        return _send_manual(["CONFLICT"])

    # 10. Gambling + classifier agrees >= 0.85 (§6.6 row 2)
    if (
        rule_result.top_category == "gambling"
        and rule_result.band in ("strong", "uncertain")
        and latest_clf is not None
        and clf_cat == "gambling"
        and clf_in_scope
        and clf_conf >= 0.85
    ):
        if target.cloaking_detected:
            return _send_manual(["CLOAKING"])
        target.category = "gambling"
        target.verification_status = "auto_valid"
        target.manual_checks = []
        _assign_wave()
        session.flush()
        return target

    # 11. Phishing with F1 + F2 + (F4 or F6) and classifier agrees (§6.6 row 5)
    fired_codes = {s.code for s in rule_result.signals}
    strong_phish = {"F1", "F2"}.issubset(fired_codes) and bool({"F4", "F6"} & fired_codes)
    if strong_phish and latest_clf is not None and clf_cat == "phishing" and clf_in_scope and clf_conf >= 0.80:
        target.category = "phishing"
        target.verification_status = "auto_valid"
        target.manual_checks = []
        _assign_wave()
        session.flush()
        return target

    # 12. Lending rows (§6.6 rows 6-7)
    if rule_result.top_category == "illegal_lending" or clf_cat == "illegal_lending":
        target.category = "illegal_lending"
        if rule_result.in_ojk_allowlist:
            target.verification_status = "auto_rejected"
            assign_dup_risk_and_wave(target)
            session.flush()
            return target
        if rule_result.band == "strong" and rule_result.in_satgas_pasti and (latest_clf is None or clf_in_scope):
            target.verification_status = "auto_valid"
            target.manual_checks = []
            assign_dup_risk_and_wave(target, session=session)
            session.flush()
            return target
        return _send_manual(["LICENSE_OJK_LENDING"])

    # 13. Investment fraud / scam / non-auto phishing -> manual check (§6.6 row 8)
    if clf_cat == "investment_fraud" or rule_result.top_category == "investment_fraud":
        target.category = "investment_fraud"
        return _send_manual(["LICENSE_INVESTMENT"])
    if clf_cat == "scam_other":
        target.category = "scam_other"
        return _send_manual(["SCAM_PATTERN"])
    if clf_cat == "phishing" or "F1" in fired_codes:
        target.category = "phishing"
        return _send_manual(["BRAND_IMPERSONATION"])

    # 13b. Adult & Piracy -> auto_valid when classifier confirms >= 0.85 (routed to Wave 4), else manual
    if clf_cat in ADULT_PIRACY_CATEGORIES or rule_result.top_category in ADULT_PIRACY_CATEGORIES:
        chosen_cat = clf_cat if clf_cat in ADULT_PIRACY_CATEGORIES else rule_result.top_category
        target.category = chosen_cat
        if (
            latest_clf is not None
            and clf_cat in ADULT_PIRACY_CATEGORIES
            and clf_in_scope
            and clf_conf >= 0.85
            and not target.cloaking_detected
        ):
            target.verification_status = "auto_valid"
            target.manual_checks = []
            assign_dup_risk_and_wave(target)
            session.flush()
            return target
        return _send_manual(["CLOAKING"] if target.cloaking_detected else ["AMBIGUOUS_CONTENT"])

    # 14. Strong band vs benign/low-conf -> CONFLICT (§6.6 row 9)
    if rule_result.band == "strong" and (
        latest_clf is None or clf_cat in BENIGN_CATEGORIES or clf_conf < 0.70
    ):
        return _send_manual(["CONFLICT"])

    # 14b. Cloaking: search engines, urlscan or the Google-referrer view saw illegal content that
    #      our direct visit didn't. The AI only saw the clean version, so a person checks it.
    if target.cloaking_detected:
        return _send_manual(["CLOAKING"])

    # 14c. Weak keyword score but the AI is sure it's judol (the page uses words our keyword list
    #      lacks, or is mostly images). Needs more AI confidence than row 10.
    if (
        rule_result.band == "weak"
        and latest_clf is not None
        and clf_cat == "gambling"
        and clf_in_scope
        and clf_conf >= WEAK_BAND_AUTO_VALID_CONFIDENCE
        and target.judge_visible is not False
    ):
        target.category = "gambling"
        target.verification_status = "auto_valid"
        target.manual_checks = []
        _assign_wave()
        session.flush()
        return target

    # 15. Weak keyword score -> auto_rejected (§6.6 row 10), but only when the AI saw the page and
    #     called it benign, or when nothing at all pointed at the page. The keyword rules may
    #     approve a page on their own (row 4), never reject one.
    if rule_result.band == "weak":
        ai_says_benign = latest_clf is not None and clf_cat in BENIGN_CATEGORIES and clf_conf >= 0.80
        nothing_points_here = latest_clf is None and not has_illegal_lead(target, rule_result)
        if ai_says_benign or nothing_points_here:
            target.category = clf_cat or "benign_other"
            target.verification_status = "auto_rejected"
            target.manual_checks = []
            assign_dup_risk_and_wave(target)
            session.flush()
            return target
        if latest_clf is None:
            # Something pointed at the page but the AI couldn't look (budget cap, provider off)
            return _send_manual(["LOW_CONFIDENCE"])

    # 16. Fallback -> manual review
    checks = list(latest_clf.suggested_checks or []) if latest_clf else []
    if target.cloaking_detected and "CLOAKING" not in checks:
        checks.append("CLOAKING")
    if target.target_type in ("hub_page", "redirector") and "REDIRECTOR_OR_HUB" not in checks:
        checks.append("REDIRECTOR_OR_HUB")
    if not checks:
        checks = ["AMBIGUOUS_CONTENT" if clf_cat == "gambling" else "LOW_CONFIDENCE"]
    return _send_manual(checks)
