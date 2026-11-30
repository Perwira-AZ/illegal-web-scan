"""Second-look pool gating (§6.5.1), decision table (§6.6), manual checks (§7), and waves (§9)."""

from __future__ import annotations

import re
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
from radar.db.models import Classification, Fetch, ManualCheckType, Review, Signal, Target, utcnow
from radar.verify.rules import H2_INJECTED_PATH_RE, RuleEvalResult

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

SEO_POISONING_SIGNAL_CODES = {"H1", "H2", "H3", "G8"}
_SEO_TEXT_RE = re.compile(
    r"(?:"
    r"seo\s*(?:spam|poison|parasit|inject)|parasite\s*seo|"
    r"disusupkan|tersusup|disusupi|berkedok|tersembunyi|"
    r"hidden\s*(?:html|link|text|element|div|iframe)|"
    r"elemen\s*tersembunyi|kode\s*html|source\s*html|"
    r"meta\s*(?:tag|title|description)|"
    r"cloaking|cloaked|kompromi|compromised|injected|defaced|doorway"
    r")",
    re.IGNORECASE,
)
_GAMBLING_KW_RE = re.compile(
    r"(?:slot|gacor|togel|toto|maxwin|rtp|judol|judi|sbobet|bandar|pragmatic)",
    re.IGNORECASE,
)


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
    if submission_note is not None:
        target.submission_note = submission_note.strip()[:140] or None
    if category:
        target.category = category

    assign_dup_risk_and_wave(target, session=session)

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
    return target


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


def detect_seo_poisoning_or_hidden(
    target: Target,
    *,
    session: Session | None = None,
    fetch: Fetch | None = None,
    rule_result: RuleEvalResult | None = None,
    latest_clf: Classification | None = None,
) -> tuple[bool, str | None]:
    """
    Detect SEO spamming / SEO poisoning / hidden HTML / compromised or disguised pages
    where a human judge opening the URL directly might think the page looks clean unless
    guided by a 140-char Indonesian note (Wave 3 Single Entry).
    """
    # 1. Compromised site category or institutional compromised path
    if target.category == "compromised_site" or target.target_type == "compromised_path":
        return (True, "compromised_site")

    # 2. Rule signals for compromised/injected path, hidden HTML links, or AMP doorway
    fired_codes: set[str] = set()
    if rule_result is not None:
        fired_codes = {s.code for s in rule_result.signals}
    elif session is not None and target.id is not None:
        rows = (
            session.execute(select(Signal.code).where(Signal.target_id == target.id))
            .scalars()
            .all()
        )
        fired_codes = set(rows)

    hit_codes = fired_codes & SEO_POISONING_SIGNAL_CODES
    if hit_codes:
        if "H3" in hit_codes:
            return (True, "hidden_html_links")
        if "G8" in hit_codes:
            return (True, "amp_doorway")
        return (True, "injected_path")

    # 3. Fetch-level HTML indicators (hidden links, injected path pattern, meta/path-only SEO spam)
    f = fetch
    if f is None and session is not None and target.id is not None:
        f = (
            session.execute(
                select(Fetch).where(Fetch.target_id == target.id).order_by(Fetch.id.desc()).limit(1)
            )
            .scalars()
            .first()
        )
    if f is not None:
        if f.has_hidden_links:
            return (True, "hidden_html_links")
        # Path or <title>/<meta> has gambling terms while visible body has very few/none -> SEO poisoning
        meta_path = f"{target.path or ''} {f.title or ''} {f.meta_description or ''}"
        body_hits = len(_GAMBLING_KW_RE.findall(f.text_excerpt or ""))
        if _GAMBLING_KW_RE.search(meta_path) and body_hits < 2:
            return (True, "meta_or_path_only_seo")
        if f.amphtml_url and body_hits < 3:
            return (True, "amp_doorway")

    if target.path and H2_INJECTED_PATH_RE.search(target.path):
        return (True, "injected_path")

    # 4. LLM summary / note / evidence mentions SEO spam, hidden HTML, injection, or disguise ("berkedok")
    clf_evidence = " ".join(latest_clf.evidence or []) if latest_clf else ""
    if not clf_evidence and session is not None and target.id is not None:
        clf_row = (
            session.execute(
                select(Classification)
                .where(Classification.target_id == target.id)
                .order_by(Classification.id.desc())
                .limit(1)
            )
            .scalars()
            .first()
        )
        if clf_row is not None:
            clf_evidence = f"{clf_row.summary or ''} {' '.join(clf_row.evidence or [])}"

    combined_notes = f"{target.evidence_summary or ''} {target.submission_note or ''} {clf_evidence}"
    if _SEO_TEXT_RE.search(combined_notes):
        return (True, "disguised_or_seo_note")

    return (False, None)


def _draft_seo_submission_note(target: Target, reason: str | None) -> str:
    """Draft a concise <=140 char Indonesian note for judges when a Wave 3 target has no note."""
    if reason == "hidden_html_links":
        return "Halaman memuat tautan/elemen HTML judol tersembunyi (display:none/off-screen); cek Inspect Element / View Source."
    if reason == "meta_or_path_only_seo":
        return "SEO poisoning: kata kunci judol ada di path/title/meta HTML walau tampilan tampak normal; cek View Source HTML."
    if reason == "amp_doorway":
        return "Halaman AMP/doorway SEO spam yang mengarahkan ke situs judol; periksa link tujuan atau tag amphtml di source HTML."
    if reason in ("compromised_site", "injected_path"):
        return "Situs tersusup (SEO poisoning/parasite SEO) dengan konten/link judol di path atau HTML; cek isi halaman & source HTML."
    if target.cloaking_detected or target.judge_visible is False:
        return "Halaman memakai cloaking (konten ilegal muncul lewat pencarian Google/mobile); cek lewat Google atau source HTML."
    return "Konten ilegal disamarkan/tersembunyi pada halaman; cek elemen HTML, link keluar, atau source halaman."


def assign_dup_risk_and_wave(
    target: Target,
    *,
    session: Session | None = None,
    fetch: Fetch | None = None,
    rule_result: RuleEvalResult | None = None,
    latest_clf: Classification | None = None,
) -> None:
    """Compute `dup_risk`, `priority`, and submission `wave` per DESIGN.md §9."""
    # Duplicate risk heuristic
    if target.first_source in ("ctstream", "crtsh", "pivot_direct", "hub_expand"):
        target.dup_risk = "low"
    elif target.target_type in ("platform_hosted", "compromised_path", "subdomain"):
        target.dup_risk = "low"
    elif target.source_count >= 3 or target.first_source in ("urlscan", "openphish", "urlhaus"):
        target.dup_risk = "high"
    else:
        target.dup_risk = "medium"

    if target.do_not_submit or target.verification_status in ("on_hold", "dead", "auto_rejected", "manual_rejected"):
        target.wave = 5  # Hold
        target.priority = Decimal("0")
        return

    if target.verification_status in ("auto_valid", "manual_valid"):
        if target.trustpositif_status == "listed":
            target.wave = 5  # Hold until organizers confirm TrustPositif rule
            target.priority = Decimal("20")
            return

        if target.category in ADULT_PIRACY_CATEGORIES:
            target.wave = 4  # Separate Wave 4 for Adult & Piracy
            target.priority = Decimal("60")
            return

        is_seo_or_hidden, seo_reason = detect_seo_poisoning_or_hidden(
            target,
            session=session,
            fetch=fetch,
            rule_result=rule_result,
            latest_clf=latest_clf,
        )
        needs_single_note = (
            target.cloaking_detected
            or target.judge_visible is False
            or target.target_type in ("hub_page", "redirector")
            or is_seo_or_hidden
        )
        if needs_single_note:
            target.wave = 3  # Single submissions with Indonesian notes
            target.priority = Decimal("70")
            if not target.submission_note:
                target.submission_note = _draft_seo_submission_note(target, seo_reason)[:140]
        elif target.dup_risk == "high":
            target.wave = 1  # Submit immediately at 00:00 WIB to win race
            target.priority = Decimal("95")
        else:
            target.wave = 2  # Low duplicate risk bulk waves
            target.priority = Decimal("85")


def reclassify_existing_waves(
    session: Session,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Backfill wave assignments across ALL existing valid unsubmitted targets so previously
    discovered SEO-poisoning / hidden-HTML / compromised entries move to Wave 3 (Single w/ Note).
    """
    targets = (
        session.execute(
            select(Target).where(
                Target.verification_status.in_(["auto_valid", "manual_valid"]),
                Target.do_not_submit.is_(False),
                Target.submission_status != "submitted",
            )
        )
        .scalars()
        .all()
    )

    moved_to_wave3: list[dict[str, Any]] = []
    moved_other: list[dict[str, Any]] = []
    unchanged = 0
    notes_drafted = 0

    for t in targets:
        old_wave = t.wave
        old_note = t.submission_note
        is_seo, reason = detect_seo_poisoning_or_hidden(t, session=session)

        if dry_run:
            # Compute target wave without mutating DB state
            probe_wave = old_wave
            if t.trustpositif_status == "listed":
                probe_wave = 5
            elif t.category in ADULT_PIRACY_CATEGORIES:
                probe_wave = 4
            elif (
                t.cloaking_detected
                or t.judge_visible is False
                or t.target_type in ("hub_page", "redirector")
                or is_seo
            ):
                probe_wave = 3
            elif t.dup_risk == "high":
                probe_wave = 1
            else:
                probe_wave = 2

            if probe_wave != old_wave:
                rec = {"id": t.id, "url": t.submit_url, "from": old_wave, "to": probe_wave, "reason": reason or "rule"}
                if probe_wave == 3:
                    moved_to_wave3.append(rec)
                else:
                    moved_other.append(rec)
            else:
                unchanged += 1
            continue

        assign_dup_risk_and_wave(t, session=session)
        if t.submission_note and not old_note:
            notes_drafted += 1
        if t.wave != old_wave:
            rec = {"id": t.id, "url": t.submit_url, "from": old_wave, "to": t.wave, "reason": reason or "rule"}
            if t.wave == 3:
                moved_to_wave3.append(rec)
            else:
                moved_other.append(rec)
        else:
            unchanged += 1

    if not dry_run:
        session.flush()

    return {
        "scanned": len(targets),
        "moved_to_wave3": len(moved_to_wave3),
        "moved_other": len(moved_other),
        "unchanged": unchanged,
        "notes_drafted": notes_drafted,
        "dry_run": dry_run,
        "samples": moved_to_wave3[:25],
    }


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
        assign_dup_risk_and_wave(
            target,
            session=session,
            fetch=fetch,
            rule_result=rule_result,
            latest_clf=latest_clf,
        )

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
            assign_dup_risk_and_wave(target)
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

    # 15. Weak band + benign >= 0.80 -> auto_rejected (§6.6 row 10)
    if rule_result.band == "weak" and (
        latest_clf is None or (clf_cat in BENIGN_CATEGORIES and clf_conf >= 0.80)
    ):
        target.category = clf_cat or "benign_other"
        target.verification_status = "auto_rejected"
        target.manual_checks = []
        assign_dup_risk_and_wave(target)
        session.flush()
        return target

    # 16. Fallback -> manual review
    checks = list(latest_clf.suggested_checks or []) if latest_clf else []
    if target.cloaking_detected and "CLOAKING" not in checks:
        checks.append("CLOAKING")
    if target.target_type in ("hub_page", "redirector") and "REDIRECTOR_OR_HUB" not in checks:
        checks.append("REDIRECTOR_OR_HUB")
    if not checks:
        checks = ["AMBIGUOUS_CONTENT" if clf_cat == "gambling" else "LOW_CONFIDENCE"]
    return _send_manual(checks)
