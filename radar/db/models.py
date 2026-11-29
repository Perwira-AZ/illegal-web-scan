"""SQLAlchemy 2.0 ORM models matching DESIGN.md §7 and §8."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


# --- Enums as string constants (portable across PostgreSQL and SQLite) ---

TARGET_TYPES = (
    "dedicated_domain",
    "subdomain",
    "platform_hosted",
    "compromised_path",
    "redirector",
    "hub_page",
)

CATEGORIES = (
    "gambling",
    "illegal_lending",
    "phishing",
    "investment_fraud",
    "scam_other",
    "compromised_site",
    "adult",
    "piracy",
    "other_illegal",
    "benign_news",
    "benign_education",
    "benign_official",
    "benign_other",
    "parked",
    "error_or_challenge",
)

VERIFICATION_STATUSES = (
    "new",
    "pending_recheck",
    "awaiting_second_look",
    "auto_valid",
    "needs_manual",
    "manual_valid",
    "manual_rejected",
    "auto_rejected",
    "dead",
    "on_hold",
)

SECOND_LOOK_STATUSES = (
    "none",
    "pooled",
    "approved",
    "running",
    "done",
    "declined",
    "skipped",
)

LIVENESS_STATES = ("unknown", "live", "dead", "parked", "challenge", "error")
RULE_BANDS = ("none", "weak", "uncertain", "strong")
TRUSTPOSITIF_STATES = ("unknown", "listed", "not_listed")
DUP_RISKS = ("unknown", "low", "medium", "high")
SUBMISSION_STATUSES = ("not_submitted", "ready", "submitted")
EVENT_STATUSES = ("pending", "valid", "duplicate", "rejected")


class Cluster(Base):
    __tablename__ = "clusters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    pivot_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pivot_value: Mapped[str | None] = mapped_column(String(512), nullable=True)
    size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    valid_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    targets: Mapped[list[Target]] = relationship(back_populates="cluster")


class SubmissionBatch(Base):
    __tablename__ = "submission_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wave: Mapped[int] = mapped_column(SmallInteger, default=1, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="bulk", nullable=False)  # bulk | single
    urls: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_key: Mapped[str] = mapped_column(String(512), unique=True, nullable=False)
    loose_key: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    submit_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    registered_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    tld: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    target_type: Mapped[str] = mapped_column(
        String(32), default="dedicated_domain", nullable=False
    )
    hosting_platform: Mapped[str | None] = mapped_column(String(128), nullable=True)
    category: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    subcategory: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Sighting rollups
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    first_source: Mapped[str] = mapped_column(String(64), default="manual", nullable=False)
    source_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    # Passive enrichment (Stage 1)
    resolves: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ips: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    asn: Mapped[str | None] = mapped_column(String(32), nullable=True)
    asn_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_cdn: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    nameservers: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    domain_created_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cert_first_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    trustpositif_status: Mapped[str] = mapped_column(
        String(32), default="unknown", nullable=False
    )

    # Liveness & browser verification (Stage 2)
    liveness: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_live_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    recheck_count: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    judge_visible: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    cloaking_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Rules & LLM (Stages 3 & 4)
    rule_score: Mapped[Decimal] = mapped_column(
        Numeric(8, 2), default=Decimal("0"), nullable=False
    )
    rule_band: Mapped[str] = mapped_column(String(32), default="none", nullable=False)
    rule_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    llm_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    llm_confidence: Mapped[Decimal | None] = mapped_column(Numeric(5, 4), nullable=True)
    llm_model: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Verification & manual review (§7.1)
    verification_status: Mapped[str] = mapped_column(
        String(32), default="new", nullable=False, index=True
    )
    needs_manual: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)

    # Second-look approval gate (§6.5.1)
    second_look_status: Mapped[str] = mapped_column(
        String(32), default="none", nullable=False, index=True
    )
    second_look_reasons: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    second_look_est_cost_usd: Mapped[Decimal | None] = mapped_column(
        Numeric(8, 5), nullable=True
    )
    second_look_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    second_look_pooled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    second_look_decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    second_look_decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    manual_checks: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    manual_instructions: Mapped[str | None] = mapped_column(Text, nullable=True)
    manual_priority: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)

    review_decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    evidence_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    submission_note: Mapped[str | None] = mapped_column(String(140), nullable=True)

    cluster_id: Mapped[int | None] = mapped_column(
        ForeignKey("clusters.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Prioritization & submission (§9)
    dup_risk: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    priority: Mapped[Decimal] = mapped_column(
        Numeric(8, 2), default=Decimal("0"), nullable=False
    )
    wave: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)

    submission_status: Mapped[str] = mapped_column(
        String(32), default="not_submitted", nullable=False
    )
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("submission_batches.id", ondelete="SET NULL"), nullable=True
    )

    # Event judging outcome
    event_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_status_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Safety & guardrails
    do_not_fetch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    do_not_submit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    do_not_submit_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    # Relationships
    cluster: Mapped[Cluster | None] = relationship(back_populates="targets")
    sightings: Mapped[list[Sighting]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    fetches: Mapped[list[Fetch]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    signals: Mapped[list[Signal]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    classifications: Mapped[list[Classification]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    reviews: Mapped[list[Review]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_targets_status_priority", "verification_status", "manual_priority"),
        Index("ix_targets_second_look_pool", "second_look_status", "second_look_pooled_at"),
    )


@event.listens_for(Target, "before_insert")
@event.listens_for(Target, "before_update")
def _sync_needs_manual(_mapper: Any, _connection: Any, target: Target) -> None:
    """Keep `needs_manual` synchronized with `verification_status == 'needs_manual'`."""
    target.needs_manual = target.verification_status == "needs_manual"


class Sighting(Base):
    __tablename__ = "sightings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    collector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    raw_url: Mapped[str] = mapped_column(Text, nullable=False)
    context: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped[Target] = relationship(back_populates="sightings")


class CollectorRun(Base):
    __tablename__ = "collector_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    collector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="running", nullable=False)
    found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_targets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    api_units: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Fetch(Base):
    __tablename__ = "fetches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    redirect_chain: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    meta_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    lang: Mapped[str | None] = mapped_column(String(32), nullable=True)
    canonical_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    amphtml_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    text_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    ocr_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    html_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    html_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    screenshot_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    screenshot_phash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    favicon_mmh3: Mapped[str | None] = mapped_column(String(32), nullable=True)
    favicon_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dom_simhash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    forms: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    outbound_domains: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    outbound_links: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    script_domains: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    widgets: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    analytics_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    apk_links: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    has_hidden_links: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    telegram_exfil: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_challenge: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_parked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    target: Mapped[Target] = relationship(back_populates="fetches")

    __table_args__ = (Index("ix_fetches_target_profile_started", "target_id", "profile", "started_at"),)


class Signal(Base):
    __tablename__ = "signals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fetch_id: Mapped[int | None] = mapped_column(
        ForeignKey("fetches.id", ondelete="SET NULL"), nullable=True
    )
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code: Mapped[str] = mapped_column(String(16), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    weight: Mapped[Decimal] = mapped_column(Numeric(6, 2), nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped[Target] = relationship(back_populates="signals")


class Classification(Base):
    __tablename__ = "classifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fetch_id: Mapped[int | None] = mapped_column(
        ForeignKey("fetches.id", ondelete="SET NULL"), nullable=True
    )
    classifier: Mapped[str] = mapped_column(String(64), nullable=False)
    pass_type: Mapped[str] = mapped_column(
        String(32), default="first_pass", nullable=False
    )  # rules | first_pass | second_look
    category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    in_scope: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    targets_indonesia: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    confidence: Mapped[Decimal | None] = mapped_column(Numeric(5, 4), nullable=True)
    evidence: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    impersonated_brand: Mapped[str | None] = mapped_column(String(128), nullable=True)
    suggested_checks: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    submission_note: Mapped[str | None] = mapped_column(String(140), nullable=True)
    finish_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    block_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    thinking_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cached_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    thought_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), default=Decimal("0"), nullable=False)
    raw_response: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped[Target] = relationship(back_populates="classifications")


class ManualCheckType(Base):
    __tablename__ = "manual_check_types"

    code: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    applies_to: Mapped[str] = mapped_column(String(200), nullable=False)
    instructions_template: Mapped[str] = mapped_column(Text, nullable=False)
    decision_rule: Mapped[str] = mapped_column(Text, nullable=False)
    est_minutes: Mapped[int] = mapped_column(SmallInteger, default=2, nullable=False)
    portal_links: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list, nullable=False)


class Review(Base):
    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reviewer: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # decision | second_look_approve | second_look_decline | second_look_skip | budget_change
    decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    checks_done: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    target: Mapped[Target] = relationship(back_populates="reviews")


class Pivot(Base):
    __tablename__ = "pivots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    expanded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expansion_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("type", "value", name="uq_pivots_type_value"),)


class TargetPivot(Base):
    __tablename__ = "target_pivots"

    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), primary_key=True
    )
    pivot_id: Mapped[int] = mapped_column(
        ForeignKey("pivots.id", ondelete="CASCADE"), primary_key=True
    )


class Dork(Base):
    __tablename__ = "dorks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    family: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    canonical: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    engine_variants: Mapped[dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)
    post_filters: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    category_hint: Mapped[str] = mapped_column(String(64), default="gambling", nullable=False)
    freshness: Mapped[str] = mapped_column(String(16), default="pm", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    queries_run: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    results_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    valid_yield: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Keyword(Base):
    __tablename__ = "keywords"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    term: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(
        String(32), default="text", nullable=False
    )  # text | domain_token | brand | negative
    weight: Mapped[Decimal] = mapped_column(Numeric(5, 2), default=Decimal("1"), nullable=False)
    source: Mapped[str] = mapped_column(
        String(32), default="lexicon", nullable=False
    )  # lexicon | learned
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    __table_args__ = (UniqueConstraint("term", "category", "kind", name="uq_keywords_term_cat_kind"),)


class ReferenceList(Base):
    __tablename__ = "reference_lists"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    list_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    __table_args__ = (UniqueConstraint("list_name", "value", name="uq_reflist_name_value"),)


class ApiQuota(Base):
    __tablename__ = "api_quota"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    period: Mapped[str] = mapped_column(String(32), nullable=False)  # e.g. 2026-12 or 2026-12-05
    used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    __table_args__ = (UniqueConstraint("provider", "period", name="uq_api_quota_provider_period"),)


class Budget(Base):
    __tablename__ = "budget"

    provider: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )  # gcp_vm | brave | gemini_first | gemini_second | reserve
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    cap_usd: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False)
    cap_idr: Mapped[int] = mapped_column(Integer, nullable=False)
    spent_usd: Mapped[Decimal] = mapped_column(
        Numeric(10, 6), default=Decimal("0"), nullable=False
    )
    units_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    free_units: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alert_sent_50: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    alert_sent_80: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    alert_sent_100: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    paused: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    priority: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    run_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    attempts: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(SmallInteger, default=3, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="queued", nullable=False
    )  # queued | running | done | failed
    locked_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (Index("ix_jobs_queue_poll", "status", "run_after", "priority"),)
