"""Hard Rp 500,000 budget cap & per-provider spend enforcement (DESIGN.md §13)."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.db.models import ApiQuota, Budget, Setting, utcnow

# USD per 1M tokens from DESIGN.md §6.5 (checked 28 Nov 2026)
# Tuple: (standard_in, standard_out, cached_in, batch_in, batch_out)
MODEL_PRICING_USD_PER_1M: dict[str, tuple[Decimal, Decimal, Decimal, Decimal, Decimal]] = {
    "gemini-3.8-flash": (
        Decimal("0.75"),
        Decimal("3.75"),
        Decimal("0.075"),
        Decimal("0.375"),
        Decimal("1.875"),
    ),
    "gemini-4-hydrogen": (
        Decimal("1.50"),
        Decimal("7.50"),
        Decimal("0.075"),
        Decimal("0.75"),
        Decimal("3.75"),
    ),
    "gemini-4-neon": (
        Decimal("3.00"),
        Decimal("15.00"),
        Decimal("0.15"),
        Decimal("1.50"),
        Decimal("7.50"),
    ),
    "gemini-3.5-flash-lite": (
        Decimal("0.30"),
        Decimal("2.50"),
        Decimal("0.03"),
        Decimal("0.15"),
        Decimal("1.25"),
    ),
    "gemini-3.1-flash-lite": (
        Decimal("0.25"),
        Decimal("1.50"),
        Decimal("0.025"),
        Decimal("0.125"),
        Decimal("0.75"),
    ),
    "deepseek-flash": (
        Decimal("0.15"),
        Decimal("0.60"),
        Decimal("0.003"),
        Decimal("0.15"),
        Decimal("0.60"),
    ),
    "deepseek/deepseek-v4.1-flash": (
        Decimal("0.30"),
        Decimal("1.20"),
        Decimal("0.006"),
        Decimal("0.15"),
        Decimal("0.60"),
    ),
    "deepseek/deepseek-v4.1-flash:free": (
        Decimal("0"),
        Decimal("0"),
        Decimal("0"),
        Decimal("0"),
        Decimal("0"),
    ),
}


def is_free_model(model: str) -> bool:
    low = (model or "").strip().lower()
    return low.endswith("-free") or low.endswith(":free")

SECOND_LOOK_EST_COST_STANDARD = Decimal("0.01940")
SECOND_LOOK_EST_COST_BATCH = Decimal("0.00970")
BRAVE_USD_PER_REQUEST = Decimal("0.005")  # $5 per 1,000 requests


class BudgetExceededError(RuntimeError):
    """Raised when a paid call would exceed its provider cap or the global budget."""


def get_usd_idr_rate(session: Session) -> int:
    row = session.get(Setting, "usd_idr_rate")
    return int(row.value) if row else 18_000


def get_total_cap_idr(session: Session) -> int:
    row = session.get(Setting, "total_cap_idr")
    return int(row.value) if row else 500_000


def compute_llm_cost_usd(
    model: str,
    prompt_tokens: int,
    cached_tokens: int,
    thought_tokens: int,
    output_tokens: int,
    *,
    mode: str = "standard",
) -> Decimal:
    """Compute exact USD cost from Gemini/DeepSeek usage_metadata (thinking billed at output rate)."""
    if is_free_model(model):
        return Decimal("0.000000")
    pricing = MODEL_PRICING_USD_PER_1M.get(model, MODEL_PRICING_USD_PER_1M["gemini-3.8-flash"])
    std_in, std_out, cached_in, batch_in, batch_out = pricing
    uncached_in = max(prompt_tokens - cached_tokens, 0)
    total_out = max(output_tokens, 0) + max(thought_tokens, 0)

    in_rate = batch_in if mode in ("batch", "flex") else std_in
    out_rate = batch_out if mode in ("batch", "flex") else std_out
    cache_rate = (cached_in / Decimal("2")) if mode in ("batch", "flex") else cached_in

    million = Decimal("1000000")
    cost = (
        (Decimal(uncached_in) * in_rate)
        + (Decimal(max(cached_tokens, 0)) * cache_rate)
        + (Decimal(total_out) * out_rate)
    ) / million
    return cost.quantize(Decimal("0.000001"))


def estimate_second_look_cost_usd(mode: str = "standard") -> Decimal:
    return SECOND_LOOK_EST_COST_BATCH if mode == "batch" else SECOND_LOOK_EST_COST_STANDARD


def check_budget_available(
    session: Session,
    provider: str,
    est_cost_usd: Decimal = Decimal("0"),
    *,
    units: int = 0,
) -> tuple[bool, str]:
    """
    Return (allowed, reason). Enforces hard cap per provider (§13).
    Never allows spending from `reserve`.
    """
    if provider == "reserve":
        return (False, "reserve bucket cannot be spent by the app")

    row = session.get(Budget, provider)
    if row is None:
        return (True, "no cap configured")

    if row.paused:
        return (False, f"provider '{provider}' is paused (cap reached)")

    # Brave free units do not cost USD until exhausted
    effective_cost = est_cost_usd
    if provider == "brave" and units > 0:
        remaining_free = max(row.free_units - row.units_used, 0)
        billable_units = max(units - remaining_free, 0)
        effective_cost = Decimal(billable_units) * BRAVE_USD_PER_REQUEST

    if row.spent_usd + effective_cost > row.cap_usd:
        return (
            False,
            f"provider '{provider}' cap exceeded: spent ${row.spent_usd:.4f} + "
            f"est ${effective_cost:.4f} > cap ${row.cap_usd:.4f}",
        )

    return (True, "ok")


def record_spend(
    session: Session,
    provider: str,
    cost_usd: Decimal = Decimal("0"),
    *,
    units: int = 1,
) -> Budget | None:
    """
    Record spend and trigger 50% / 80% / 100% flags; auto-pause at 100% (§13).
    For Brave, deducts `free_units` first before charging `BRAVE_USD_PER_REQUEST`.
    """
    row = session.get(Budget, provider)
    if row is None:
        return None

    if provider == "brave" and cost_usd == Decimal("0") and units > 0:
        prev_used = row.units_used
        row.units_used += units
        billable_before = max(prev_used - row.free_units, 0)
        billable_after = max(row.units_used - row.free_units, 0)
        delta_billable = billable_after - billable_before
        cost_usd = Decimal(delta_billable) * BRAVE_USD_PER_REQUEST
    else:
        row.units_used += units

    row.spent_usd = (row.spent_usd + cost_usd).quantize(Decimal("0.000001"))

    if row.cap_usd > 0:
        ratio = row.spent_usd / row.cap_usd
        if ratio >= Decimal("0.50"):
            row.alert_sent_50 = True
        if ratio >= Decimal("0.80"):
            row.alert_sent_80 = True
        if ratio >= Decimal("1.00"):
            row.alert_sent_100 = True
            row.paused = True
    elif row.spent_usd > 0:
        row.alert_sent_100 = True
        row.paused = True

    session.flush()
    return row


def update_provider_cap(
    session: Session,
    provider: str,
    new_cap_usd: Decimal,
    *,
    unpause: bool = False,
) -> Budget:
    """Deliberate cap edit from settings page; recalculates IDR cap and pause flags."""
    row = session.get(Budget, provider)
    if row is None:
        raise ValueError(f"Unknown budget provider: {provider}")
    rate = get_usd_idr_rate(session)
    row.cap_usd = new_cap_usd.quantize(Decimal("0.0001"))
    row.cap_idr = int(round(float(row.cap_usd) * rate))
    if unpause and row.spent_usd < row.cap_usd:
        row.paused = False
        row.alert_sent_100 = False
    elif row.spent_usd >= row.cap_usd and row.cap_usd > 0:
        row.paused = True
        row.alert_sent_100 = True
    session.flush()
    return row


@dataclass
class BudgetItemSummary:
    provider: str
    label: str
    cap_usd: float
    cap_idr: int
    spent_usd: float
    spent_idr: int
    remaining_usd: float
    pct: float
    units_used: int
    free_units: int
    paused: bool
    alert_level: str  # ok | warn50 | warn80 | paused


def get_budget_summary(session: Session) -> dict[str, Any]:
    rate = get_usd_idr_rate(session)
    total_cap_idr = get_total_cap_idr(session)
    rows = session.execute(select(Budget)).scalars().all()

    order = {"gcp_vm": 0, "brave": 1, "gemini_first": 2, "gemini_second": 3, "reserve": 4}
    rows.sort(key=lambda r: order.get(r.provider, 99))

    items: list[BudgetItemSummary] = []
    total_spent_usd = Decimal("0")
    total_cap_usd = Decimal("0")
    banners: list[dict[str, str]] = []

    for r in rows:
        total_spent_usd += r.spent_usd
        total_cap_usd += r.cap_usd
        pct = float((r.spent_usd / r.cap_usd) * 100) if r.cap_usd > 0 else 0.0
        spent_idr = int(round(float(r.spent_usd) * rate))
        rem_usd = max(float(r.cap_usd - r.spent_usd), 0.0)
        if r.paused or pct >= 100.0:
            level = "paused"
            banners.append({"level": "danger", "text": f"{r.label}: PAUSED (100% cap reached)"})
        elif pct >= 80.0:
            level = "warn80"
            banners.append({"level": "warning", "text": f"{r.label}: {pct:.0f}% of cap used"})
        elif pct >= 50.0:
            level = "warn50"
            banners.append({"level": "info", "text": f"{r.label}: {pct:.0f}% of cap used"})
        else:
            level = "ok"

        items.append(
            BudgetItemSummary(
                provider=r.provider,
                label=r.label,
                cap_usd=float(r.cap_usd),
                cap_idr=int(round(float(r.cap_usd) * rate)),
                spent_usd=float(r.spent_usd),
                spent_idr=spent_idr,
                remaining_usd=rem_usd,
                pct=min(pct, 100.0),
                units_used=r.units_used,
                free_units=r.free_units,
                paused=r.paused,
                alert_level=level,
            )
        )

    total_spent_idr = int(round(float(total_spent_usd) * rate))
    return {
        "usd_idr_rate": rate,
        "total_cap_idr": total_cap_idr,
        "total_cap_usd": float(total_cap_usd),
        "total_spent_usd": float(total_spent_usd),
        "total_spent_idr": total_spent_idr,
        "total_pct": min((total_spent_idr / total_cap_idr) * 100, 100.0) if total_cap_idr else 0.0,
        "items": items,
        "banners": banners,
    }


def _current_month_period() -> str:
    return utcnow().strftime("%Y-%m")


def check_api_quota(
    session: Session,
    provider: str,
    *,
    monthly_limit: int,
    units: int = 1,
    period: str | None = None,
) -> tuple[bool, str]:
    """Check whether a free-tier monthly API quota still has room for `units` calls."""
    if monthly_limit <= 0:
        return (False, f"{provider} monthly quota limit is 0")
    per = period or _current_month_period()
    row = session.execute(
        select(ApiQuota).where(ApiQuota.provider == provider, ApiQuota.period == per)
    ).scalar_one_or_none()
    used = row.used if row is not None else 0
    if used + units > monthly_limit:
        return (
            False,
            f"{provider} monthly free quota reached ({used}/{monthly_limit} for {per})",
        )
    return (True, "ok")


def record_api_quota(
    session: Session,
    provider: str,
    *,
    monthly_limit: int,
    units: int = 1,
    period: str | None = None,
) -> ApiQuota:
    """Increment monthly free-tier API quota usage in `api_quota`."""
    per = period or _current_month_period()
    row = session.execute(
        select(ApiQuota).where(ApiQuota.provider == provider, ApiQuota.period == per)
    ).scalar_one_or_none()
    if row is None:
        row = ApiQuota(provider=provider, period=per, used=units, limit=monthly_limit)
        session.add(row)
    else:
        row.used += units
        row.limit = monthly_limit
    session.flush()
    return row


def get_api_quota_summary(session: Session, *, period: str | None = None) -> list[dict[str, Any]]:
    """Return current-month free-tier quota status for opt-in collectors (shown on /settings)."""
    from radar.config import get_settings

    settings = get_settings()
    per = period or _current_month_period()
    rows = {
        r.provider: r
        for r in session.execute(select(ApiQuota).where(ApiQuota.period == per)).scalars().all()
    }
    specs = (
        ("serpapi", "SerpApi (Google dorks)", settings.serpapi_monthly_limit, bool(settings.serpapi_api_key)),
        ("fofa", "FOFA (HTTP title / icon_hash)", settings.fofa_monthly_limit, bool(settings.fofa_key)),
        ("censys", "Censys Platform v3", settings.censys_monthly_limit, bool(settings.censys_api_token)),
    )
    out: list[dict[str, Any]] = []
    for provider, label, limit, configured in specs:
        row = rows.get(provider)
        used = row.used if row is not None else 0
        out.append(
            {
                "provider": provider,
                "label": label,
                "period": per,
                "used": used,
                "limit": limit,
                "remaining": max(limit - used, 0),
                "configured": configured,
            }
        )
    return out
