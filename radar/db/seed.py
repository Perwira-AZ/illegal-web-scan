"""Idempotent loader for seeds/*.yaml into the Radar database."""

from __future__ import annotations

import os
from decimal import Decimal
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.db.models import Budget, Dork, Keyword, ManualCheckType, ReferenceList, Setting


def _find_seeds_dir() -> Path:
    """
    Locate seeds/*.yaml. In a source checkout they sit next to the package; in the Docker images
    the package is installed into site-packages while seeds are copied to /app/seeds (the WORKDIR).
    """
    candidates = [
        Path(os.environ["RADAR_SEEDS_DIR"]) if os.environ.get("RADAR_SEEDS_DIR") else None,
        Path(__file__).resolve().parent.parent.parent / "seeds",
        Path.cwd() / "seeds",
        Path("/app/seeds"),
    ]
    for c in candidates:
        if c is not None and (c / "budget.yaml").exists():
            return c
    raise FileNotFoundError(
        "seeds/ directory not found; set RADAR_SEEDS_DIR (searched: "
        + ", ".join(str(c) for c in candidates if c is not None)
        + ")"
    )



def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def seed_all(session: Session, seeds_dir: Path | None = None) -> dict[str, int]:
    """Load all seed YAML files idempotently and return inserted/updated counts."""
    base = seeds_dir or _find_seeds_dir()
    counts: dict[str, int] = {}

    counts["budget"] = _seed_budget(session, base / "budget.yaml")
    counts["manual_check_types"] = _seed_manual_checks(session, base / "manual_check_types.yaml")
    counts["dorks"] = _seed_dorks(session, base / "dorks.yaml")
    counts["keywords"] = _seed_keywords(session, base / "keywords.yaml")
    counts["reference_lists"] = _seed_reference_lists(session, base / "reference_lists.yaml")
    session.flush()
    from radar.core.intake import clear_reference_cache

    clear_reference_cache()
    return counts


def _seed_budget(session: Session, path: Path) -> int:
    if not path.exists():
        return 0
    data = _load_yaml(path)
    n = 0
    for key, val in (data.get("settings") or {}).items():
        existing = session.get(Setting, key)
        if existing is None:
            session.add(Setting(key=key, value=str(val)))
            n += 1

    for row in data.get("providers") or []:
        existing = session.get(Budget, row["provider"])
        if existing is None:
            session.add(
                Budget(
                    provider=row["provider"],
                    label=row["label"],
                    cap_usd=Decimal(str(row["cap_usd"])),
                    cap_idr=int(row["cap_idr"]),
                    free_units=int(row.get("free_units", 0)),
                )
            )
            n += 1
    return n


def _seed_manual_checks(session: Session, path: Path) -> int:
    if not path.exists():
        return 0
    data = _load_yaml(path)
    n = 0
    for row in data.get("checks") or []:
        existing = session.get(ManualCheckType, row["code"])
        if existing is None:
            session.add(
                ManualCheckType(
                    code=row["code"],
                    title=row["title"],
                    applies_to=row["applies_to"],
                    instructions_template=row["instructions_template"],
                    decision_rule=row["decision_rule"],
                    est_minutes=int(row.get("est_minutes", 2)),
                    portal_links=row.get("portal_links") or [],
                )
            )
            n += 1
        else:
            existing.title = row["title"]
            existing.applies_to = row["applies_to"]
            existing.instructions_template = row["instructions_template"]
            existing.decision_rule = row["decision_rule"]
            existing.est_minutes = int(row.get("est_minutes", 2))
            existing.portal_links = row.get("portal_links") or []
    return n


def _seed_dorks(session: Session, path: Path) -> int:
    if not path.exists():
        return 0
    data = _load_yaml(path)
    n = 0
    for row in data.get("dorks") or []:
        existing = session.execute(
            select(Dork).where(Dork.canonical == row["canonical"])
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                Dork(
                    family=row["family"],
                    name=row["name"],
                    canonical=row["canonical"],
                    engine_variants=row.get("engine_variants") or {},
                    post_filters=row.get("post_filters") or {},
                    category_hint=row.get("category_hint", "gambling"),
                    freshness=row.get("freshness", "pm"),
                    enabled=bool(row.get("enabled", True)),
                )
            )
            n += 1
        elif "enabled" in row:
            existing.enabled = bool(row["enabled"])
    return n


def _seed_keywords(session: Session, path: Path) -> int:
    if not path.exists():
        return 0
    data = _load_yaml(path)
    n = 0
    for row in data.get("keywords") or []:
        existing = session.execute(
            select(Keyword).where(
                Keyword.term == row["term"],
                Keyword.category == row["category"],
                Keyword.kind == row["kind"],
            )
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                Keyword(
                    term=row["term"],
                    category=row["category"],
                    kind=row["kind"],
                    weight=Decimal(str(row.get("weight", 1))),
                    source=row.get("source", "lexicon"),
                    enabled=bool(row.get("enabled", True)),
                )
            )
            n += 1
    return n


def _seed_reference_lists(session: Session, path: Path) -> int:
    if not path.exists():
        return 0
    data = _load_yaml(path)
    n = 0
    for list_name, entries in (data.get("lists") or {}).items():
        for entry in entries or []:
            val = entry["value"].strip().lower()
            existing = session.execute(
                select(ReferenceList).where(
                    ReferenceList.list_name == list_name,
                    ReferenceList.value == val,
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    ReferenceList(
                        list_name=list_name,
                        value=val,
                        meta=entry.get("meta") or {},
                    )
                )
                n += 1
    return n
