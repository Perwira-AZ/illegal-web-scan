"""Least-privilege database role for the browser container (DESIGN.md §8 and §11).

Run with `radar apply-roles` AFTER `radar init-db`, because the grants need the tables to exist.
(The old roles.sql ran from docker-entrypoint-initdb.d on an empty database, so its GRANTs failed
and aborted Postgres initialisation.)

Only the verifier gets a restricted role: it is the container that loads hostile pages. It can
read everything it needs and write fetch/verification data and jobs, but it does not own any
table, so it can't drop or alter them, and it can't change budget caps, settings or reviews.
"""

from __future__ import annotations

import logging

from sqlalchemy import text
from sqlalchemy.engine import Engine

logger = logging.getLogger("radar.roles")

VERIFIER_ROLE = "radar_verifier"

# Tables the verifier must never write to.
VERIFIER_READ_ONLY_TABLES = (
    "budget",
    "settings",
    "reviews",
    "submission_batches",
    "api_quota",
    "dorks",
    "keywords",
    "reference_lists",
    "manual_check_types",
)


def apply_db_roles(engine: Engine, verifier_password: str) -> bool:
    """Create/update the verifier role and its grants. Returns False if skipped."""
    if engine.dialect.name != "postgresql":
        logger.info("apply-roles: %s database, nothing to do", engine.dialect.name)
        return False
    if not verifier_password:
        raise ValueError("RADAR_VERIFIER_DB_PASSWORD is empty; refusing to create a passwordless role")

    with engine.begin() as conn:
        exists = conn.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": VERIFIER_ROLE}
        ).first()
        # Role and password are identifiers/literals that can't be bound as parameters; the role
        # name is a constant and the password is quoted with Postgres' own quote_literal.
        pw_literal = conn.execute(text("SELECT quote_literal(:p)"), {"p": verifier_password}).scalar_one()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(text(f"{verb} ROLE {VERIFIER_ROLE} LOGIN PASSWORD {pw_literal}"))

        db_name = conn.execute(text("SELECT current_database()")).scalar_one()
        conn.execute(text(f'GRANT CONNECT ON DATABASE "{db_name}" TO {VERIFIER_ROLE}'))
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {VERIFIER_ROLE}"))
        conn.execute(text(f"GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO {VERIFIER_ROLE}"))
        conn.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {VERIFIER_ROLE}"))
        existing_tables = {
            r[0]
            for r in conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
        }
        for table in VERIFIER_READ_ONLY_TABLES:
            if table in existing_tables:
                conn.execute(text(f"REVOKE INSERT, UPDATE ON {table} FROM {VERIFIER_ROLE}"))
    logger.info("apply-roles: %s role ready", VERIFIER_ROLE)
    return True
