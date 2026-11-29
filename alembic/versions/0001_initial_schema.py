"""Initial Radar schema matching DESIGN.md §7 and §8.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-28
"""

from __future__ import annotations

from alembic import op
from radar.db.models import Base

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
