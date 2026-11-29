"""Shared pytest fixtures using isolated in-memory/temp SQLite databases."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from radar.db.models import Base
from radar.db.seed import seed_all


@pytest.fixture()
def db_session(tmp_path):
    db_file = tmp_path / "test_radar.db"
    engine = create_engine(f"sqlite:///{db_file}", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = SessionLocal()
    seed_all(session)
    session.commit()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()
