"""SQLAlchemy engine and session factory (SQLite)."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings

settings = get_settings()


def _sqlite_path() -> str:
    url = settings.database_url
    if url.startswith("sqlite:///"):
        path = url[len("sqlite:///"):]
        if not path.startswith(":memory:"):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
    return url


engine = create_engine(
    _sqlite_path(),
    connect_args={"check_same_thread": False},
    future=True,
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    class_=Session,
)


def get_db() -> Session:
    """FastAPI dependency yielding a per-request session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables from the ORM metadata."""
    from .models import Base  # noqa: WPS433 (lazy import)

    Base.metadata.create_all(bind=engine)