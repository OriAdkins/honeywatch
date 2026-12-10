from datetime import UTC, datetime

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class Event(Base):
    """One observed attacker interaction with a honeypot service."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    service: Mapped[str] = mapped_column(String(16), index=True)  # "ssh" | "http"
    username: Mapped[str | None] = mapped_column(String(128), index=True)
    password: Mapped[str | None] = mapped_column(String(128))  # never exposed by the public API
    path: Mapped[str | None] = mapped_column(String(256))
    user_agent: Mapped[str | None] = mapped_column(String(256))
    country: Mapped[str | None] = mapped_column(String(2))


def as_utc(dt: datetime) -> datetime:
    """SQLite drops tzinfo on read; treat naive datetimes as UTC."""
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
