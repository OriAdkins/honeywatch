from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def _clip(value: object, limit: int) -> object:
    # Attackers send absurdly long strings; truncate rather than reject so we still log them.
    if isinstance(value, str):
        return value[:limit].replace("\x00", "")
    return value


class EventIn(BaseModel):
    ts: datetime
    src_ip: str
    service: Literal["ssh", "http"]
    username: str | None = None
    password: str | None = None
    path: str | None = None
    user_agent: str | None = None
    country: str | None = Field(default=None, min_length=2, max_length=2)

    @field_validator("username", "password", mode="before")
    @classmethod
    def _clip_creds(cls, v: object) -> object:
        return _clip(v, 128)

    @field_validator("path", "user_agent", mode="before")
    @classmethod
    def _clip_long(cls, v: object) -> object:
        return _clip(v, 256)

    @field_validator("src_ip")
    @classmethod
    def _valid_ip(cls, v: str) -> str:
        return str(ip_address(v))  # raises ValueError -> 422

    @field_validator("ts")
    @classmethod
    def _utc_not_future(cls, v: datetime) -> datetime:
        v = v.replace(tzinfo=UTC) if v.tzinfo is None else v.astimezone(UTC)
        if v > datetime.now(UTC) + timedelta(minutes=5):
            raise ValueError("timestamp is in the future")
        return v


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class Summary(BaseModel):
    data_source: Literal["live", "demo"]
    total_events: int
    unique_ips: int
    events_last_24h: int
    by_service: dict[str, int]


class CountItem(BaseModel):
    value: str
    count: int


class TimelinePoint(BaseModel):
    hour: datetime
    count: int


class AlertOut(BaseModel):
    rule: str
    severity: Literal["low", "medium", "high"]
    src_ip: str  # masked
    count: int
    first_seen: datetime
    last_seen: datetime
    attack_technique: str
    description: str


class RecommendationOut(BaseModel):
    priority: Literal["low", "medium", "high"]
    title: str
    detail: str
