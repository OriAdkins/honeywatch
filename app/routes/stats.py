from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.models import Event, as_utc
from app.schemas import (
    AlertOut,
    CountItem,
    RecommendationOut,
    Summary,
    TimelinePoint,
)
from app.security import mask_ip, rate_limit
from app.services.detection import detect
from app.services.recommendations import recommend

router = APIRouter(prefix="/api/v1/stats", tags=["stats"], dependencies=[Depends(rate_limit)])

ALERT_LOOKBACK = timedelta(hours=24)
MAX_EVENTS_FOR_DETECTION = 20_000


def _recent_events(db: Session) -> list[Event]:
    since = datetime.now(UTC) - ALERT_LOOKBACK
    stmt = select(Event).where(Event.ts >= since).limit(MAX_EVENTS_FOR_DETECTION)
    return list(db.scalars(stmt))


@router.get("/summary", response_model=Summary)
def summary(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> Summary:
    since = datetime.now(UTC) - timedelta(hours=24)
    by_service = dict(db.execute(select(Event.service, func.count()).group_by(Event.service)).all())
    return Summary(
        data_source="demo" if settings.demo_mode else "live",
        total_events=db.scalar(select(func.count()).select_from(Event)) or 0,
        unique_ips=db.scalar(select(func.count(distinct(Event.src_ip)))) or 0,
        events_last_24h=db.scalar(select(func.count()).where(Event.ts >= since)) or 0,
        by_service=by_service,
    )


@router.get("/top-usernames", response_model=list[CountItem])
def top_usernames(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    stmt = (
        select(Event.username, func.count().label("n"))
        .where(Event.username.is_not(None))
        .group_by(Event.username)
        .order_by(func.count().desc())
        .limit(limit)
    )
    return [CountItem(value=u, count=n) for u, n in db.execute(stmt).all()]


@router.get("/timeline", response_model=list[TimelinePoint])
def timeline(db: Session = Depends(get_db)):
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    buckets = {now - timedelta(hours=h): 0 for h in range(23, -1, -1)}
    for (ts,) in db.execute(select(Event.ts).where(Event.ts >= now - timedelta(hours=23))):
        key = as_utc(ts).replace(minute=0, second=0, microsecond=0)
        if key in buckets:
            buckets[key] += 1
    return [TimelinePoint(hour=h, count=c) for h, c in buckets.items()]


@router.get("/alerts", response_model=list[AlertOut])
def alerts(db: Session = Depends(get_db)):
    found = detect(_recent_events(db))
    return [AlertOut(**{**a.__dict__, "src_ip": mask_ip(a.src_ip)}) for a in found]


@router.get("/recommendations", response_model=list[RecommendationOut])
def recommendations(db: Session = Depends(get_db)):
    rows = db.execute(
        select(Event.username, func.count())
        .where(Event.username.is_not(None))
        .group_by(Event.username)
    ).all()
    recs = recommend(dict(rows), detect(_recent_events(db)))
    return [RecommendationOut(**r.__dict__) for r in recs]
