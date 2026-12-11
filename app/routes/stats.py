from collections import Counter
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
from app.services.classification import classify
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


@router.get("/attack-types", response_model=list[CountItem])
def attack_types(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    # Group in SQL first so classification runs once per distinct (service, path) shape.
    rows = db.execute(
        select(Event.service, Event.path, Event.username.is_not(None), func.count()).group_by(
            Event.service, Event.path, Event.username.is_not(None)
        )
    ).all()
    counts: Counter[str] = Counter()
    for service, path, has_user, n in rows:
        counts[classify(service, path, "" if has_user else None)] += n
    return [CountItem(value=v, count=n) for v, n in counts.most_common(limit)]


@router.get("/top-countries", response_model=list[CountItem])
def top_countries(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    stmt = (
        select(Event.country, func.count())
        .where(Event.country.is_not(None))
        .group_by(Event.country)
        .order_by(func.count().desc())
        .limit(limit)
    )
    return [CountItem(value=c, count=n) for c, n in db.execute(stmt).all()]


@router.get("/top-sources", response_model=list[CountItem])
def top_sources(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db)):
    # Aggregate after masking so the public view ranks networks, never individual addresses.
    counts: Counter[str] = Counter()
    for ip, n in db.execute(select(Event.src_ip, func.count()).group_by(Event.src_ip)):
        counts[mask_ip(ip)] += n
    return [CountItem(value=v, count=n) for v, n in counts.most_common(limit)]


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
