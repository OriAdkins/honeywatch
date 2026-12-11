"""SYNTHETIC events so the dashboard can be demoed without live data. Only TEST-NET (RFC 5737)
addresses are used, so no real IP is ever shown. Always pair with demo_mode so the UI labels it."""

import random
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.models import Event

USERS = ["root"] * 8 + ["admin"] * 3 + ["ubuntu", "test", "user", "oracle", "postgres", "pi", "git"]
PASSWORDS = ["123456", "password", "admin", "root", "toor", "qwerty", "letmein"]
PATHS = [
    "/wp-login.php",
    "/.env",
    "/admin",
    "/phpmyadmin",
    "/.git/config",
    "/xmlrpc.php",
    "/cgi-bin/luci",
    "/actuator/env",
    "/login",
    "/backup.zip",
    "/api/v1/users",
    "/shell",
]
COUNTRIES = ["CN", "US", "RU", "BR", "IN", "DE", "NL", "VN", "KR", "FR"]
IPS = [f"203.0.113.{i}" for i in range(1, 60)] + [f"198.51.100.{i}" for i in range(1, 60)]


def seed(db: Session, count: int = 3000, now: datetime | None = None) -> None:
    """Add `count` random events over the last 23h plus one brute-force burst. Doesn't commit."""
    rng = random.Random(42)
    now = now or datetime.now(UTC)
    for _ in range(count):
        ip = rng.choice(IPS[:8]) if rng.random() < 0.5 else rng.choice(IPS)  # a few noisy actors
        ts = now - timedelta(seconds=rng.randint(0, 23 * 3600))
        if rng.random() < 0.8:
            db.add(
                Event(
                    ts=ts,
                    src_ip=ip,
                    service="ssh",
                    username=rng.choice(USERS),
                    password=rng.choice(PASSWORDS),
                    country=rng.choice(COUNTRIES),
                )
            )
        else:
            db.add(
                Event(
                    ts=ts,
                    src_ip=ip,
                    service="http",
                    path=rng.choice(PATHS),
                    user_agent="demo-scanner/1.0",
                    country=rng.choice(COUNTRIES),
                )
            )
    # One obvious brute-force burst so the demo shows a high-severity detection.
    burst_start = now - timedelta(minutes=30)
    for i in range(80):
        db.add(
            Event(
                ts=burst_start + timedelta(seconds=i * 3),
                src_ip="198.51.100.250",
                service="ssh",
                username="root",
                password=rng.choice(PASSWORDS),
                country="CN",
            )
        )


def reseed(db: Session, count: int = 3000) -> None:
    """DELETES ALL EVENTS and replaces them with fresh demo data ending now."""
    db.execute(delete(Event))
    seed(db, count)
    db.commit()
