"""Fill the database with SYNTHETIC events so the dashboard can be demoed without live data.

    python -m scripts.seed_demo --count 3000

Run with HONEYWATCH_DEMO_MODE=true so the UI labels the data as a demo.
"""

import argparse
import random
from datetime import UTC, datetime, timedelta

from app.db import Base, get_engine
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=3000)
    args = parser.parse_args()
    rng = random.Random(42)
    now = datetime.now(UTC)
    # TEST-NET ranges (RFC 5737) so no real addresses are ever shown in the demo.
    ips = [f"203.0.113.{i}" for i in range(1, 60)] + [f"198.51.100.{i}" for i in range(1, 60)]
    engine = get_engine()
    Base.metadata.create_all(engine)
    from sqlalchemy.orm import Session

    with Session(engine) as db:
        for _ in range(args.count):
            ip = (
                rng.choice(ips[:8]) if rng.random() < 0.5 else rng.choice(ips)
            )  # a few noisy actors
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
        db.commit()
    print(f"Seeded {args.count} synthetic events.")


if __name__ == "__main__":
    main()
