"""Fill the database with SYNTHETIC events so the dashboard can be demoed without live data.

    python -m scripts.seed_demo --count 3000

Run with HONEYWATCH_DEMO_MODE=true so the UI labels the data as a demo.
"""

import argparse

from sqlalchemy.orm import Session

from app.db import Base, get_engine
from app.services.demo import seed


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=3000)
    args = parser.parse_args()
    engine = get_engine()
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        seed(db, args.count)
        db.commit()
    print(f"Seeded {args.count} synthetic events.")


if __name__ == "__main__":
    main()
