"""Pure detection rules: events in, alerts out. No I/O, so they are trivial to unit test."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from app.models import Event, as_utc

Severity = Literal["low", "medium", "high"]


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: Severity
    src_ip: str
    count: int
    first_seen: datetime
    last_seen: datetime
    attack_technique: str  # MITRE ATT&CK ID
    description: str


def _max_in_window(times: list[datetime], window: timedelta) -> tuple[int, datetime, datetime]:
    """Largest number of events inside any sliding window (two-pointer scan)."""
    times = sorted(times)
    best, best_span, lo = 0, (times[0], times[0]), 0
    for hi, t in enumerate(times):
        while t - times[lo] > window:
            lo += 1
        if hi - lo + 1 > best:
            best, best_span = hi - lo + 1, (times[lo], t)
    return best, best_span[0], best_span[1]


def detect(
    events: Iterable[Event],
    *,
    brute_threshold: int = 10,
    brute_window: timedelta = timedelta(minutes=10),
    stuffing_distinct_users: int = 5,
    scan_distinct_paths: int = 8,
) -> list[Alert]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_ip[e.src_ip].append(e)

    alerts: list[Alert] = []
    for ip, evs in by_ip.items():
        logins = [e for e in evs if e.username is not None]
        if logins:
            times = [as_utc(e.ts) for e in logins]
            n, first, last = _max_in_window(times, brute_window)
            if n >= brute_threshold:
                alerts.append(
                    Alert(
                        "brute_force",
                        "high" if n >= 5 * brute_threshold else "medium",
                        ip,
                        n,
                        first,
                        last,
                        "T1110.001",
                        f"{n} login attempts within {int(brute_window.total_seconds() // 60)} minutes",
                    )
                )
            distinct = len({e.username for e in logins})
            if distinct >= stuffing_distinct_users:
                alerts.append(
                    Alert(
                        "credential_stuffing",
                        "medium",
                        ip,
                        len(logins),
                        min(times),
                        max(times),
                        "T1110.004",
                        f"{distinct} distinct usernames tried from one source",
                    )
                )
        paths = {e.path for e in evs if e.service == "http" and e.path}
        if len(paths) >= scan_distinct_paths:
            http_times = [as_utc(e.ts) for e in evs if e.service == "http"]
            alerts.append(
                Alert(
                    "web_scan",
                    "low",
                    ip,
                    len(http_times),
                    min(http_times),
                    max(http_times),
                    "T1595.002",
                    f"{len(paths)} distinct URL paths probed (vulnerability scanning)",
                )
            )
    return sorted(alerts, key=lambda a: ({"high": 0, "medium": 1, "low": 2}[a.severity], -a.count))
