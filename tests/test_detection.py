from datetime import UTC, datetime, timedelta

from app.models import Event
from app.services.detection import detect
from app.services.recommendations import recommend

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def login(ip, i, user="root", gap=1):
    return Event(ts=T0 + timedelta(seconds=i * gap), src_ip=ip, service="ssh", username=user)


def test_brute_force_detected_within_window():
    alerts = detect([login("1.2.3.4", i) for i in range(10)])
    assert [a.rule for a in alerts] == ["brute_force"]
    assert alerts[0].attack_technique == "T1110.001" and alerts[0].count == 10


def test_slow_attempts_outside_window_not_flagged():
    assert detect([login("1.2.3.4", i, gap=120) for i in range(10)]) == []


def test_high_severity_for_heavy_bursts():
    alerts = detect([login("1.2.3.4", i) for i in range(60)])
    assert alerts[0].severity == "high"


def test_credential_stuffing_by_distinct_usernames():
    evs = [login("5.6.7.8", i, user=f"user{i}", gap=300) for i in range(6)]
    assert [a.rule for a in detect(evs)] == ["credential_stuffing"]


def test_web_scan_detected():
    evs = [
        Event(ts=T0 + timedelta(seconds=i), src_ip="9.9.9.9", service="http", path=f"/p{i}")
        for i in range(8)
    ]
    assert [a.rule for a in detect(evs)] == ["web_scan"]


def test_sources_are_evaluated_independently():
    evs = [login("1.1.1.1", i) for i in range(5)] + [login("2.2.2.2", i) for i in range(5)]
    assert detect(evs) == []  # 10 attempts total, but split across two IPs


def test_recommendations():
    recs = recommend({"root": 80, "admin": 20}, [])
    assert recs[0].title == "Disable direct root SSH login"
    assert recommend({}, [])[0].priority == "low"
