from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.security import mask_ip
from tests.conftest import API_KEY

HEADERS = {"X-API-Key": API_KEY}


def ev(**kw):
    base = {
        "ts": datetime.now(UTC).isoformat(),
        "src_ip": "203.0.113.7",
        "service": "ssh",
        "username": "root",
        "password": "123456",
    }
    return {**base, **kw}


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_security_headers_present(client):
    r = client.get("/healthz")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_ingest_requires_key(client):
    assert client.post("/api/v1/events", json={"events": [ev()]}).status_code == 401
    bad = client.post("/api/v1/events", json={"events": [ev()]}, headers={"X-API-Key": "nope"})
    assert bad.status_code == 401


def test_ingest_disabled_without_configured_key(client):
    client.app.dependency_overrides[get_settings] = lambda: Settings(ingest_api_key=None)
    r = client.post("/api/v1/events", json={"events": [ev()]}, headers=HEADERS)
    assert r.status_code == 503


def test_ingest_and_summary(client):
    r = client.post(
        "/api/v1/events", json={"events": [ev(), ev(src_ip="198.51.100.1")]}, headers=HEADERS
    )
    assert r.status_code == 201 and r.json() == {"accepted": 2}
    s = client.get("/api/v1/stats/summary").json()
    assert s["total_events"] == 2 and s["unique_ips"] == 2 and s["by_service"] == {"ssh": 2}


def test_validation_rejects_bad_input(client):
    bad_ip = client.post(
        "/api/v1/events", json={"events": [ev(src_ip="not-an-ip")]}, headers=HEADERS
    )
    assert bad_ip.status_code == 422
    future = (datetime.now(UTC) + timedelta(days=2)).isoformat()
    assert (
        client.post("/api/v1/events", json={"events": [ev(ts=future)]}, headers=HEADERS).status_code
        == 422
    )
    assert client.post("/api/v1/events", json={"events": []}, headers=HEADERS).status_code == 422
    assert (
        client.post(
            "/api/v1/events", json={"events": [ev(service="ftp")]}, headers=HEADERS
        ).status_code
        == 422
    )


def test_long_credentials_are_truncated_not_rejected(client):
    r = client.post("/api/v1/events", json={"events": [ev(username="A" * 5000)]}, headers=HEADERS)
    assert r.status_code == 201
    top = client.get("/api/v1/stats/top-usernames").json()
    assert len(top[0]["value"]) == 128


def test_public_api_never_exposes_passwords_or_full_ips(client):
    events = [ev(ts=(datetime.now(UTC) - timedelta(seconds=i)).isoformat()) for i in range(15)]
    client.post("/api/v1/events", json={"events": events}, headers=HEADERS)
    body = " ".join(
        client.get(f"/api/v1/stats/{p}").text
        for p in ("summary", "top-usernames", "alerts", "timeline", "top-sources")
    )
    assert "123456" not in body
    assert "203.0.113.7" not in body
    assert "203.0.x.x" in body  # the brute-force alert, masked


def test_alerts_and_recommendations_flow(client):
    events = [ev(ts=(datetime.now(UTC) - timedelta(seconds=i)).isoformat()) for i in range(12)]
    client.post("/api/v1/events", json={"events": events}, headers=HEADERS)
    alerts = client.get("/api/v1/stats/alerts").json()
    assert alerts[0]["rule"] == "brute_force" and alerts[0]["attack_technique"] == "T1110.001"
    titles = [r["title"] for r in client.get("/api/v1/stats/recommendations").json()]
    assert "Disable direct root SSH login" in titles


def test_breakdowns_rank_types_countries_and_masked_sources(client):
    events = [
        ev(country="CN"),
        ev(country="CN", src_ip="203.0.200.9"),
        ev(service="http", username=None, password=None, path="/wp-login.php", country="US"),
        ev(service="http", username=None, password=None, path="/.env", src_ip="198.51.100.1"),
    ]
    client.post("/api/v1/events", json={"events": events}, headers=HEADERS)
    types = client.get("/api/v1/stats/attack-types").json()
    assert types[0] == {"value": "SSH login attempt", "count": 2}
    assert {t["value"] for t in types[1:]} == {"WordPress probe", "Secrets / config exposure"}
    assert client.get("/api/v1/stats/top-countries").json() == [
        {"value": "CN", "count": 2},
        {"value": "US", "count": 1},
    ]
    sources = client.get("/api/v1/stats/top-sources").json()
    # Two different IPs in 203.0/16 collapse into one masked network.
    assert sources == [{"value": "203.0.x.x", "count": 3}, {"value": "198.51.x.x", "count": 1}]


def test_timeline_has_24_buckets(client):
    assert len(client.get("/api/v1/stats/timeline").json()) == 24


def test_rate_limit_returns_429(client):
    client.app.dependency_overrides[get_settings] = lambda: Settings(public_rate_limit_per_minute=3)
    codes = [client.get("/api/v1/stats/summary").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_mask_ip():
    assert mask_ip("203.0.113.7") == "203.0.x.x"
    assert mask_ip("2001:db8::1") == "2001:0db8::x"


def test_demo_reseed_replaces_everything_with_fresh_data():
    from sqlalchemy import create_engine, func, select
    from sqlalchemy.orm import Session

    from app.db import Base
    from app.models import Event, as_utc
    from app.services.demo import reseed

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(Event(ts=datetime(2020, 1, 1, tzinfo=UTC), src_ip="192.0.2.1", service="ssh"))
        db.commit()
        reseed(db, count=100)
        reseed(db, count=100)  # idempotent: still one batch, not two
        assert db.scalar(select(func.count()).select_from(Event)) == 180  # 100 + 80-event burst
        oldest = as_utc(db.scalar(select(func.min(Event.ts))))
        assert datetime.now(UTC) - oldest < timedelta(hours=24)


def test_demo_autoseed_refuses_to_run_unlabelled(monkeypatch):
    import pytest

    from app.main import create_app

    get_settings.cache_clear()
    monkeypatch.setenv("HONEYWATCH_DEMO_AUTOSEED", "true")
    monkeypatch.setenv("HONEYWATCH_DEMO_MODE", "false")
    monkeypatch.setenv("HONEYWATCH_DATABASE_URL", "sqlite://")
    try:
        with pytest.raises(RuntimeError, match="requires HONEYWATCH_DEMO_MODE"):
            with TestClient(create_app()):
                pass
    finally:
        get_settings.cache_clear()
