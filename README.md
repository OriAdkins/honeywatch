# HoneyWatch

A security dashboard built on honeypot data: ingest hostile traffic, detect attack patterns
(mapped to MITRE ATT&CK), and turn them into hardening recommendations.

![CI](https://github.com/OriAdkins/honeywatch/actions/workflows/ci.yml/badge.svg)

**Stack:** Python 3.12 · FastAPI · SQLAlchemy 2 · PostgreSQL · vanilla JS · Docker · GitHub Actions

## Features
- Authenticated batch ingest API with strict validation
- Detection rules: brute force (T1110.001), credential stuffing (T1110.004), web scanning (T1595.002)
- Recommendation engine (e.g. "63% of attempts target root → disable root login")
- Public read-only dashboard with masked IPs, rate limiting, strict CSP
- Demo mode with clearly labelled synthetic data
- CI: lint + security lint (ruff/bandit rules), tests with coverage gate, `pip-audit`, Trivy image scan, CodeQL, Dependabot

## Run locally (no Docker)
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
export HONEYWATCH_DEMO_MODE=true HONEYWATCH_INGEST_API_KEY=dev-key   # PowerShell: $env:NAME="value"
python -m scripts.seed_demo --count 3000
uvicorn app.main:app --reload
```
Open http://localhost:8000 (API docs at /docs in dev).

## Run with Docker
```bash
cp .env.example .env        # then edit the secrets; HONEYWATCH_DOMAIN=localhost for local use
docker compose up --build   # https://localhost (self-signed cert)
```

## Tests
```bash
pytest --cov=app
```

## Send an event
```bash
curl -X POST localhost:8000/api/v1/events -H "X-API-Key: $HONEYWATCH_INGEST_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"events":[{"ts":"2026-01-01T00:00:00Z","src_ip":"203.0.113.9","service":"ssh","username":"root","password":"toor"}]}'
```

## Deploy publicly
- **Demo (synthetic data, free):** one-click Render Blueprint in [render.yaml](render.yaml).
- **Live:** dashboard behind Caddy (automatic HTTPS) plus a separate Cowrie honeypot VPS running
  [collector/ship_cowrie.py](collector/ship_cowrie.py).

Both are covered step by step in [docs/DEPLOY.md](docs/DEPLOY.md).

## Docs
- [Deployment guide](docs/DEPLOY.md)
- [Architecture & roadmap](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
