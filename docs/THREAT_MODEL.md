# Threat Model – HoneyWatch

HoneyWatch ingests hostile data from the internet and displays it publicly, so the app itself is the target.

## Assets
- Integrity of stored events and of the public dashboard
- Availability of the public API
- The ingest API key and database credentials
- Captured credentials (attackers occasionally type real passwords into honeypots)

## Trust boundaries
1. Internet → public read API / static frontend (untrusted clients)
2. Honeypot collector → ingest API (semi-trusted, authenticated by API key)
3. API container → database (private network only)

## Threats and mitigations (STRIDE)

| Threat | Example | Mitigation | Where |
|---|---|---|---|
| **S**poofing | Fake events injected to poison stats | `X-API-Key` on ingest, constant-time compare, fail closed if unset | `app/security.py` |
| **T**ampering | SQL injection via username field | SQLAlchemy parameterised queries only; Pydantic validation | `app/models.py`, `app/schemas.py` |
| **T**ampering / XSS | Username like `<script>…` rendered in dashboard | Frontend uses `textContent` only; strict CSP (`script-src 'self'`) | `frontend/app.js`, middleware |
| **R**epudiation | Who sent which batch? | *Planned:* ingest audit log with collector ID | – |
| **I**nformation disclosure | Leaking attacker IPs or captured passwords | Public API masks IPs and never returns passwords; schemas whitelist output fields | tests: `test_public_api_never_exposes_passwords_or_full_ips` |
| **I**nformation disclosure | API docs / schema in prod | `/docs` and `/openapi.json` disabled when `ENVIRONMENT=prod` | `app/main.py` |
| **D**enial of service | Flooding public endpoints | Per-IP rate limit (429); batch size capped at 500; field length clipping; detection query capped at 20k rows | `app/security.py` |
| **E**levation of privilege | Container breakout | Non-root user, read-only filesystem, all capabilities dropped, no-new-privileges | `Dockerfile`, `docker-compose.yml` |
| Supply chain | Vulnerable dependency | Pinned versions, `pip-audit` + Trivy in CI, Dependabot, CodeQL | `.github/` |
| Secrets | Key committed to git | `.env` git-ignored; `.env.example` only; keys via env vars | `.gitignore` |

## Known limitations / future work
- Rate limiter is per-process memory (fine for one container; use Redis or proxy limits when scaling).
- `create_all` instead of migrations; add Alembic.
- The honeypot host itself must be isolated from anything valuable (separate VPS, no shared credentials).
