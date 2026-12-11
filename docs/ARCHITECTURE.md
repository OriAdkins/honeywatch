# Architecture

```
 attackers ──► honeypot VPS (Cowrie SSH + fake web login)
                     │  JSON events, X-API-Key
                     ▼
              POST /api/v1/events ──► validate ──► Postgres
                                                     │
 browser ◄── static dashboard ◄── GET /api/v1/stats/* ┘
                                   (masked, rate-limited, read-only)
                                   │
                           detection rules ──► alerts (MITRE ATT&CK IDs)
                           recommendations engine
```

- `app/services/detection.py` – pure functions, no I/O, unit-tested.
- `app/services/recommendations.py` – turns stats + alerts into hardening advice.
- `app/services/classification.py` – labels each event with an attack type for the dashboard.
- `collector/ship_cowrie.py` – runs on the honeypot host; tails Cowrie's JSON log and posts batches to the ingest API.
- `app/services/demo.py` – synthetic data so the site always has something to show (`demo_mode` labels it clearly). Seeded once via `scripts/seed_demo.py`, or hourly with `demo_autoseed` on throwaway demo hosts.

## Roadmap
1. ✅ API, detection, recommendations, static dashboard, Docker, CI
2. Deploy demo (synthetic data) to a free PaaS
3. Deploy real honeypot on a small VPS and ship events to the API
4. GeoIP/ASN enrichment, attack map, Alembic migrations
5. Write-up: "What I learned from N days of real attacks"
