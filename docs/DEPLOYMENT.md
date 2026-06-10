# Deployment Guide

## Local (Docker Compose) — recommended
```bash
docker compose up --build
```
Backend on `:8000`, frontend on `:5173`. Data persists in the
`threatlens-data` Docker volume.

## Local (manual)
See the root README "Run without Docker" section.

## Configuration
All settings are environment variables (see `backend/.env.example`). Copy it to
`backend/.env` and adjust. Key variables:

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./threatlens.db` | DB connection; use a Postgres DSN in prod |
| `SECRET_KEY` | dev placeholder | JWT signing key — **must** be changed |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Token lifetime |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin`/`admin123` | Seeded admin |
| `ABUSEIPDB_API_KEY` | — | Enable live AbuseIPDB enrichment |
| `VIRUSTOTAL_API_KEY` | — | Enable live VirusTotal enrichment |
| `OTX_API_KEY` | — | Enable live AlienVault OTX enrichment |
| `RATE_LIMIT` | `120/minute` | Global rate limit |

## Production hardening checklist
- [ ] Set a long random `SECRET_KEY` and rotate it.
- [ ] Change/disable the default demo accounts.
- [ ] Point `DATABASE_URL` at managed PostgreSQL.
- [ ] Terminate TLS at a reverse proxy (nginx/Caddy/ALB) and restrict CORS
      origins in `app/main.py`.
- [ ] Run the API under a process manager (e.g. `uvicorn` workers behind
      gunicorn) and set restart policies.
- [ ] Ship audit logs to centralised logging/SIEM.

## Switching to PostgreSQL
```yaml
# docker-compose.yml — add a db service and point the backend at it
environment:
  DATABASE_URL: "postgresql+psycopg2://threatlens:password@db:5432/threatlens"
```
Add `psycopg2-binary` to `backend/requirements.txt`.

## Enabling live threat feeds
Set any of the three feed API keys. ThreatLens detects them at runtime
(`GET /api/health` lists which are active) and layers live data over the mock
baseline; missing or failing providers fall back silently to mock enrichment.
