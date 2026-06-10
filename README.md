# 🛡️ ThreatLens — Threat Intelligence Platform

A Blue-Team Threat Intelligence Platform for collecting, enriching, scoring, correlating and investigating Indicators of Compromise (IOCs). Built as a from-scratch portfolio project to demonstrate SOC analyst workflows, secure API design, and full-stack engineering.

[![CI](https://github.com/MetaMaaz/threatlens/actions/workflows/ci.yml/badge.svg)](https://github.com/MetaMaaz/threatlens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-21%20passing-3fb950)
![License](https://img.shields.io/badge/license-MIT-blue)

---

## Why this project

Threat intelligence platforms sit at the centre of a SOC: analysts feed them indicators, the platform enriches and scores those indicators against multiple feeds, flags the dangerous ones, and helps the analyst run an investigation. ThreatLens reimplements that core loop end-to-end so the workflow is visible in code — type detection and validation, an enrichment engine, a transparent threat-scoring model, a correlation graph, rule-based alerting, RBAC, and audit logging.

It runs with **zero external dependencies or API keys** — enrichment falls back to a deterministic mock provider — so anyone can clone it and have a working platform in one command. Real feeds (AbuseIPDB, VirusTotal, AlienVault OTX) switch on automatically when keys are supplied.

## Quick start

```bash
git clone https://github.com/MetaMaaz/threatlens.git
cd threatlens
docker compose up --build
```

Then open:

| Service | URL |
|---|---|
| Web UI | http://localhost:5173 |
| API + interactive docs (Swagger) | http://localhost:8000/docs |
| Health check | http://localhost:8000/api/health |

**Demo logins** (seeded on first boot):

| Username | Password | Role |
|---|---|---|
| `admin` | `admin123` | Administrator |
| `analyst` | `analyst123` | Analyst |

> The database is seeded with 15 sample indicators (IPs, domains, URLs, hashes, an email and an IPv6 address) plus pre-built relationships so the dashboard and threat graph are populated immediately. To load the sample dataset manually, use **Indicators → Import CSV/JSON** with the files in [`sample_data/`](sample_data).

### Run without Docker

```bash
# Backend
cd backend
pip install -r requirements.txt
python -m app.seed                    # create users + sample data
uvicorn app.main:app --reload         # http://localhost:8000

# Frontend (separate terminal)
cd frontend
npm install
npm run dev                           # http://localhost:5173
```

## Screenshots

<!-- TODO: run `docker compose up --build`, capture the Dashboard, Threat Graph and an IOC
     investigation page, save them to docs/screenshots/, then uncomment:
![Dashboard](docs/screenshots/dashboard.png)
![Threat Graph](docs/screenshots/graph.png)
![Investigation](docs/screenshots/investigation.png)
-->
*Screenshots coming soon — run `docker compose up --build` and open http://localhost:5173 to explore the UI.*

## Features

**IOC management** — Add indicators manually or import via CSV/JSON. Eight IOC types supported (IPv4, IPv6, domain, URL, email, MD5, SHA1, SHA256) with automatic type detection and strict format validation.

**Enrichment engine** — Every new indicator is enriched automatically: geolocation/ASN/ISP and abuse data for IPs, WHOIS/DNS for domains, category/redirect data for URLs, and detection ratio/malware family for hashes. Works offline via a deterministic mock provider; live AbuseIPDB, VirusTotal and OTX feeds activate when API keys are configured.

**Threat scoring** — A transparent weighted model produces a 0–100 score and a Low/Medium/High/Critical risk level:

```
Threat Score = (Reputation × 0.4) + (FeedCount × 0.2)
             + (Confidence × 0.2) + (HistoricalActivity × 0.2)
```

**Correlation engine** — Builds typed relationships between indicators (`resolves_to`, `hosts`, `connected_to`, `associated_with`, …) from enrichment data and shared attributes such as malware family.

**Threat graph** — Interactive, self-contained SVG graph of indicators and their relationships, colour-coded by type and risk; click any node to jump into its investigation.

**Alerting** — Rule-based alerts for high-risk score (>85), multi-feed detection, malware association and repeat sightings.

**Investigation workspace** — Per-indicator page with summary, enrichment, related indicators, alerts, analyst notes and a status workflow (New → Investigating → Confirmed/False-Positive → Closed).

**Dashboard** — Live widgets (total/high-risk IOCs, critical alerts, new today, active feeds) and charts for IOC-type distribution, severity breakdown, top malicious countries and a 14-day threat trend.

**Search** — Filter by value, type, country, ASN, malware family, tag and score range, with exact / partial / wildcard matching.

**Reporting** — Per-IOC PDF reports, plus full-dataset CSV/JSON export and an aggregate intelligence summary.

**Administration** — User management, role-based access control and a full audit log of security-relevant actions.

## Security

Security was a primary design goal. ThreatLens implements:

- **JWT authentication** with expiring tokens (OAuth2 password flow).
- **bcrypt** password hashing (via passlib).
- **Role-Based Access Control** — analyst vs. administrator, enforced with FastAPI dependencies; admin-only routes return `403` for analysts.
- **Strict input validation** — Pydantic schemas on every request, plus dedicated IOC format validators.
- **Rate limiting** on all endpoints (SlowAPI).
- **Audit logging** — logins (success and failure), IOC create/update/delete, investigation changes, report generation and user management are all recorded with username, action, detail and source IP.
- **Secrets via environment** — no credentials committed; see [`backend/.env.example`](backend/.env.example).

> ⚠️ The default demo credentials and `SECRET_KEY` are for local evaluation only. Change them before any real deployment.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  React + TypeScript + Tailwind (Vite)                        │
│  Dashboard · Indicators · Threat Graph · Investigation · Admin│
└───────────────────────────┬─────────────────────────────────┘
                            │ REST / JWT
┌───────────────────────────▼─────────────────────────────────┐
│  FastAPI                                                     │
│  Auth/RBAC · Rate limit · Audit ·  Routers                  │
│  ┌────────────┬────────────┬────────────┬────────────────┐  │
│  │ Validation │ Enrichment │  Scoring   │  Correlation   │  │
│  │  engine    │  engine    │  engine    │  + Alerting    │  │
│  └────────────┴─────┬──────┴────────────┴────────────────┘  │
│                    │                                        │
│      Mock feed  ◄──┴──►  AbuseIPDB · VirusTotal · OTX (opt.)│
└───────────────────────────┬─────────────────────────────────┘
                            │ SQLAlchemy ORM
┌───────────────────────────▼─────────────────────────────────┐
│  SQLite (default) / PostgreSQL                              │
│  users · iocs · enrichments · relationships ·              │
│  investigations · alerts · audit_logs                      │
└─────────────────────────────────────────────────────────────┘
```

More detail in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tech stack

**Backend** — Python · FastAPI · SQLAlchemy 2 · Pydantic v2 · python-jose (JWT) · passlib/bcrypt · SlowAPI · ReportLab · httpx
**Frontend** — React 18 · TypeScript · Vite · Tailwind CSS · Chart.js
**Database** — SQLite out of the box, PostgreSQL-ready via `DATABASE_URL`
**Tooling** — Docker / Docker Compose · pytest

## Project structure

```
threatlens/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI app, middleware, startup
│   │   ├── config.py          # env-driven settings
│   │   ├── models.py          # SQLAlchemy ORM models
│   │   ├── schemas.py         # Pydantic request/response models
│   │   ├── security.py        # JWT + bcrypt
│   │   ├── deps.py            # auth / RBAC dependencies
│   │   ├── services.py        # IOC lifecycle orchestration
│   │   ├── seed.py            # users + sample dataset
│   │   ├── engines/          # validation · scoring · correlation · alerting
│   │   ├── feeds/            # mock + live enrichment providers
│   │   └── routers/         # auth · iocs · search · dashboard · …
│   └── tests/               # pytest: validation · scoring · API · RBAC
├── frontend/
│   └── src/                 # React pages + components
├── sample_data/            # importable CSV / JSON IOC sets
├── docs/                  # architecture · API · database · deployment
└── docker-compose.yml
```

## Testing

```bash
cd backend
pytest -q
```

21 tests cover IOC type detection/validation, the threat-scoring model and risk thresholds, authentication (including disabled-account rejection), RBAC enforcement, the IOC create-and-enrich flow, tag search, and the search/dashboard endpoints. Tests, the frontend type-check/build and the Docker image builds all run in CI on every push (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## API overview

Full reference in [`docs/API.md`](docs/API.md); interactive Swagger UI at `/docs` when running.

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/auth/login` | Obtain a JWT |
| `GET` | `/api/iocs` | List indicators |
| `POST` | `/api/iocs` | Add + auto-enrich an indicator |
| `POST` | `/api/iocs/import/{csv,json}` | Bulk import |
| `GET` | `/api/search` | Advanced search |
| `GET` | `/api/dashboard/stats` | Dashboard metrics |
| `GET` | `/api/graph` | Threat-graph nodes + edges |
| `GET`/`PATCH` | `/api/investigations/{id}` | Investigation workspace |
| `GET` | `/api/alerts` | Alerts |
| `GET` | `/api/reports/ioc/{id}.pdf` | PDF report |
| `GET`/`POST` | `/api/users` *(admin)* | User management |
| `GET` | `/api/users/audit-logs` *(admin)* | Audit log |

## Roadmap

Planned extensions tracked from the original spec's stretch goals: MITRE ATT&CK technique mapping, AI-generated threat summaries, and a threat-hunting assistant that emits Sigma/YARA rules.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see [SECURITY.md](SECURITY.md).

If this project helped you learn how threat intelligence platforms work, consider giving it a ⭐.

## License

MIT — see [LICENSE](LICENSE).
