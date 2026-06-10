# Architecture

ThreatLens is a two-tier application: a FastAPI backend that owns all logic and
persistence, and a React single-page app that consumes the REST API.

## Request lifecycle: adding an IOC

1. **Validation** (`engines/validation.py`) — the raw value is type-detected and
   format-validated. Invalid values are rejected with `422` before any work.
2. **Persistence** — a new `IOC` row is created (or an existing one's sighting
   count is incremented), and a linked `Investigation` is opened.
3. **Enrichment** (`feeds/enrichment.py`) — the orchestrator queries the mock
   provider and any configured live feeds, then normalises the result into
   `data`, `providers`, `reputation`, `feed_count`, `malware_family`,
   `country` and `asn`.
4. **Scoring** (`engines/scoring.py`) — the weighted model produces a 0–100
   threat score and derives the severity/risk level.
5. **Correlation** (`engines/correlation.py`) — typed relationships are created
   against existing indicators (DNS resolution, hosting, shared malware family,
   email→domain).
6. **Alerting** (`engines/alerting.py`) — alert rules are evaluated and any
   triggered alerts persisted.

This pipeline lives in `services.process_ioc()` and runs on create and on any
update that affects scoring (e.g. a confidence change).

## Layered design

- **Routers** (`app/routers/`) — thin HTTP layer; auth, request/response models,
  status codes. No business logic.
- **Services** (`app/services.py`) — orchestrates the engines for the IOC
  lifecycle.
- **Engines** (`app/engines/`) — pure, unit-tested domain logic (validation,
  scoring, correlation, alerting).
- **Feeds** (`app/feeds/`) — pluggable enrichment providers behind one
  orchestrator, so live feeds are optional and degrade gracefully to mock data.
- **Models / Schemas** — SQLAlchemy ORM for persistence, Pydantic for the API
  contract; the two are deliberately separate.

## Cross-cutting concerns

- **Auth & RBAC** — `deps.get_current_user` validates the JWT and loads the
  user; `deps.require_admin` gates administrator routes.
- **Rate limiting** — SlowAPI middleware applies a global default limit.
- **Audit logging** — `audit.log_action` records security-relevant events to the
  `audit_logs` table.

## Why these choices

- **SQLite default, Postgres-ready** — a single `DATABASE_URL` switches engines;
  SQLite keeps the clone-and-run experience friction-free, Postgres is a
  one-line change for production.
- **Mock-first enrichment** — deterministic, network-free enrichment means the
  platform is always demonstrable and tests are hermetic, while real feeds plug
  in without code changes.
- **Self-contained SVG graph** — avoids a heavy graph dependency while still
  giving an interactive, clickable threat graph.
