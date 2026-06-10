# Security Policy

ThreatLens is a portfolio / educational project, but it is built to demonstrate secure engineering practice, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Instead, use GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) on this repository, or email the maintainer. Include reproduction steps and the affected endpoint or component. You can expect an acknowledgement within a few days.

## Scope and known limitations

ThreatLens ships with deliberate demo conveniences that are **not** vulnerabilities in scope:

- Seeded demo credentials (`admin/admin123`, `analyst/analyst123`) and a default `SECRET_KEY` — both are documented as local-evaluation-only and must be overridden via environment variables in any real deployment.
- SQLite as the default datastore — intended for local use; PostgreSQL is supported via `DATABASE_URL`.
- HTTP (no TLS) in the local Docker Compose setup — terminate TLS at a reverse proxy in production.

## Security measures implemented

JWT authentication with expiring tokens, bcrypt password hashing, role-based access control on admin routes, strict Pydantic + custom IOC input validation, per-IP rate limiting, audit logging of security-relevant actions, and secrets supplied exclusively through environment variables.
