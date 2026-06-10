# API Reference

Base URL: `http://localhost:8000`. Interactive docs (Swagger UI) at `/docs`,
ReDoc at `/redoc`. All `/api/*` routes except `/api/health` and
`/api/auth/login` require a `Bearer` JWT.

## Authentication

### `POST /api/auth/login`
Form-encoded `username` and `password`. Returns:
```json
{ "access_token": "<jwt>", "token_type": "bearer", "role": "admin", "username": "admin" }
```
Send the token on subsequent requests:
```
Authorization: Bearer <jwt>
```

### `GET /api/auth/me`
Returns the current user.

## IOCs

| Method | Path | Body / Query | Notes |
|---|---|---|---|
| GET | `/api/iocs?skip=&limit=` | — | List, ranked by threat score |
| POST | `/api/iocs` | `{value, type?, source?, confidence_score?, description?, tags?}` | `type` auto-detected if omitted; runs full enrichment pipeline |
| GET | `/api/iocs/{id}` | — | Detail incl. enrichment |
| PATCH | `/api/iocs/{id}` | `{severity?, confidence_score?, description?, tags?}` | Re-scores |
| DELETE | `/api/iocs/{id}` | — | |
| GET | `/api/iocs/{id}/relationships` | — | |
| POST | `/api/iocs/import/csv` | multipart file | columns: `value,source,description,tags` |
| POST | `/api/iocs/import/json` | multipart file | array or `{"iocs":[...]}` |

Example:
```bash
curl -X POST localhost:8000/api/iocs \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"value":"45.155.205.233"}'
```

## Search
### `GET /api/search`
Query params: `q`, `type`, `country`, `asn`, `malware_family`, `tag`,
`min_score`, `max_score`, `match` (`exact|partial|wildcard`).

## Dashboard
### `GET /api/dashboard/stats`
Totals, high-risk count, critical alerts, new-today, active feeds, and
distributions for type, severity, country and a 14-day trend.

## Threat graph
### `GET /api/graph?ioc_id=`
Returns `{nodes, edges}`. With `ioc_id`, returns that node's neighbourhood;
otherwise a capped full graph.

## Investigations
| Method | Path | Notes |
|---|---|---|
| GET | `/api/investigations` | List investigations |
| GET | `/api/investigations/{ioc_id}` | Full workspace: ioc, investigation, alerts, relationships |
| PATCH | `/api/investigations/{ioc_id}` | `{status?, notes?, analyst?}` |

## Alerts
| Method | Path | Notes |
|---|---|---|
| GET | `/api/alerts?acknowledged=` | List |
| POST | `/api/alerts/{id}/acknowledge` | Acknowledge |

## Reports
| Method | Path | Returns |
|---|---|---|
| GET | `/api/reports/iocs.json` | All IOCs as JSON |
| GET | `/api/reports/iocs.csv` | CSV download |
| GET | `/api/reports/ioc/{id}.pdf` | Per-IOC PDF |
| GET | `/api/reports/intelligence` | Aggregate summary |

## Users (admin only)
| Method | Path | Notes |
|---|---|---|
| GET | `/api/users` | List users |
| POST | `/api/users` | `{username,email,password,role}` |
| DELETE | `/api/users/{id}` | |
| GET | `/api/users/audit-logs?limit=` | Audit trail |

## Status codes
`200/201` success · `204` deleted · `401` unauthenticated ·
`403` forbidden (RBAC) · `404` not found · `409` conflict ·
`422` validation error · `429` rate limited.
