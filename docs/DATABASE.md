# Database Schema

Default engine is SQLite (`backend/threatlens.db`); set `DATABASE_URL` to a
PostgreSQL DSN for production. Tables are created automatically on startup.

## users
| Column | Type | Notes |
|---|---|---|
| id | int | PK |
| username | str | unique |
| email | str | unique |
| password_hash | str | bcrypt |
| role | enum | `analyst` \| `admin` |
| is_active | bool | |
| created_at | datetime | |

## iocs
| Column | Type | Notes |
|---|---|---|
| id | int | PK |
| value | str | indexed; unique with `type` |
| type | enum | ipv4/ipv6/domain/url/email/md5/sha1/sha256 |
| source | str | origin of the indicator |
| severity | enum | low/medium/high/critical (derived) |
| confidence_score | int | analyst confidence 0–100 |
| threat_score | float | computed 0–100 |
| description | text | |
| tags | json | list of strings |
| feed_count | int | feeds the IOC appears in |
| sighting_count | int | times seen |
| malware_family | str | nullable |
| country, asn | str | nullable, from enrichment |
| created_at, updated_at | datetime | |

## enrichments
`id`, `ioc_id` (FK, unique), `data` (json), `providers` (json), `enriched_at`.

## relationships
`id`, `source_ioc_id` (FK), `target_ioc_id` (FK), `relationship_type`,
`created_at`. Unique on (source, target, type).

## investigations
`id`, `ioc_id` (FK, unique), `status` (enum), `analyst`, `notes`, `updated_at`.

## alerts
`id`, `ioc_id` (FK), `rule`, `severity` (enum), `description`, `acknowledged`,
`created_at`.

## audit_logs
`id`, `username`, `action`, `detail`, `ip_address`, `created_at`.

## Relationships
- `users` is standalone (referenced by audit logs via username).
- `iocs` 1—1 `enrichments`, 1—1 `investigations`, 1—* `alerts`.
- `relationships` is a self-referential edge table over `iocs`.
