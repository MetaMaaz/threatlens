"""Public-demo safety layer.

ThreatLens is an attacker-facing intelligence tool, so the public portfolio
demo runs with ``DEMO_MODE=true``. That enables three guards used across the
routers:

* :func:`block_in_demo` — a FastAPI dependency that refuses destructive actions
  (deleting IOCs, creating/deleting users) with a friendly 403.
* :func:`enforce_ioc_cap` — keeps the (ephemeral, reseeded) dataset from being
  used to exhaust storage.
* :func:`defang` / :func:`defang_dict` — neutralise indicators so nothing
  rendered or exported is clickable/resolvable.

None of these change behaviour when ``DEMO_MODE`` is false, so local
development and Docker runs are unaffected.
"""
from __future__ import annotations

import re

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from .config import settings
from .models import IOC

_DEMO_BLOCK_MSG = (
    "This action is disabled in the public demo. "
    "Clone the repo and run it locally for full read/write access."
)


def block_in_demo() -> None:
    """Dependency: reject the request when running as a public demo."""
    if settings.demo_mode:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=_DEMO_BLOCK_MSG)


def ioc_ceiling() -> int:
    return settings.demo_max_total_iocs if settings.demo_mode else settings.max_total_iocs


def enforce_ioc_cap(db: Session, *, adding: int = 1) -> None:
    """Reject writes that would grow the dataset past the configured ceiling."""
    ceiling = ioc_ceiling()
    if db.query(IOC).count() + adding > ceiling:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Demo dataset is capped at {ceiling} IOCs. "
                   "It resets when the service restarts.",
        )


def import_row_cap() -> int:
    return settings.demo_max_import_rows if settings.demo_mode else settings.max_import_rows


# ---- Defanging -------------------------------------------------------------

_SCHEME_RE = re.compile(r"(?i)\b(https?|ftp)://")


def defang(value: str | None) -> str | None:
    """Render an indicator non-actionable.

    ``http://evil.com/x`` -> ``hxxp://evil[.]com/x`` and
    ``a@evil.com`` -> ``a[at]evil[.]com``. Hashes (no dots/@) pass through.
    """
    if not value:
        return value
    out = _SCHEME_RE.sub(lambda m: m.group(1).lower().replace("t", "x", 1) + "://", value)
    out = out.replace("://", "__SCHEME__")
    out = out.replace(".", "[.]").replace("@", "[at]")
    return out.replace("__SCHEME__", "://")


# Keys whose values are themselves indicators and should be defanged in exports.
_DEFANG_KEYS = {"value", "indicator", "domain", "url", "related_domains",
                "redirect_chain", "dns_records"}


def defang_dict(data: dict) -> dict:
    """Deep-defang indicator-bearing fields of an enrichment/report dict."""
    out: dict = {}
    for k, v in data.items():
        if k in _DEFANG_KEYS:
            out[k] = _defang_value(v)
        else:
            out[k] = v
    return out


def _defang_value(v):
    if isinstance(v, str):
        return defang(v)
    if isinstance(v, list):
        return [_defang_value(i) for i in v]
    if isinstance(v, dict):
        return {k: _defang_value(i) for k, i in v.items()}
    return v
