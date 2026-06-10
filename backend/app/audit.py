"""Audit logging helper."""
from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditLog


def log_action(db: Session, *, username: str | None, action: str, detail: str | None = None,
               ip_address: str | None = None) -> None:
    db.add(AuditLog(username=username, action=action, detail=detail, ip_address=ip_address))
    db.commit()
