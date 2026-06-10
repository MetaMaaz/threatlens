"""Alerting engine.

Evaluates alert rules against an IOC after enrichment/scoring and persists
alerts. Rules follow the spec:
  - high_risk: threat_score > 85
  - multi_feed: IOC found in multiple feeds
  - malware_association: linked to a known malware family
  - repeat_sightings: repeatedly seen in investigations
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import Alert, IOC, Severity


def _add(db: Session, ioc: IOC, rule: str, severity: Severity, description: str) -> None:
    exists = db.query(Alert).filter_by(ioc_id=ioc.id, rule=rule).first()
    if not exists:
        db.add(Alert(ioc_id=ioc.id, rule=rule, severity=severity, description=description))


def evaluate(db: Session, ioc: IOC) -> list[str]:
    """Evaluate all rules; return list of triggered rule names."""
    triggered: list[str] = []

    if ioc.threat_score > 85:
        _add(db, ioc, "high_risk", Severity.critical,
             f"High-risk indicator: threat score {ioc.threat_score} exceeds 85.")
        triggered.append("high_risk")

    if ioc.feed_count > 1:
        _add(db, ioc, "multi_feed", Severity.high,
             f"Indicator appears in {ioc.feed_count} threat feeds.")
        triggered.append("multi_feed")

    if ioc.malware_family:
        _add(db, ioc, "malware_association", Severity.high,
             f"Indicator linked to known malware family: {ioc.malware_family}.")
        triggered.append("malware_association")

    if ioc.sighting_count >= 3:
        _add(db, ioc, "repeat_sightings", Severity.medium,
             f"Indicator seen {ioc.sighting_count} times across investigations.")
        triggered.append("repeat_sightings")

    db.commit()
    return triggered
