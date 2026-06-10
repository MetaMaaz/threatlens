"""High-level IOC lifecycle: create -> enrich -> score -> correlate -> alert."""
from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from .engines import alerting, correlation, scoring
from .engines.validation import detect_type, validate
from .feeds.enrichment import enrich
from .models import Enrichment, IOC, Investigation, InvestigationStatus, Severity
from .schemas import IOCCreate


def _severity_from_score(score: float) -> Severity:
    level = scoring.risk_level(score)
    return {"Low": Severity.low, "Medium": Severity.medium,
            "High": Severity.high, "Critical": Severity.critical}[level]


def process_ioc(db: Session, ioc: IOC) -> IOC:
    """Run enrichment, scoring, correlation and alerting for an IOC."""
    result = enrich(ioc.value, ioc.type)

    enr = ioc.enrichment or Enrichment(ioc_id=ioc.id)
    enr.data = result["data"]
    enr.providers = result["providers"]
    if not ioc.enrichment:
        db.add(enr)

    ioc.feed_count = result["feed_count"]
    ioc.malware_family = result["malware_family"]
    ioc.country = result["country"]
    ioc.asn = result["asn"]

    ioc.threat_score = scoring.calculate_threat_score(
        scoring.ScoreInputs(
            reputation=result["reputation"],
            feed_count=result["feed_count"],
            confidence=ioc.confidence_score,
            historical_sightings=ioc.sighting_count,
            malware_associated=bool(result["malware_family"]),
        )
    )
    ioc.severity = _severity_from_score(ioc.threat_score)
    db.commit()
    db.refresh(ioc)

    correlation.correlate(db, ioc)
    alerting.evaluate(db, ioc)
    db.refresh(ioc)
    return ioc


def create_ioc(db: Session, payload: IOCCreate, *, source: str | None = None) -> IOC:
    value = payload.value.strip()
    ioc_type = payload.type or detect_type(value)
    if ioc_type is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail=f"Could not determine IOC type for '{value}'.")
    if not validate(value, ioc_type):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail=f"'{value}' is not a valid {ioc_type.value}.")

    existing = db.query(IOC).filter(IOC.value == value, IOC.type == ioc_type).first()
    if existing:
        existing.sighting_count += 1
        db.commit()
        return process_ioc(db, existing)

    ioc = IOC(
        value=value,
        type=ioc_type,
        source=source or payload.source,
        confidence_score=payload.confidence_score,
        description=payload.description,
        tags=payload.tags,
        sighting_count=1,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    db.add(Investigation(ioc_id=ioc.id, status=InvestigationStatus.new))
    db.commit()
    return process_ioc(db, ioc)
