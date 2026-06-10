"""IOC correlation engine.

Builds relationships between indicators based on enrichment data and shared
attributes. Relationship types follow the spec (resolves_to, hosts,
communicates_with, associated_with, ...).
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import IOC, IOCType, Relationship


def _link(db: Session, source_id: int, target_id: int, rel_type: str) -> None:
    if source_id == target_id:
        return
    exists = (
        db.query(Relationship)
        .filter_by(source_ioc_id=source_id, target_ioc_id=target_id, relationship_type=rel_type)
        .first()
    )
    if not exists:
        db.add(Relationship(source_ioc_id=source_id, target_ioc_id=target_id, relationship_type=rel_type))


def correlate(db: Session, ioc: IOC) -> int:
    """Create relationships for ``ioc`` against existing IOCs. Returns count added."""
    before = db.query(Relationship).count()
    enr = ioc.enrichment.data if ioc.enrichment else {}

    # Domain/URL -> resolved IP via DNS A records or related domains.
    if ioc.type == IOCType.domain:
        a_records = (enr.get("dns_records") or {}).get("A", [])
        for ip in a_records:
            target = db.query(IOC).filter(IOC.value == ip, IOC.type == IOCType.ipv4).first()
            if target:
                _link(db, ioc.id, target.id, "resolves_to")

    # IP hosts related domains.
    if ioc.type == IOCType.ipv4:
        for dom in enr.get("related_domains", []):
            target = db.query(IOC).filter(IOC.value == dom, IOC.type == IOCType.domain).first()
            if target:
                _link(db, ioc.id, target.id, "hosts")

    # Email -> domain.
    if ioc.type == IOCType.email and "@" in ioc.value:
        domain = ioc.value.split("@")[-1]
        target = db.query(IOC).filter(IOC.value == domain, IOC.type == IOCType.domain).first()
        if target:
            _link(db, ioc.id, target.id, "associated_with")

    # Shared malware family -> communicates_with / associated_with.
    if ioc.malware_family:
        peers = (
            db.query(IOC)
            .filter(IOC.malware_family == ioc.malware_family, IOC.id != ioc.id)
            .limit(25)
            .all()
        )
        for peer in peers:
            _link(db, ioc.id, peer.id, "associated_with")

    db.commit()
    return db.query(Relationship).count() - before
