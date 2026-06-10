from fastapi import APIRouter, Depends
from sqlalchemy import String, cast
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import IOC, IOCType, User
from ..schemas import IOCOut
from ._helpers import ioc_out

router = APIRouter(prefix="/api/search", tags=["search"])


@router.get("", response_model=list[IOCOut])
def search(
    q: str | None = None,
    type: IOCType | None = None,
    country: str | None = None,
    asn: str | None = None,
    malware_family: str | None = None,
    tag: str | None = None,
    min_score: float | None = None,
    max_score: float | None = None,
    match: str = "partial",  # exact | partial | wildcard
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = db.query(IOC)
    if q:
        if match == "exact":
            query = query.filter(IOC.value == q)
        elif match == "wildcard":
            query = query.filter(IOC.value.like(q.replace("*", "%")))
        else:
            query = query.filter(IOC.value.ilike(f"%{q}%"))
    if type:
        query = query.filter(IOC.type == type)
    if country:
        query = query.filter(IOC.country == country)
    if asn:
        query = query.filter(IOC.asn == asn)
    if malware_family:
        query = query.filter(IOC.malware_family.ilike(f"%{malware_family}%"))
    if tag:
        # Tags are stored as a JSON array; match the quoted element inside the
        # serialised JSON so multi-tag IOCs are found on SQLite and Postgres alike.
        query = query.filter(cast(IOC.tags, String).like(f'%"{tag}"%'))
    if min_score is not None:
        query = query.filter(IOC.threat_score >= min_score)
    if max_score is not None:
        query = query.filter(IOC.threat_score <= max_score)
    return [ioc_out(r) for r in query.order_by(IOC.threat_score.desc()).limit(500).all()]
