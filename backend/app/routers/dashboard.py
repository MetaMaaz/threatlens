import datetime as dt
from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import Alert, IOC, Severity, User
from ..schemas import DashboardStats

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats", response_model=DashboardStats)
def stats(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    iocs = db.query(IOC).all()
    today = dt.datetime.now(dt.timezone.utc).date()

    type_dist = Counter(i.type.value for i in iocs)
    sev_dist = Counter(i.severity.value for i in iocs)
    country_dist = Counter(i.country for i in iocs if i.country)

    # 14-day trend.
    trend = []
    for n in range(13, -1, -1):
        day = today - dt.timedelta(days=n)
        count = sum(1 for i in iocs if i.created_at.date() == day)
        trend.append({"date": day.isoformat(), "count": count})

    return DashboardStats(
        total_iocs=len(iocs),
        high_risk_iocs=sum(1 for i in iocs if i.threat_score > 50),
        critical_alerts=db.query(Alert).filter(Alert.severity == Severity.critical,
                                               Alert.acknowledged.is_(False)).count(),
        new_iocs_today=sum(1 for i in iocs if i.created_at.date() == today),
        active_feeds=max((i.feed_count for i in iocs), default=0),
        ioc_type_distribution=dict(type_dist),
        severity_breakdown=dict(sev_dist),
        top_countries=dict(country_dist.most_common(10)),
        threat_trend=trend,
    )
