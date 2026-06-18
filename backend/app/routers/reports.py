import csv
import io
import json
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session

from ..audit import log_action
from ..config import settings
from ..database import get_db
from ..demo import defang
from ..deps import get_current_user
from ..engines import scoring
from ..models import IOC, User

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _safe(value):
    """Defang indicators in exported artifacts when running as a public demo."""
    return defang(value) if settings.demo_mode else value


def _ioc_dict(ioc: IOC) -> dict:
    return {
        "value": _safe(ioc.value), "type": ioc.type.value, "source": ioc.source,
        "severity": ioc.severity.value, "threat_score": ioc.threat_score,
        "risk_level": scoring.risk_level(ioc.threat_score), "confidence": ioc.confidence_score,
        "malware_family": ioc.malware_family, "country": ioc.country, "asn": ioc.asn,
        "tags": ioc.tags, "created_at": ioc.created_at.isoformat(),
    }


@router.get("/iocs.json")
def export_json(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(IOC).order_by(IOC.threat_score.desc()).all()
    return [_ioc_dict(r) for r in rows]


@router.get("/iocs.csv")
def export_csv(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(IOC).order_by(IOC.threat_score.desc()).all()
    buf = io.StringIO()
    fields = ["value", "type", "source", "severity", "threat_score", "risk_level",
              "confidence", "malware_family", "country", "asn", "created_at"]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow(_ioc_dict(r))
    buf.seek(0)
    return StreamingResponse(buf, media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=threatlens_iocs.csv"})


@router.get("/ioc/{ioc_id}.pdf")
def export_ioc_pdf(ioc_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    ioc = db.get(IOC, ioc_id)
    if not ioc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="IOC not found")
    pdf_bytes = _render_pdf(ioc)
    log_action(db, username=user.username, action="report_generate", detail=f"ioc={ioc_id}")
    return Response(content=pdf_bytes, media_type="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=ioc_{ioc_id}_report.pdf"})


def _render_pdf(ioc: IOC) -> bytes:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.units import inch
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    w, h = letter
    y = h - inch

    c.setFont("Helvetica-Bold", 18)
    c.drawString(inch, y, "ThreatLens IOC Report")
    y -= 28
    c.setFont("Helvetica", 11)
    rows = [
        ("Indicator", _safe(ioc.value)), ("Type", ioc.type.value),
        ("Threat Score", f"{ioc.threat_score} ({scoring.risk_level(ioc.threat_score)})"),
        ("Severity", ioc.severity.value), ("Confidence", str(ioc.confidence_score)),
        ("Source", ioc.source), ("Malware Family", ioc.malware_family or "-"),
        ("Country", ioc.country or "-"), ("ASN", ioc.asn or "-"),
        ("Tags", ", ".join(ioc.tags) if ioc.tags else "-"),
        ("Created", ioc.created_at.isoformat()),
    ]
    for label, value in rows:
        c.setFont("Helvetica-Bold", 11)
        c.drawString(inch, y, f"{label}:")
        c.setFont("Helvetica", 11)
        c.drawString(inch + 1.6 * inch, y, str(value)[:80])
        y -= 18

    if ioc.enrichment and ioc.enrichment.data:
        y -= 10
        c.setFont("Helvetica-Bold", 13)
        c.drawString(inch, y, "Enrichment")
        y -= 20
        c.setFont("Helvetica", 10)
        for k, v in list(ioc.enrichment.data.items())[:18]:
            c.drawString(inch, y, f"- {k}: {str(v)[:75]}")
            y -= 14
            if y < inch:
                c.showPage()
                y = h - inch
    c.showPage()
    c.save()
    return buf.getvalue()


@router.get("/intelligence")
def intelligence_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Aggregate threat-intelligence report: trends, top threats, feed stats."""
    iocs = db.query(IOC).all()
    return {
        "total_iocs": len(iocs),
        "top_threats": [_ioc_dict(i) for i in sorted(iocs, key=lambda x: x.threat_score, reverse=True)[:10]],
        "by_type": dict(Counter(i.type.value for i in iocs)),
        "by_severity": dict(Counter(i.severity.value for i in iocs)),
        "top_malware_families": dict(Counter(i.malware_family for i in iocs if i.malware_family).most_common(10)),
        "top_countries": dict(Counter(i.country for i in iocs if i.country).most_common(10)),
    }
