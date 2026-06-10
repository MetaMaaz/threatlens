from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import IOC, Relationship, User

router = APIRouter(prefix="/api/graph", tags=["graph"])


@router.get("")
def threat_graph(ioc_id: int | None = None, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    """Return nodes + edges for the threat graph. If ioc_id is given, return its
    immediate neighbourhood; otherwise return the full (capped) graph."""
    if ioc_id:
        rels = (
            db.query(Relationship)
            .filter((Relationship.source_ioc_id == ioc_id) | (Relationship.target_ioc_id == ioc_id))
            .all()
        )
        ids = {ioc_id} | {r.source_ioc_id for r in rels} | {r.target_ioc_id for r in rels}
    else:
        rels = db.query(Relationship).limit(500).all()
        ids = {r.source_ioc_id for r in rels} | {r.target_ioc_id for r in rels}
        # include isolated high-risk nodes too
        extra = db.query(IOC).order_by(IOC.threat_score.desc()).limit(100).all()
        ids |= {i.id for i in extra}

    nodes = []
    for i in db.query(IOC).filter(IOC.id.in_(ids)).all():
        nodes.append({
            "id": i.id, "label": i.value, "type": i.type.value,
            "threat_score": i.threat_score, "severity": i.severity.value,
            "malware_family": i.malware_family,
        })
    edges = [{"source": r.source_ioc_id, "target": r.target_ioc_id, "type": r.relationship_type}
             for r in rels]
    return {"nodes": nodes, "edges": edges}
