from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..audit import log_action
from ..database import get_db
from ..deps import get_current_user
from ..models import IOC, Investigation, Relationship, User
from ..schemas import AlertOut, InvestigationOut, InvestigationUpdate, RelationshipOut
from ._helpers import ioc_detail

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


@router.get("", response_model=list[InvestigationOut])
def list_investigations(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Investigation).order_by(Investigation.updated_at.desc()).all()


@router.get("/{ioc_id}")
def investigation_workspace(ioc_id: int, db: Session = Depends(get_db),
                            user: User = Depends(get_current_user)):
    ioc = db.get(IOC, ioc_id)
    if not ioc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="IOC not found")
    rels = (
        db.query(Relationship)
        .filter((Relationship.source_ioc_id == ioc_id) | (Relationship.target_ioc_id == ioc_id))
        .all()
    )
    return {
        "ioc": ioc_detail(ioc).model_dump(),
        "investigation": InvestigationOut.model_validate(ioc.investigation).model_dump() if ioc.investigation else None,
        "alerts": [AlertOut.model_validate(a).model_dump() for a in ioc.alerts],
        "relationships": [RelationshipOut.model_validate(r).model_dump() for r in rels],
    }


@router.patch("/{ioc_id}", response_model=InvestigationOut)
def update_investigation(ioc_id: int, payload: InvestigationUpdate, request: Request,
                         db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    inv = db.query(Investigation).filter(Investigation.ioc_id == ioc_id).first()
    if not inv:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    data = payload.model_dump(exclude_unset=True)
    if "analyst" not in data:
        inv.analyst = user.username
    for field, val in data.items():
        setattr(inv, field, val)
    db.commit()
    db.refresh(inv)
    log_action(db, username=user.username, action="investigation_update",
               detail=f"ioc={ioc_id} status={inv.status.value}",
               ip_address=request.client.host if request.client else None)
    return inv
