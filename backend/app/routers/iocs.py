import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from .. import services
from ..audit import log_action
from ..config import settings
from ..database import get_db
from ..demo import block_in_demo, enforce_ioc_cap, import_row_cap
from ..deps import get_current_user
from ..models import IOC, Relationship, User
from ..schemas import IOCCreate, IOCDetail, IOCOut, IOCUpdate, RelationshipOut
from ._helpers import ioc_detail, ioc_out

router = APIRouter(prefix="/api/iocs", tags=["iocs"])


async def _read_capped(file: UploadFile) -> str:
    """Read an upload, rejecting anything over the configured byte cap.

    Guards against oversized uploads being buffered into memory (DoS).
    """
    limit = settings.max_import_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds {limit} bytes.",
        )
    return data.decode("utf-8", errors="ignore")


@router.get("", response_model=list[IOCOut])
def list_iocs(skip: int = 0, limit: int = 100, db: Session = Depends(get_db),
              user: User = Depends(get_current_user)):
    rows = db.query(IOC).order_by(IOC.threat_score.desc()).offset(skip).limit(min(limit, 500)).all()
    return [ioc_out(r) for r in rows]


@router.post("", response_model=IOCDetail, status_code=status.HTTP_201_CREATED)
def add_ioc(payload: IOCCreate, request: Request, db: Session = Depends(get_db),
            user: User = Depends(get_current_user)):
    enforce_ioc_cap(db)  # ceiling on dataset size (tighter in demo mode)
    ioc = services.create_ioc(db, payload)
    log_action(db, username=user.username, action="ioc_create", detail=f"{ioc.type.value}:{ioc.value}",
               ip_address=request.client.host if request.client else None)
    return ioc_detail(ioc)


@router.get("/{ioc_id}", response_model=IOCDetail)
def get_ioc(ioc_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    ioc = db.get(IOC, ioc_id)
    if not ioc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="IOC not found")
    return ioc_detail(ioc)


@router.patch("/{ioc_id}", response_model=IOCDetail)
def update_ioc(ioc_id: int, payload: IOCUpdate, request: Request, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    ioc = db.get(IOC, ioc_id)
    if not ioc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="IOC not found")
    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(ioc, field, val)
    db.commit()
    ioc = services.process_ioc(db, ioc)  # rescore on confidence change
    log_action(db, username=user.username, action="ioc_update", detail=f"id={ioc_id}",
               ip_address=request.client.host if request.client else None)
    return ioc_detail(ioc)


@router.delete("/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT,
               dependencies=[Depends(block_in_demo)])
def delete_ioc(ioc_id: int, request: Request, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    ioc = db.get(IOC, ioc_id)
    if not ioc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="IOC not found")
    db.delete(ioc)
    db.commit()
    log_action(db, username=user.username, action="ioc_delete", detail=f"id={ioc_id}",
               ip_address=request.client.host if request.client else None)


@router.get("/{ioc_id}/relationships", response_model=list[RelationshipOut])
def ioc_relationships(ioc_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return (
        db.query(Relationship)
        .filter((Relationship.source_ioc_id == ioc_id) | (Relationship.target_ioc_id == ioc_id))
        .all()
    )


@router.post("/import/csv", response_model=dict)
async def import_csv(file: UploadFile, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)):
    content = await _read_capped(file)
    reader = csv.DictReader(io.StringIO(content))
    row_cap = import_row_cap()
    added, skipped = 0, 0
    for i, row in enumerate(reader):
        if i >= row_cap:
            break
        enforce_ioc_cap(db)
        value = (row.get("value") or row.get("indicator") or "").strip()
        if not value:
            continue
        try:
            services.create_ioc(db, IOCCreate(
                value=value,
                source=row.get("source") or "csv_import",
                description=row.get("description"),
                tags=[t.strip() for t in (row.get("tags") or "").split(",") if t.strip()],
            ))
            added += 1
        except HTTPException:
            skipped += 1
    log_action(db, username=user.username, action="ioc_import_csv", detail=f"added={added} skipped={skipped}",
               ip_address=request.client.host if request.client else None)
    return {"added": added, "skipped": skipped}


@router.post("/import/json", response_model=dict)
async def import_json(file: UploadFile, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(get_current_user)):
    content = await _read_capped(file)
    try:
        items = json.loads(content)
    except json.JSONDecodeError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="Invalid JSON")
    if isinstance(items, dict):
        items = items.get("iocs", [])
    row_cap = import_row_cap()
    added, skipped = 0, 0
    for i, item in enumerate(items):
        if i >= row_cap:
            break
        enforce_ioc_cap(db)
        if isinstance(item, str):
            item = {"value": item}
        value = (item.get("value") or item.get("indicator") or "").strip()
        if not value:
            continue
        try:
            services.create_ioc(db, IOCCreate(
                value=value, source=item.get("source") or "json_import",
                description=item.get("description"), tags=item.get("tags") or [],
            ))
            added += 1
        except HTTPException:
            skipped += 1
    log_action(db, username=user.username, action="ioc_import_json", detail=f"added={added} skipped={skipped}",
               ip_address=request.client.host if request.client else None)
    return {"added": added, "skipped": skipped}
