"""Pydantic request/response schemas."""
from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from .models import InvestigationStatus, IOCType, Role, Severity


# ---- Auth ----
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: Role
    username: str


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: Role = Role.analyst


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: EmailStr
    role: Role
    is_active: bool
    created_at: dt.datetime


# ---- IOC ----
class IOCCreate(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    type: IOCType | None = None  # auto-detected when omitted
    source: str = "manual"
    severity: Severity = Severity.low
    confidence_score: int = Field(default=50, ge=0, le=100)
    description: str | None = None
    tags: list[str] = Field(default_factory=list)


class IOCUpdate(BaseModel):
    severity: Severity | None = None
    confidence_score: int | None = Field(default=None, ge=0, le=100)
    description: str | None = None
    tags: list[str] | None = None


class EnrichmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    data: dict
    providers: list[str]
    enriched_at: dt.datetime


class IOCOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    value: str
    type: IOCType
    source: str
    severity: Severity
    confidence_score: int
    threat_score: float
    risk_level: str | None = None
    description: str | None
    tags: list[str]
    feed_count: int
    sighting_count: int
    malware_family: str | None
    country: str | None
    asn: str | None
    created_at: dt.datetime
    updated_at: dt.datetime


class IOCDetail(IOCOut):
    enrichment: EnrichmentOut | None = None


class RelationshipOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    source_ioc_id: int
    target_ioc_id: int
    relationship_type: str


# ---- Investigation ----
class InvestigationUpdate(BaseModel):
    status: InvestigationStatus | None = None
    notes: str | None = None
    analyst: str | None = None


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ioc_id: int
    status: InvestigationStatus
    analyst: str | None
    notes: str | None
    updated_at: dt.datetime


# ---- Alert ----
class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ioc_id: int
    rule: str
    severity: Severity
    description: str
    acknowledged: bool
    created_at: dt.datetime


# ---- Audit ----
class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str | None
    action: str
    detail: str | None
    ip_address: str | None
    created_at: dt.datetime


# ---- Dashboard ----
class DashboardStats(BaseModel):
    total_iocs: int
    high_risk_iocs: int
    critical_alerts: int
    new_iocs_today: int
    active_feeds: int
    ioc_type_distribution: dict[str, int]
    severity_breakdown: dict[str, int]
    top_countries: dict[str, int]
    threat_trend: list[dict]
