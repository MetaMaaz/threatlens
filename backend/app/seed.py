"""Seed the default admin user and a sample IOC dataset."""
from __future__ import annotations

from sqlalchemy.orm import Session

from . import services
from .config import settings
from .models import IOC, Role, User
from .schemas import IOCCreate
from .security import hash_password

SAMPLE_IOCS: list[dict] = [
    {"value": "185.220.101.4", "tags": ["tor", "scanning"], "description": "Tor exit node, repeated SSH bruteforce"},
    {"value": "45.155.205.233", "tags": ["c2"], "description": "Suspected Cobalt Strike C2"},
    {"value": "194.165.16.78", "tags": ["botnet"], "description": "Mirai botnet member"},
    {"value": "malware-delivery.example-bad.top", "tags": ["malware", "dropper"]},
    {"value": "secure-login-update.example-phish.cc", "tags": ["phishing"]},
    {"value": "cdn.trickbot-config.example-evil.net", "tags": ["trickbot", "c2"]},
    {"value": "http://malware-delivery.example-bad.top/payload.exe", "tags": ["dropper"]},
    {"value": "http://secure-login-update.example-phish.cc/verify", "tags": ["phishing", "credential-harvest"]},
    {"value": "44d88612fea8a8f36de82e1278abb02f", "tags": ["eicar", "test"], "description": "Sample MD5"},
    {"value": "3395856ce81f2b7382dee72602f798b642f14140", "tags": ["malware"]},
    {"value": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "tags": ["ransomware"]},
    {"value": "billing@example-phish.cc", "tags": ["phishing", "bec"]},
    {"value": "2606:4700:4700::1111", "tags": ["dns"], "description": "IPv6 indicator under review"},
    {"value": "exfil-node.example-evil.net", "tags": ["exfiltration"]},
    {"value": "92.118.160.17", "tags": ["scanning", "ssh"]},
]


def ensure_admin(db: Session) -> None:
    if not db.query(User).filter(User.username == settings.admin_username).first():
        db.add(User(
            username=settings.admin_username,
            email=settings.admin_email,
            password_hash=hash_password(settings.admin_password),
            role=Role.admin,
        ))
        db.commit()
    # Seed sample analyst.
    if not db.query(User).filter(User.username == "analyst").first():
        db.add(User(username="analyst", email="analyst@threatlens.io",
                    password_hash=hash_password("analyst123"), role=Role.analyst))
        db.commit()


# Explicit relationships so the threat graph tells a coherent attack story.
SAMPLE_RELATIONSHIPS: list[tuple[str, str, str]] = [
    ("http://malware-delivery.example-bad.top/payload.exe", "malware-delivery.example-bad.top", "connected_to"),
    ("malware-delivery.example-bad.top", "45.155.205.233", "resolves_to"),
    ("http://secure-login-update.example-phish.cc/verify", "secure-login-update.example-phish.cc", "connected_to"),
    ("billing@example-phish.cc", "secure-login-update.example-phish.cc", "associated_with"),
    ("cdn.trickbot-config.example-evil.net", "185.220.101.4", "resolves_to"),
    ("exfil-node.example-evil.net", "194.165.16.78", "resolves_to"),
    ("194.165.16.78", "exfil-node.example-evil.net", "hosts"),
]


def seed_relationships(db: Session) -> int:
    from .models import IOC, Relationship

    def find(value: str):
        return db.query(IOC).filter(IOC.value == value).first()

    added = 0
    for src_val, dst_val, rel in SAMPLE_RELATIONSHIPS:
        src, dst = find(src_val), find(dst_val)
        if not src or not dst:
            continue
        exists = db.query(Relationship).filter_by(
            source_ioc_id=src.id, target_ioc_id=dst.id, relationship_type=rel).first()
        if not exists:
            db.add(Relationship(source_ioc_id=src.id, target_ioc_id=dst.id, relationship_type=rel))
            added += 1
    db.commit()
    return added


def seed_iocs(db: Session) -> int:
    count = 0
    for item in SAMPLE_IOCS:
        try:
            services.create_ioc(db, IOCCreate(
                value=item["value"], source="seed",
                description=item.get("description"),
                tags=item.get("tags", []),
                confidence_score=item.get("confidence", 70),
            ))
            count += 1
        except Exception:
            pass
    seed_relationships(db)
    return count


if __name__ == "__main__":
    from .database import Base, SessionLocal, engine
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        ensure_admin(db)
        n = seed_iocs(db)
        print(f"Seeded admin + analyst users and {n} sample IOCs.")
    finally:
        db.close()
