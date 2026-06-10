"""Deterministic mock threat-feed provider.

Produces stable, realistic-looking enrichment data derived from a hash of the
IOC value, so the platform is fully functional with no API keys or network
access. Live providers (AbuseIPDB, VirusTotal, OTX) override these values when
keys are configured.
"""
from __future__ import annotations

import hashlib

_COUNTRIES = ["US", "RU", "CN", "NL", "DE", "BR", "IN", "UA", "VN", "KP"]
_ISPS = ["DigitalOcean", "OVH SAS", "Amazon AWS", "Hetzner", "Cloudflare",
         "Chinanet", "Rostelecom", "Linode", "Google Cloud", "Bulletproof Hosting"]
_MALWARE = ["Emotet", "TrickBot", "Cobalt Strike", "AgentTesla", "QakBot",
            "Mirai", "RedLine Stealer", "Lokibot", "njRAT", None, None]
_REGISTRARS = ["NameCheap", "GoDaddy", "Namesilo", "Porkbun", "Hostinger"]


def _seed(value: str) -> int:
    return int(hashlib.sha256(value.encode()).hexdigest(), 16)


def mock_reputation(value: str) -> int:
    """A stable 0-100 'maliciousness' score for the value."""
    return _seed(value) % 101


def enrich_ip(value: str) -> dict:
    s = _seed(value)
    abuse = s % 101
    return {
        "country": _COUNTRIES[s % len(_COUNTRIES)],
        "region": f"Region-{s % 50}",
        "asn": f"AS{10000 + s % 50000}",
        "isp": _ISPS[s % len(_ISPS)],
        "reputation_score": abuse,
        "abuse_reports": s % 400,
        "abuse_categories": ["SSH Bruteforce", "Port Scan", "Web Spam"][: (s % 3) + 1],
        "related_domains": [f"host{(s + i) % 9999}.example-malware.net" for i in range((s % 3) + 1)],
    }


def enrich_domain(value: str) -> dict:
    s = _seed(value)
    return {
        "registrar": _REGISTRARS[s % len(_REGISTRARS)],
        "registration_date": f"20{10 + s % 15}-0{1 + s % 9}-1{s % 9}",
        "expiry_date": f"20{26 + s % 4}-0{1 + s % 9}-1{s % 9}",
        "whois_country": _COUNTRIES[s % len(_COUNTRIES)],
        "dns_records": {
            "A": [f"{s % 255}.{(s >> 3) % 255}.{(s >> 6) % 255}.{(s >> 9) % 255}"],
            "MX": [f"mail.{value}"],
            "NS": [f"ns1.{value}", f"ns2.{value}"],
        },
        "reputation_score": s % 101,
    }


def enrich_url(value: str) -> dict:
    s = _seed(value)
    cats = ["phishing", "malware", "c2", "spam", "benign"]
    return {
        "url_category": cats[s % len(cats)],
        "redirect_chain": [value, f"http://redirect-{s % 999}.bad-domain.top/"][: (s % 2) + 1],
        "reputation_score": s % 101,
        "final_status_code": [200, 302, 404, 403][s % 4],
    }


def enrich_hash(value: str) -> dict:
    s = _seed(value)
    detections = s % 73
    return {
        "file_type": ["PE32 executable", "ELF", "PDF document", "MS Office", "Script"][s % 5],
        "detection_ratio": f"{detections}/73",
        "reputation_score": min(100, round(detections / 73 * 100)),
        "malware_family": _MALWARE[s % len(_MALWARE)],
        "first_seen": f"20{18 + s % 7}-0{1 + s % 9}-0{1 + s % 8}",
        "last_seen": f"20{24 + s % 2}-1{s % 2}-1{s % 9}",
    }
