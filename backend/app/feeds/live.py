"""Optional live threat-feed clients.

Each function returns a partial enrichment dict, or ``None`` if the relevant
API key is not configured or the request fails. ThreatLens degrades gracefully
to mock data when live providers are unavailable, so the platform always works.
"""
from __future__ import annotations

import httpx

from ..config import settings

_TIMEOUT = 8.0


def abuseipdb_check(ip: str) -> dict | None:
    if not settings.abuseipdb_api_key:
        return None
    try:
        r = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        d = r.json().get("data", {})
        return {
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "reputation_score": d.get("abuseConfidenceScore"),
            "abuse_reports": d.get("totalReports"),
            "_provider": "AbuseIPDB",
        }
    except Exception:
        return None


def virustotal_check(value: str, kind: str) -> dict | None:
    """kind in {'ip', 'domain', 'file', 'url'}."""
    if not settings.virustotal_api_key:
        return None
    path = {"ip": "ip_addresses", "domain": "domains", "file": "files", "url": "urls"}.get(kind)
    if not path:
        return None
    try:
        r = httpx.get(
            f"https://www.virustotal.com/api/v3/{path}/{value}",
            headers={"x-apikey": settings.virustotal_api_key},
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        total = sum(stats.values()) or 1
        malicious = stats.get("malicious", 0)
        return {
            "detection_ratio": f"{malicious}/{total}",
            "reputation_score": round(malicious / total * 100),
            "_provider": "VirusTotal",
        }
    except Exception:
        return None


def otx_check(value: str, kind: str) -> dict | None:
    if not settings.otx_api_key:
        return None
    section = {"ip": "IPv4", "domain": "domain", "url": "url", "file": "file"}.get(kind)
    if not section:
        return None
    try:
        r = httpx.get(
            f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general",
            headers={"X-OTX-API-KEY": settings.otx_api_key},
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        d = r.json()
        pulses = d.get("pulse_info", {}).get("count", 0)
        return {"otx_pulses": pulses, "_provider": "AlienVault OTX"}
    except Exception:
        return None
