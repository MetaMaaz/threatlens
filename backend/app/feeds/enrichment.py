"""Enrichment orchestrator: combines mock + optional live providers."""
from __future__ import annotations

from ..models import IOC, IOCType
from . import live, mock


def _vt_kind(ioc_type: IOCType) -> str:
    if ioc_type in (IOCType.ipv4, IOCType.ipv6):
        return "ip"
    if ioc_type == IOCType.domain:
        return "domain"
    if ioc_type == IOCType.url:
        return "url"
    return "file"


def enrich(value: str, ioc_type: IOCType) -> dict:
    """Return a normalised enrichment payload.

    Keys: ``data`` (provider details), ``providers`` (names used),
    ``reputation``, ``feed_count``, ``malware_family``, ``country``, ``asn``.
    """
    providers: list[str] = ["MockFeed"]
    if ioc_type in (IOCType.ipv4, IOCType.ipv6):
        data = mock.enrich_ip(value)
    elif ioc_type == IOCType.domain:
        data = mock.enrich_domain(value)
    elif ioc_type == IOCType.url:
        data = mock.enrich_url(value)
    elif ioc_type == IOCType.email:
        data = {"domain": value.split("@")[-1], "reputation_score": mock.mock_reputation(value)}
    else:  # hashes
        data = mock.enrich_hash(value)

    reputation = data.get("reputation_score", mock.mock_reputation(value))
    feed_count = 1  # MockFeed always present

    # Layer in live providers when configured.
    kind = _vt_kind(ioc_type)
    for result in (
        live.abuseipdb_check(value) if kind == "ip" else None,
        live.virustotal_check(value, kind),
        live.otx_check(value, kind),
    ):
        if result:
            provider = result.pop("_provider", None)
            if provider:
                providers.append(provider)
                feed_count += 1
            data.update({k: v for k, v in result.items() if v is not None})
            if result.get("reputation_score") is not None:
                reputation = result["reputation_score"]

    return {
        "data": data,
        "providers": providers,
        "reputation": float(reputation),
        "feed_count": feed_count,
        "malware_family": data.get("malware_family"),
        "country": data.get("country") or data.get("whois_country"),
        "asn": data.get("asn"),
    }
