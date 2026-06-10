"""IOC type detection and validation.

Supports IPv4, IPv6, domains, URLs, emails and MD5/SHA1/SHA256 hashes.
``detect_type`` infers the type from the value; ``validate`` confirms a value
matches a given type. Both are pure functions and fully unit-tested.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from ..models import IOCType

_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
# RFC-1035-ish domain validation. The final label (TLD) must be alphabetic,
# which keeps IPv4 literals like "8.8.8.8" from matching as a domain.
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)((?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)
_EMAIL = re.compile(r"^[^@\s]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")


def _is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _is_ipv6(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def _is_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https", "ftp"} and bool(parsed.netloc)


def detect_type(value: str) -> IOCType | None:
    """Best-effort detection of an IOC's type from its raw value."""
    value = value.strip()
    if not value:
        return None
    if _is_ipv4(value):
        return IOCType.ipv4
    if _is_ipv6(value):
        return IOCType.ipv6
    if _is_url(value):
        return IOCType.url
    if _EMAIL.match(value):
        return IOCType.email
    if _MD5.match(value):
        return IOCType.md5
    if _SHA1.match(value):
        return IOCType.sha1
    if _SHA256.match(value):
        return IOCType.sha256
    if _DOMAIN.match(value):
        return IOCType.domain
    return None


_VALIDATORS = {
    IOCType.ipv4: _is_ipv4,
    IOCType.ipv6: _is_ipv6,
    IOCType.url: _is_url,
    IOCType.email: lambda v: bool(_EMAIL.match(v)),
    IOCType.domain: lambda v: bool(_DOMAIN.match(v)),
    IOCType.md5: lambda v: bool(_MD5.match(v)),
    IOCType.sha1: lambda v: bool(_SHA1.match(v)),
    IOCType.sha256: lambda v: bool(_SHA256.match(v)),
}


def validate(value: str, ioc_type: IOCType) -> bool:
    """Return True if ``value`` is valid for the given ``ioc_type``."""
    validator = _VALIDATORS.get(ioc_type)
    return bool(validator and validator(value.strip()))
