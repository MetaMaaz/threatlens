from app.engines.validation import detect_type, validate
from app.models import IOCType


def test_detect_ipv4():
    assert detect_type("8.8.8.8") == IOCType.ipv4


def test_detect_ipv6():
    assert detect_type("2606:4700:4700::1111") == IOCType.ipv6


def test_detect_domain():
    assert detect_type("evil-domain.example.com") == IOCType.domain


def test_detect_url():
    assert detect_type("http://bad.example.com/x") == IOCType.url


def test_detect_email():
    assert detect_type("attacker@evil.example.com") == IOCType.email


def test_detect_hashes():
    assert detect_type("44d88612fea8a8f36de82e1278abb02f") == IOCType.md5
    assert detect_type("3395856ce81f2b7382dee72602f798b642f14140") == IOCType.sha1
    assert detect_type("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f") == IOCType.sha256


def test_invalid_garbage():
    assert detect_type("not a valid ioc !!!") is None


def test_validate_rejects_mismatch():
    assert validate("8.8.8.8", IOCType.ipv4) is True
    assert validate("8.8.8.8", IOCType.domain) is False
    assert validate("deadbeef", IOCType.md5) is False  # too short
