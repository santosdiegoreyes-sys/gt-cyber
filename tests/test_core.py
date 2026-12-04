from datetime import datetime, timezone

import pytest

from gt_cyber_intel import ThreatIndicator, normalize_indicator


def test_normalizes_ipv4() -> None:
    assert normalize_indicator(" 192.168.1.1 ", "ipv4") == "192.168.1.1"


def test_normalizes_ipv6() -> None:
    assert normalize_indicator("2001:0db8:0:0:0:0:0:1", "ipv6") == "2001:db8::1"


def test_normalizes_domain_and_sha256() -> None:
    assert normalize_indicator("Example.COM.", "domain") == "example.com"
    digest = "A" * 64
    assert normalize_indicator(digest, "sha256") == "a" * 64


def test_rejects_wrong_ip_version_and_bad_domain() -> None:
    with pytest.raises(ValueError, match="expected an IPv4"):
        normalize_indicator("2001:db8::1", "ipv4")
    with pytest.raises(ValueError, match="invalid domain"):
        normalize_indicator("not a domain", "domain")


def test_indicator_metadata_validation() -> None:
    item = ThreatIndicator("8.8.8.8", "ipv4", confidence=90)
    assert item.value == "8.8.8.8"
    with pytest.raises(ValueError, match="confidence"):
        ThreatIndicator("8.8.8.8", "ipv4", confidence=101)
    with pytest.raises(ValueError, match="timezone-aware"):
        ThreatIndicator("8.8.8.8", "ipv4", created_at=datetime(2025, 1, 1))
    assert ThreatIndicator("8.8.8.8", "ipv4", created_at=datetime.now(timezone.utc))
