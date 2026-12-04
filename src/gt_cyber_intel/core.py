"""Core data types and validation helpers for cyber threat indicators."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

IndicatorType = Literal["ipv4", "ipv6", "domain", "sha256"]
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)


@dataclass(frozen=True, slots=True)
class ThreatIndicator:
    """A normalized indicator of compromise (IOC)."""

    value: str
    indicator_type: IndicatorType
    source: str | None = None
    confidence: int | None = None
    created_at: datetime | None = None

    def __post_init__(self) -> None:
        normalized = normalize_indicator(self.value, self.indicator_type)
        object.__setattr__(self, "value", normalized)
        if self.confidence is not None and not 0 <= self.confidence <= 100:
            raise ValueError("confidence must be between 0 and 100")
        if self.created_at is not None and self.created_at.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")


def normalize_indicator(value: str, indicator_type: IndicatorType) -> str:
    """Validate and normalize an IPv4, IPv6, domain, or SHA-256 indicator.

    Raises:
        ValueError: If the value is empty, malformed, or incompatible with its type.
    """
    candidate = value.strip()
    if not candidate:
        raise ValueError("indicator value must not be empty")
    if indicator_type in ("ipv4", "ipv6"):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError(f"invalid {indicator_type} address: {candidate!r}") from exc
        expected_version = 4 if indicator_type == "ipv4" else 6
        if address.version != expected_version:
            raise ValueError(f"expected an IPv{expected_version} address")
        return address.compressed
    if indicator_type == "domain":
        candidate = candidate.rstrip(".").lower()
        if not _DOMAIN_RE.fullmatch(candidate):
            raise ValueError(f"invalid domain: {candidate!r}")
        return candidate
    if indicator_type == "sha256":
        if not _SHA256_RE.fullmatch(candidate):
            raise ValueError("sha256 value must contain exactly 64 hexadecimal characters")
        return candidate.lower()
    raise ValueError(f"unsupported indicator type: {indicator_type!r}")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)
