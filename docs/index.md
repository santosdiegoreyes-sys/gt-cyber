# gt-cyber documentation

`gt-cyber` is a small, typed Python package for validating common cyber threat intelligence indicators.

## Supported indicators

| Type | Validation and normalization |
| --- | --- |
| `ipv4` | Parsed with Python's `ipaddress`; returned in canonical notation. |
| `ipv6` | Parsed with Python's `ipaddress`; returned in compressed canonical notation. |
| `domain` | ASCII DNS-style labels; lowercased and trailing dot removed. |
| `sha256` | Exactly 64 hexadecimal characters; returned lowercase. |

Use `gt_cyber_intel.normalize_indicator(value, type)` for direct validation, or instantiate `ThreatIndicator` to attach a source and a confidence score (0–100). A supplied `created_at` timestamp must be timezone-aware.

## Stability

This initial `0.1.0` release is an alpha API. Interfaces may change before `1.0.0`.
