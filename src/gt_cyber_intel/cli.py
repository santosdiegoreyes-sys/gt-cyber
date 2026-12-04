"""Command-line interface for gt-cyber."""

from __future__ import annotations

import argparse
import json
import sys

from gt_cyber_intel.core import ThreatIndicator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gt-cyber",
        description="Validate a cyber threat intelligence indicator.",
    )
    parser.add_argument("type", choices=("ipv4", "ipv6", "domain", "sha256"))
    parser.add_argument("value", help="Indicator value to validate")
    parser.add_argument("--source", help="Optional intelligence source")
    parser.add_argument("--confidence", type=int, help="Confidence score from 0 to 100")
    return parser


def main() -> int:
    """Run the CLI and return a process exit code."""
    args = build_parser().parse_args()
    try:
        indicator = ThreatIndicator(
            value=args.value,
            indicator_type=args.type,
            source=args.source,
            confidence=args.confidence,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "value": indicator.value,
                "type": indicator.indicator_type,
                "source": indicator.source,
                "confidence": indicator.confidence,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
