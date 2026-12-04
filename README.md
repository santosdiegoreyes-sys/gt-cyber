# gt-cyber

Lightweight Python library and CLI for cyber threat intelligence and indicator validation.

[![CI](https://github.com/santosdiegoreyes-sys/gt-cyber/actions/workflows/ci.yml/badge.svg)](https://github.com/santosdiegoreyes-sys/gt-cyber/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/gt-cyber)](https://pypi.org/project/gt-cyber/)

`gt-cyber` provides typed primitives for validating and normalizing common indicators of compromise (IPv4, IPv6, domain names, and SHA-256 hashes). It requires Python 3.10 or newer and has no runtime dependencies.

## Install

```bash
python -m pip install gt-cyber
```

## Python API

```python
from gt_cyber_intel import ThreatIndicator

indicator = ThreatIndicator(
    value="Example.COM.",
    indicator_type="domain",
    source="my-feed",
    confidence=85,
)
print(indicator.value)  # example.com
```

Supported indicator types are `ipv4`, `ipv6`, `domain`, and `sha256`. Invalid values raise `ValueError`.

## CLI

```bash
gt-cyber domain Example.COM. --source my-feed --confidence 85
```

The command prints a JSON object with the normalized indicator. Invalid input exits with status 2.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
mypy src
pytest
python -m build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs](docs/index.md).

## License

MIT. See [LICENSE](LICENSE).
