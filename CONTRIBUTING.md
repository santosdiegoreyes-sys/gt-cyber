# Contributing

Contributions are welcome. For substantial changes, please open an issue first to discuss the proposal.

## Development setup

- Python 3.10+
- Git

```bash
git clone https://github.com/santosdiegoreyes-sys/gt-cyber.git
cd gt-cyber
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
python -m pip install -e ".[dev]"
```

Before opening a pull request, run:

```bash
ruff check .
mypy src
pytest
python -m build
```

Please add tests for behavior changes, keep public APIs typed, update documentation when needed, and use clear, focused commits. Pull requests should explain the motivation and any compatibility impact.
