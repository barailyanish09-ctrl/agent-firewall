# Contributing

Thank you for contributing to Agent Firewall!

## Development Setup

```bash
python -m venv .venv
# Windows:
.venv\Scripts\pip install -r requirements.txt pytest
# Linux / macOS:
.venv/bin/pip install -r requirements.txt pytest
```

## Running Tests & Benchmarks

```bash
# Run full test suite
pytest -v

# Re-run reproducible benchmark suite (updates benchmarks/results.json)
python benchmarks/run_benchmarks.py
```

## Pull Request Guidelines
1. Keep changes modular across `normalizer.py`, `context_analyzer.py`, `scanner.py`, `policy.py`, `database.py`, `middleware.py`, `auth.py`, and `main.py`.
2. Preserve backward compatibility for `/health`, `/v1/scan`, and `/v1/logs`.
3. Add Pytest coverage for any new rule, policy threshold, middleware behavior, or SDK change.
4. Never commit `.venv/`, `firewall.db`, or real API secrets.
5. Do not fabricate benchmark metrics or claim absolute immunity against arbitrary semantic attacks.
