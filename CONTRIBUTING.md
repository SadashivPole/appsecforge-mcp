# Contributing

Thank you for considering a contribution to AppSecForge-MCP! This guide will
help you get started.

## Code of Conduct

By participating, you agree to uphold our Code of Conduct. Please be respectful
and constructive in all interactions.

## Getting Started

1. Fork the repository and clone your fork.
2. Create a virtual environment: `python -m venv .venv && source .venv/bin/activate`
3. Install development dependencies: `pip install -e ".[dev]"`
4. Install pre-commit hooks: `pre-commit install`
5. Run the test suite: `pytest`

## Making Changes

1. Create a feature branch: `git checkout -b feature/your-feature-name`
2. Make your changes (see Coding Standards below).
3. Add or update tests for your changes.
4. Run the full test suite: `pytest`
5. Run linting: `ruff check && ruff format --check`
6. Run type checking: `mypy app/`
7. Commit your changes with a conventional commit message:
   `fix(F1): description of fix`
   `feat(A1): description of feature`
8. Push to your fork and open a Pull Request.

## Coding Standards

- Use type hints on all public functions.
- No LLM calls in the scan, confirm, or verify path (deterministic only).
- All scan targets must pass through `resolve_scan_target()` / `validate_url()`.
- Secrets must never be stored in plaintext; use `secret_fingerprint` HMAC.
- All output must go through `scrub_finding()` / `output_filter`.
- Docker containers must use `build_docker_cmd()` with hardening flags.
- Write tests for every defect fix and new feature.

## Testing

- Unit tests: `pytest -m "not integration"`
- Integration tests (requires Docker): `pytest -m integration`
- Coverage: `pytest --cov=app --cov-report=html`

## Reporting Issues

- Use GitHub Issues for bugs and feature requests.
- For security vulnerabilities, see `SECURITY.md` (do not create public issues).
