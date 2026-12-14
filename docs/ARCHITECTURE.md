# HeaderShield Architecture

## Source Modules

- `src/headershield/__init__.py`
- `src/headershield/auditor.py`
- `src/headershield/cli.py`

## Design Principles
- Zero external runtime dependencies (Python standard library only where applicable).
- Deterministic exit codes (`0` pass, non-zero fail) for CI/CD integration.
- Machine-readable JSON output alongside human-readable terminal summaries.
