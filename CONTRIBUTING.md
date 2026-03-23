# Contributing to crawdad-openclaw

Thank you for your interest in contributing.

## Getting Started

1. Fork the repository
2. Create a feature branch: `git checkout -b my-feature`
3. Install dev dependencies: `pip install -e ".[dev]"`
4. Make your changes
5. Run tests: `pytest`
6. Submit a pull request

## Development Setup

```bash
git clone https://github.com/anthropics/crawdad-openclaw.git
cd crawdad-openclaw
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Code Style

- Follow PEP 8
- Type hints on all public functions
- Docstrings on all public classes and methods

## Pull Requests

- One feature per PR
- Include tests for new functionality
- Update documentation if the public API changes
- All tests must pass

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
