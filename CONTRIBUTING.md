# Contributing

Thank you for your help.

## Rules

1. A.E.G.I.S. is defensive only. Do not send scanners for third-party systems, exploits or functions for unauthorised access.
2. Every rule needs evidence, a confidence value and a guide entry in both languages (`KB` in `aegis/guide.py`).
3. Every SHIELD action needs a dry run, a pre-check, a validator for rollback, an undo, a verification of the real state and an audit entry. Add tests for failure before, during and after the change.
4. AI output is never executed. Do not add a path from the model to SHIELD. A new output field needs adversarial tests in `tests/test_ai_safety.py`.
5. No telemetry and no network calls that the user did not start.
6. Do not commit secrets or personal data.

## Development

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check .
mypy aegis
pytest -q --cov=aegis      # fails under 80 % coverage
./lab/run_lab.sh        # needs Docker
```

## Pull requests

- One topic for each pull request.
- Add or update tests.
- Update CHANGELOG.md.
- Write documentation in short, clear sentences.

By contributing, you agree that your contribution is published under the EUPL-1.2.
