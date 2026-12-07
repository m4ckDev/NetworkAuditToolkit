# Contributing to NetworkAuditToolkit

Thanks for helping improve the toolkit. This project exists for authorized
security testing and education — contributions must stay within that scope.

## Ground rules

- **Authorized use only.** Never submit code designed to harm systems, steal
  data, or bypass authorization. Discovery, scanning, and defensive/audit
  checks are in scope; exploitation and credential theft are not.
- **No real targets in examples or tests.** Use `example.com`, documentation
  ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), or localhost.

## Code style

- Python 3.9+, PEP 8, type hints on public functions.
- Format/lint before submitting:

  ```bash
  flake8 src tests examples
  ```

- Every module needs a docstring that states what it does and shows an example.
- Prefer the standard library; new dependencies need a justification in the PR.

## Pull request process

1. Fork the repository and create a feature branch (`git checkout -b feature/my-change`).
2. Make your change, add or update tests, and update documentation.
3. Run the test suite: `python -m pytest`.
4. Open a pull request describing **what** changed, **why**, and **how you tested it**.
5. A maintainer reviews for scope, safety, and style. Address review comments
   with follow-up commits; do not force-push during review.

## Reporting issues

- Use the bug report template for defects and the feature request template for ideas.
- Include your OS, Python version, the exact command you ran, and the output.
- **Security vulnerabilities in this toolkit itself** follow [SECURITY.md](SECURITY.md) —
  do not open a public issue for those.

## Testing requirements

- New functionality ships with tests in `tests/`.
- Tests must not require network access beyond localhost.
