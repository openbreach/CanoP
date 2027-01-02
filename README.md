# CanoP CLI

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/canop-logo-light.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/canop-logo-dark.svg">
    <img src="docs/assets/canop-logo-dark.svg" alt="CanoP logo" width="180">
  </picture>
</p>

[![PyPI version](https://badge.fury.io/py/canop.svg)](https://pypi.org/project/canop/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Code style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

**A local security scanner that finds injection flaws, secrets, and weak cryptography in AI-generated Python code.**

CanoP uses its own taint analysis engine to follow untrusted input to dangerous calls. It reports findings with remediation guidance, exports JSON and SARIF, and supports CI gates by severity or security score.

<p align="center">
  <img src="docs/assets/cli-scan.gif" alt="CanoP scanning a project" width="850">
</p>

## Installation

```bash
pip install canop
```

Or use [pipx](https://pipx.pypa.io/) if you prefer an isolated install:

```bash
pipx install canop
```

Check the installation with `canop --version`.

## Quick Start

Scan the current project:

```bash
canop scan .
```

You can add `.canop.yml` and `.canopignore` later to customize the scan.

To scan only files changed in Git:

```bash
canop scan . --changed
```

Use `canop --help` or `canop scan --help` for all options.

## Language Support

<!-- languages:start -->
| Language | Status | Analysis | Frameworks |
| --- | --- | --- | --- |
| Python | Experimental | Taint analysis within a file, secrets, weak cryptography, insecure settings | Flask, Django, FastAPI |
| Other languages | Not supported | None | None |
<!-- languages:end -->

Experimental means it is ready to try, but how much it misses on real projects has not been measured yet.

## Python Taint Analysis

The v2 taint engine runs by default and reports SQL, command, and code injection, path traversal, SSRF, XSS, unsafe deserialization, open redirects, and LDAP, XPath, and template injection.

It tracks explicit flows within a single file, including through helper functions, classes and `self` fields, module globals, closures, lambdas, and common callbacks such as `Thread(target=...)`. It does not track implicit flows, data across files, or arguments captured by a closure that is returned and called later. It reports only modeled sources and sinks, so **no findings does not mean the code is secure**. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for details.

Taint mode is controlled by `--taint-mode`: `balanced` is the default, `deep` includes lower-confidence sources, and `fast` skips taint analysis and only runs the checks below.

The older engine is still available with `--taint-engine legacy`, or `--taint-engine both` to run both and prefer v2 traces for duplicate findings. You can also select an engine with `CANOP_TAINT_ENGINE` (`$env:CANOP_TAINT_ENGINE = "legacy"` in PowerShell).

Findings include bounded source-to-sink traces in terminal output and JSON. SARIF exports include `codeFlows` locations for GitHub code scanning.

The current smoke suite and its limitations are documented in [benchmarks/python/README.md](benchmarks/python/README.md). It is a small hand-written suite. False positives on real projects are listed in [REAL_PROJECTS.md](benchmarks/python/REAL_PROJECTS.md); how many real vulnerabilities are missed has not been measured yet.

## Secrets, Cryptography, and Settings

CanoP also checks for:

- **Secrets:** provider keys such as AWS, GitHub, and Stripe, private keys, connection strings, and hardcoded passwords. Reports hide the secret itself.
- **Weak cryptography:** broken hashes and ciphers, ECB mode, short keys, fast password hashes, and predictable random values used for security.
- **Insecure settings:** disabled TLS or JWT verification, debug mode, disabled CSRF protection, insecure cookies, open CORS, unsafe file permissions, and XML external entities.

## False Positives

Every finding has a confidence level. Low-confidence findings, and findings in test files, are hidden by default. The summary shows how many were hidden:

```bash
canop scan . --min-confidence low
```

To accept one finding, add a comment to its line. Name the rule so that other problems are still reported:

```python
digest = hashlib.md5(data)  # canop: ignore[crypto.weak-hash] cache key only
```

## CI and Reports

CI tests Python 3.11 through 3.15 on Ubuntu, and Python 3.11 and 3.15 on Windows and macOS.

```bash
canop scan . --fail-on HIGH
canop scan . --min-score 85
canop scan . --json-out results.json
canop scan . --sarif results.sarif
canop scan . --prescriptions fixes.json
```

The terminal shows the 10 most important findings by default; use `--all` or `--limit N` to change this. JSON and SARIF exports include every finding that meets `--min-confidence`.

`fixes.json` contains AI-ready fix prompts, grouped by rule and including affected file and line locations.

## Configuration

Add `.canop.yml` to the project root to define policy thresholds and ignored paths:

```yaml
min_grade: B
fail_on:
  - CRITICAL
  - HIGH
ignore:
  - "tests/**"
  - "docs/**"
max_findings: 0
```

`.canopignore` uses `.gitignore`-style patterns to exclude files and directories.

## Development

```bash
git clone https://github.com/openbreach/CanoP.git canop
cd canop
pip install -e .
python -m unittest discover -s tests -v
python tools/check_boundaries.py
python tools/language_matrix.py
```

Taint sources, sinks, and sanitizers live in `canop/rules/taint-*.yml`, and other checks in `canop/rules/checks.yml`; see [`CONTRIBUTING.md`](CONTRIBUTING.md) to add or update them.
The boundary check keeps `canop/taint` independent of Rich and CanoP CLI, scanner, and UI modules, and makes sure the package only imports its declared dependencies. The language table is generated from `LANGUAGES.yml`.

## Free and Pro

Analysis within a single file is free and open source. Analysis across files is planned for a paid version. See [TIERS.md](TIERS.md).

## Support

For bugs and feature requests, open a GitHub issue or email canop.security@gmail.com.

## License

This project is licensed under the [MIT License](LICENSE).

The license covers the code, not the CanoP name or logo. Please do not use them in a way that suggests your project is made or endorsed by CanoP.
