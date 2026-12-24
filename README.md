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
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

CanoP is a local security scanner for AI-generated code. It reports findings with remediation guidance, exports JSON and SARIF, and supports CI gates by severity or security score.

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

## Python Taint Analysis (Preview)

The established `legacy` engine remains the default. The opt-in v2 engine is selected with:

```bash
canop scan . --taint-engine v2
```

Use `--taint-engine both` to run both engines and prefer v2 traces for duplicate findings. You can also select an engine with `CANOP_TAINT_ENGINE` (`$env:CANOP_TAINT_ENGINE = "v2"` in PowerShell).

Taint mode is controlled by `--taint-mode`: `fast` disables taint analysis, `balanced` is the default, and `deep` includes lower-confidence sources. The engine selection affects Python taint analysis; the regular pattern scanner still runs.

V2 analyzes Python only and tracks explicit flows within a function, with in-file function summaries for helper calls. It does not track implicit flows or data across files. It reports only modeled sources and sinks, so **no findings does not mean the code is secure**.

V2 findings include bounded source-to-sink traces in terminal output and JSON. SARIF exports include `codeFlows` locations for GitHub code scanning.

V2 remains opt-in until its release benchmarks pass. The current smoke suite and its limitations are documented in [benchmarks/python/README.md](benchmarks/python/README.md). A small smoke-suite score is not evidence that release gates or performance goals have been met.

## CI and Reports

CI tests Python 3.11 through 3.15 on Ubuntu, and Python 3.11 and 3.15 on Windows and macOS.

```bash
canop scan . --fail-on HIGH
canop scan . --min-score 85
canop scan . --json-out results.json
canop scan . --sarif results.sarif
canop scan . --prescriptions fixes.json
```

Findings are limited to 50 in the terminal by default; use `--all` or `--limit N` to change this. JSON and SARIF exports include the full findings.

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

`.canopignore` uses `.gitignore`-style patterns to exclude files and directories. If installed, Semgrep adds optional AST-based analysis; it is not installed with CanoP.

## Development

```bash
git clone https://github.com/openbreach/CanoP.git canop
cd canop
pip install -e .
python -m unittest discover -s tests -v
python tools/check_boundaries.py
```

Rules use Semgrep YAML format and live in `canop/rules/*.yml`; see [`CONTRIBUTING.md`](CONTRIBUTING.md) to add or update rules.
The boundary check keeps `canop/taint` independent of Rich and CanoP CLI, scanner, and UI modules.

## Support

For bugs and feature requests, open a GitHub issue or email canop.security@gmail.com.

## License

This project is licensed under the [MIT License](LICENSE).
