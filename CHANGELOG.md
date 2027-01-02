# Changelog

All notable changes to CanoP are documented here.

## Unreleased

- Removed the optional Semgrep integration. CanoP now relies only on its own engine.
- Removed all 646 bundled pattern rules. JavaScript and TypeScript scanning, and checks for hardcoded secrets, weak cryptography, and insecure configuration, are no longer available.
- Made the v2 taint engine the default. The older engine remains available with `--taint-engine legacy`.
- The v2 engine now reports SQL injection in files that do not import a database library, at medium confidence, and through chained calls such as `get_cursor().execute(...)`.
- The v2 engine no longer reports values that SQLAlchemy binds as parameters, such as `filter_by(name=value)`.
- The v2 engine now follows data through classes and `self` fields, inheritance, module globals, closures, lambdas, callbacks, generators, `match` captures, function-local imports, and containers changed in place, all within one file.
- The v2 engine now respects validation done inside helper functions, and no longer checks loop bodies against values from before the loop.
- Added 29 checks for hardcoded secrets, weak cryptography, and insecure settings. Secrets are hidden in reports.
- Added LDAP, XPath, and template injection.
- Added `--min-confidence`. Low-confidence findings and findings in test files are now hidden by default, and the summary shows how many.
- `# canop: ignore` comments now work for every finding, and can name a rule, as in `# canop: ignore[crypto.weak-hash]`.
- `--taint-mode fast` now runs the checks that do not need taint analysis.
- Added detection of cross-site scripting in HTML returned from Flask views and in Flask, Django, and FastAPI response objects.
- Added `pathlib`, `codecs.open`, and more `os` file operations as path traversal sinks, and Flask's `query_string`, `view_args`, and `get_data()` as sources.
- Added detection of functions that insert a parameter into an SQL statement as a value, such as `"... WHERE name = '%s'" % name`, even when no caller is visible.
- Added SQL injection support for more database libraries, including MySQL Connector, psycopg 3, asyncpg, and pandas, and for Django `raw()` queries.
- Added deserialization sinks for `pickle.load`, `dill`, `cloudpickle`, `joblib`, NumPy, PyTorch, pandas, and more `yaml` loaders. `yaml.load(data, SafeLoader)` is no longer reported.
- `--taint-mode deep` now also reports parameters that reach code execution or deserialization calls, at low confidence.
- Reduced false alarms: URLs built with `url_for` or `reverse`, text placed after a fixed host, host allowlists, `..` checks, resolved base-directory checks, and Flask session data are now understood.
- Requests to a fixed host are no longer reported as SSRF when only the path or query is untrusted.
- Data passed to functions, classes, and inherited methods from other files of the project is no longer assumed to come back unchanged. This removes most false alarms on real projects, but misses flows that go through another file and back.
- The v2 engine no longer treats `self` in route handlers as request data, and understands `Path(x).name`, `path.parent == base`, `any(...)` around a check, `UUID4` parameters, `slugify`, and allowlists imported as constants.
- `--taint-engine both` and `legacy` no longer report the same problem twice under different rules.
- The benchmark now also measures `canop scan` itself, labels how far each flow travels, and checks that rewritten cases give the same results.
- Large projects are now scanned in up to four processes.
- Fixed a crash on Windows when output is sent to `NUL`.
- Added `TIERS.md`, which explains what is free and what is planned for a paid version.
- Added a language support table, a known limitations page, and a code of conduct.
- CanoP now scans Python files only, and warns instead of reporting success when no Python files or checks were run.

## 0.3.5 - 2026-11-23

- Added experimental Python taint analysis for command, code, and SQL injection paths.
- Improved CLI help and taint-mode choices.
- Fixed GitHub Actions compatibility for Python 3.8.
- Added automated package publishing for version tags.

## 0.3.4 - 2026-10-28

- Fixed YAML quoting in three security rule files so all 46 bundled rule files and 646 rules parse successfully.

## 0.3.3 - 2026-10-19

- Detects secrets accidentally left in frontend comments.
- Adds regression coverage for commented credentials and preserves comment filtering for other rules.
- Shortens the README while retaining usage, configuration, release, and detection guidance.

## 0.3.2 - 2026-09-04

- Added focused scanner and CLI regression tests.
- Added GitHub Actions CI for supported Python versions.
- Added pull request contribution checks and release tooling documentation.
- Corrected package, repository, and SARIF release metadata.
- Improved public documentation for the built-in and optional Semgrep engines.

## 0.3.1 - 2026-08-29

- Published the CanoP CLI package to PyPI.
- Added multi-language security rules, JSON/SARIF output, and AI fix prescriptions.
