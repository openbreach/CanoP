# Changelog

All notable changes to CanoP are documented here.

## Unreleased

- Removed the optional Semgrep integration. CanoP now relies only on its own engine.
- Removed all 646 bundled pattern rules, and with them JavaScript and TypeScript scanning. Secrets, weak cryptography, and insecure settings in Python are now found by the new checks listed below.
- CanoP now needs Python 3.11 or newer. Version 0.3.5 also worked on Python 3.8 to 3.10.
- Removed the workflow that published the package when a version was tagged.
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

Settings and exit codes:

- `.canop.yml` now works. It was documented and created by `canop init`, but never read. If a project already has this file, `canop scan` can now exit with code 1 because of its limits.
- A scan that cannot run now exits with code 2 instead of 0. This also applies if `--fail-on`, `--min-score`, or a limit in `.canop.yml` is used and no Python file could be analyzed.
- A scan that analyzed nothing no longer gets a score of 100. `security_score` and `security_grade` are `null` in JSON.
- `canop scan` accepts a single file.
- `--changed` no longer crashes in a folder without Git or without commits, finds changed files when scanning a subfolder, and works with the legacy engine on Windows.
- `.canopignore` now follows `.gitignore` rules, including `!`, `/` at the start, and `**`. Some patterns match differently than before; for example, `docs` now ignores the whole folder, and `src/*.py` no longer matches subfolders.
- All engines and the file count now use the same list of files. Virtual environments are recognized by any name, and folders called `env`, `bin`, `obj`, `target`, and `vendor` are scanned and counted unless they are ignored.
- Files that are too large or cannot be parsed are counted as "Not analyzed", and listed by `--verbose` and in JSON.
- Files with a byte order mark or a declared encoding are no longer skipped.
- The summary shows the severity of less certain findings that were left out, and `--fail-on` warns when it did not count some of them.
- `--limit` applies to traces and fix recommendations too, and must be at least 1.
- `--verbose` shows the engine and settings, also for the legacy engine.

Security score:

- The score is calculated in a new way, so it cannot be compared with scores from older versions, and limits such as `--min-score 85` may need a new value. Before, every finding took away a fixed number of points, and a few of them were enough for a score of 0.
- Now each finding adds risk points: 27 for CRITICAL, 9 for HIGH, 3 for MEDIUM, and 1 for LOW. Medium confidence counts two thirds, and low confidence one third. Repeats of one kind of problem count less each time.
- The score is `100 * allowance / (allowance + risk points)`. The allowance is 36 for up to 1,000 lines, and 36 more each time the code is ten times larger. The score never reaches 0.
- The worst problem limits the score, whatever the size of the project: CRITICAL to 64 (D), HIGH to 79 (C), and MEDIUM to 89 (B). Low-confidence findings set no limit. The grades still start at the same scores.
- The summary shows which problems make up the risk, and the score you would reach by fixing the worst ones first. JSON reports contain this list as `score_breakdown`.

Terminal output:

- Findings are grouped by kind of problem. Each kind says what an attacker could do and how to fix it, once, followed by every place where it was found.
- Traces show the code line by line from `INPUT` to `DANGER`, with a plain description of each step, instead of names from inside the engine such as `FormattedValue`.
- The terminal shows the 10 most important findings by default instead of 50. It then says how many more there are, in total and for each kind of problem. Use `--all` for every finding, or `--limit N` to choose. The worst come first, and different kinds of the same severity take turns, so one frequent problem does not hide the others. Reports, the score, and `--fail-on` still count every finding.
- The score and summary are shown last, so that they stay visible after a long list.
- Internal messages such as `summary_skipped`, and Python's own warnings about scanned code, are no longer printed in the middle of a scan. The summary counts code that was too large or complex to check fully as "Partly checked". `--verbose` shows where it is, and JSON reports list it as `code_partly_analyzed`.
- Control characters in scanned code can no longer change what the terminal shows.

Reports:

- Findings have a `title` and an `impact` in JSON. Messages and trace descriptions, also in SARIF, are written in plain language. SARIF rules now include the impact and the fix.
- Findings are now named after the rule in `canop/rules/`, as in `py.system` or `py.sql.execute`. The names `CANOP-TAINT-CODE-INJECTION`, `CANOP-TAINT-COMMAND-INJECTION`, and `CANOP-TAINT-SQL-INJECTION` are gone. The same call has the same name in every engine.
- The legacy engine no longer labels code injection as SQL injection, respects ignore comments, and reports where data comes from, including in SARIF `codeFlows`.
- Removed the JSON fields `rules_loaded`, `category_count`, and `prescription`, which were always empty.

Detection:

- Arguments passed by name are now recognized, as in `requests.get(url=value)` or `subprocess.run(args=value, shell=True)`.
- Added `subprocess.getoutput`, `asyncio` subprocesses, `os.exec*` and `os.spawn*`, `aiohttp`, `httpx.stream`, the destination of `shutil` copies, and redirect and file responses in Django, FastAPI, and Starlette.
- Fixed `requests.request` and `httpx.request`, which looked at the method instead of the URL.
- Added `self.request` and `self.kwargs` in Django views, URL parameters of Django views, and keyword-only parameters of FastAPI routes.
- `--taint-mode deep` now treats `argparse` options as untrusted.
- Reduced false alarms: `.get()` on dictionaries and caches, `.run()` on unrelated objects, `<int:id>` in Flask routes, `@mock.patch`, choices between fixed values, enum and optional number parameters, hashes used as file names, and paths after a trusted address.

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
