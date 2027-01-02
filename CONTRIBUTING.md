# Contributing to CanoP

First off, thank you for considering contributing to CanoP!

Since CanoP targets AI-generated code vulnerabilities, **we heavily rely on the community** to help us track the new and creative ways that LLMs write insecure code.

Most detection changes only need a short YAML entry, not engine code.

## Adding a Source, Sink, or Sanitizer

CanoP's Python taint engine reports untrusted data that reaches a dangerous call. What it recognizes is defined in three files in `canop/rules/`:

- `taint-sources.yml`: where untrusted data enters, e.g. `flask.request.args`
- `taint-sinks.yml`: dangerous calls, e.g. `os.system`
- `taint-sanitizers.yml`: calls that make data safe, e.g. `shlex.quote`

For example, a sink looks like this:

```yaml
  - {id: py.system, engine: taint, name: os.system, arg: 0, kind: cmd, severity: CRITICAL, cwe: CWE-78, requires_import: [os]}
```

- `engine` is always `taint` here. Problems that depend on where data comes from belong in these files, never in `checks.yml`, which would report them even when the data is safe.
- `id` is the rule name that users see in reports and write in `# canop: ignore[...]` comments.
- `arg` is the position of the dangerous argument, `any`, or `receiver` for methods of a path object such as `Path(x).read_text()`. Add `keyword` if the argument can also be passed by name; it can be a list if libraries use different names.
- `kind` is one of `code`, `cmd`, `sql`, `path`, `ssrf`, `xss`, `deser`, `redirect`, `ldap`, `template`, or `xpath`. What users read about each kind is in `canop/taint/wording.py`.
- `requires_import` lists modules, one of which the file must import. Names that start with `*.` match a method of any object, so they need this or a `condition`.
- `condition` is an optional extra check, implemented in `_condition_matches` in `canop/taint/transfer.py`. For example, `shell_or_string` ignores commands passed as a list.
- `confidence` is `HIGH` unless set to `MEDIUM` or `LOW`, for calls that are often harmless.

Add one vulnerable and one safe case under `benchmarks/python/cases/`, as described in the [benchmark README](benchmarks/python/README.md), then run `python benchmarks/python/run.py --check-v2`.

Write entries from the library's own documentation. Do not copy or adapt rules from other scanners, including the Semgrep registry; their licenses may not allow it.

## Adding Another Check

Secrets, cryptography, and settings checks are described in `canop/rules/checks.yml`, with `engine: pattern`. To report a function or constant wherever it is used, add its full name under `calls` or `references`. Checks that need more context are written in `canop/checks/runner.py`.

`title` names the problem in a few words, `message` says what was found, `impact` says what an attacker could do, and `fix` says what to change. Write them for someone who has never heard of the problem. Findings are grouped by `title`, so it must be unique.

Every check needs a vulnerable example and a safe look-alike in `tests/test_checks.py`.

## Python Core Development

If you'd like to contribute to the core CLI engine (`canop/`):

1. Clone the repository.
2. Run `pip install -e .` with Python 3.11 or newer.
3. The core scanning logic is located in `canop/scanner.py` and `canop/taint/`.
4. Ensure the tool does not crash and remains an offline-first dependency.
5. Run `python -m unittest discover -s tests -v` before opening a pull request.
6. If you change `LANGUAGES.yml`, run `python tools/language_matrix.py --write` to update the README.
7. If detection behavior changes, update `KNOWN_LIMITATIONS.md`.

To inspect line and branch coverage, install the development dependencies with
`python -m pip install -r requirements-dev.txt`, then run:

```sh
python -m coverage run -m unittest discover -s tests -v
python -m coverage report --fail-under=80
```

## Sign Your Commits

CanoP uses the [Developer Certificate of Origin](https://developercertificate.org/) (DCO). Signing off confirms that you wrote the change or have the right to submit it under the MIT License. There is no separate agreement to sign.

Add the sign-off with `-s`:

```sh
git commit -s -m "your message"
```

If you forgot it on your last commit, run `git commit --amend -s --no-edit`.

## Submitting Pull Requests

- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Keep PRs focused on a single feature or rule group.
- If adding a rule, include a small example in the PR description of the vulnerable code you are trying to catch.
- Include or update a regression test for behavior changes.
- We aim to acknowledge pull requests within seven days. Review time may be longer for changes to the scanner engine or security-sensitive behavior.
