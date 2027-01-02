# False positives on real projects

CanoP was run with default options on six maintained open source projects, and every
reported taint finding was checked by hand. Nothing in the projects was executed.

**None of the findings was a real vulnerability.** These are well-reviewed projects, so
few were expected, but it means the numbers below are all false positives. This does not
show how many real vulnerabilities CanoP misses.

## Projects used to improve CanoP

| Project | Commit | Lines | Before | After |
| --- | --- | ---: | ---: | ---: |
| [NetBox](https://github.com/netbox-community/netbox) | `4deb5522` | 327,583 | 30 | 0 |
| [Redash](https://github.com/getredash/redash) | `ddcd4500` | 46,189 | 6 | 0 |
| [Mealie](https://github.com/mealie-recipes/mealie) | `cc2962f8` | 95,346 | 11 | 0 |

The causes were fixed and added to the benchmark as safe cases, so zero is expected here:

- Values returned by functions and base classes in other files, which had already been checked there (36 findings).
- `self` treated as request data in route handlers that are methods.
- Folder checks such as `path.resolve().parent != base` and `any(path.is_relative_to(x) for x in allowed)`.
- `Path(x).name`, `UUID4` parameters, `slugify()`, and allowlists imported as constants.

## Projects not used to improve CanoP

These were scanned only after the changes above were finished, so they are a fairer measure.

| Project | Commit | Lines | Before | After |
| --- | --- | ---: | ---: | ---: |
| [Paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) | `ab7bd765` | 167,484 | 8 | 3 |
| [Open WebUI](https://github.com/open-webui/open-webui) | `8f8ff29b` | 165,636 | 28 | 8 |
| [CTFd](https://github.com/CTFd/CTFd) | `177ba667` | 52,223 | 8 | 6 |

That is 17 false positives in 385,343 lines, or about one in 23,000. Their causes are not fixed yet:

- File name helpers that are not modeled: `werkzeug.utils.safe_join` and `pathvalidate.sanitize_filename` (3).
- Checks that are not understood: `isidentifier()`, a folder listing used as an allowlist, and a check on a repeated expression instead of a variable (5).
- SQLAlchemy queries built by a helper function in the same file (2).
- A fixed host that comes from a constant and is passed through a helper function (2).
- Paths built from a hash, a generated ID, or the last part of a URL (3).
- `.get()` on a dictionary mistaken for an HTTP request (1).
- A command-line script that writes to the path it was given (1).

## Other checks

The secrets, cryptography, and settings checks reported 11 findings in the six projects.
Two were wrong: a Jinja template that creates JSON, and a URL stored under the key
`remove_password`. The others describe the code correctly, but were in test files or
were deliberate, such as an option to turn off certificate checks.
