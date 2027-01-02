# Known Limitations

What CanoP does not catch today. No findings does not mean the code is secure.

## Languages

CanoP scans Python files only. See the language table in the [README](README.md#language-support).

It does not detect whether code was written by AI. All code is checked in the same way.

## Calls and files

- **Other files:** data passed to a function or class from another file of your project is not followed any further, and the result is treated as safe. If `helper.run(x)` passes `x` to `os.system`, or `helper.build(x)` returns `x` unchanged, a caller in a different file is not reported. This includes methods inherited from a base class in another file.
- **Same file:** calls to functions and methods defined in the same file are followed.
- **Returned closures:** arguments captured by a closure that is returned and called later are not tracked.
- **Unknown calls:** for installed libraries, and methods of objects CanoP knows nothing about, the result is assumed to still be untrusted if an argument was. This can cause false positives when a library cleans the data in a way CanoP does not know about.

## Sources and sinks

- **Parameters:** ordinary function parameters are treated as safe, with one exception: a parameter inserted into an SQL statement as a value is reported, unless it is annotated as a non-text type or the function is called in the same file. Parameters of recognized framework handlers, such as FastAPI routes, are treated as untrusted. `--taint-mode deep` also reports parameters that reach code execution or deserialization calls.
- **SQL escaping helpers:** functions whose names say they escape SQL, such as `quote_identifier`, are trusted when they come from a library.
- **Modeled calls only:** only the sources, sinks, and sanitizers in `canop/rules/taint-*.yml` are recognized.
- **Lower-confidence sources:** environment variables, HTTP responses, and `argparse` options are only treated as untrusted with `--taint-mode deep`. `sys.argv` and `input()` always are.
- **Django URL parameters:** these are reported at medium confidence, because their type is set in another file. Names such as `pk`, `id`, and `user_id` are assumed to be numbers. In functions, they are only recognized if the function returns a Django response and is not called in the same file.
- **HTTP clients:** calls such as `session.get(url)` are recognized if the client is created or annotated in the same file, or is a parameter or field named like one. Classes that inherit from a client are not.
- **Requests to a fixed host:** these are not reported as SSRF when untrusted input only changes the path or query, as in `requests.get("https://api.example.com/" + x)` or `requests.get(f"{base_url}/{x}")`.
- **Redirect checks:** imported functions whose names say they check a URL, such as `is_safe_redirect`, are trusted.
- **Starting programs:** for calls that use no shell, such as `os.execvp`, only the program is checked, not its arguments.
- **HTML responses:** text is not reported when it passed through an unknown library function, because that function may escape it.

## Data flow

- **Branches that never run:** conditions are not evaluated, so code behind an always-false check can still be reported.
- **Command lists in variables:** `args = ["ls", folder]` followed by `subprocess.run(args)` is reported, although passing a list is safe. The list is only recognized inside the call.
- **Unusual validation:** custom checks that CanoP does not recognize can cause false positives.
- **Implicit flows:** choosing between fixed values based on untrusted input is not reported.

## Secrets, cryptography, and settings

- Only Python files are checked, so secrets in `.env`, YAML, or notebooks are missed.
- Passwords and secrets are recognized by the name they are assigned to. A secret in a variable with an unrelated name is only found if it has a known provider format.
- Weak hashes and the `random` module are low confidence, and hidden by default, unless a nearby name suggests a security use.
- Settings are checked where they are written. A value changed later or loaded from elsewhere is not followed.
- Vulnerable dependencies are not checked.

## Hidden by default

Low-confidence findings are hidden. This includes everything in test files, even provider keys, and insecure settings and hardcoded passwords in example folders. Hidden findings do not lower the score and do not fail `--fail-on` or the limits in `.canop.yml`, but the summary shows how many there are. Use `--min-confidence low` to include them.

## Skipped code

- Files that cannot be parsed are skipped with a warning. CanoP understands the syntax of the Python version it runs on, so run it with the version that your project uses, or a newer one.
- Files larger than 1 MB are skipped.
- Virtual environments, caches, `.git`, `node_modules`, `site-packages`, `build`, and `dist` are skipped, unless you scan one of their files by name.
- Very large or complex functions can exceed the analysis time or size limit.

## Legacy engine

`--taint-engine legacy` only finds code, command, and SQL injection. It does not recognize sanitizers or follow data between functions, so it misses more and has more false positives; the [benchmark results](benchmarks/python/SMOKE_RESULTS.md) compare both engines. `--taint-mode deep` does not change it.

## Measurement

The benchmark is a small hand-written suite. False positives were checked by hand on [six real projects](benchmarks/python/REAL_PROJECTS.md). How many real vulnerabilities are missed has not been measured yet.

Found something missing here? Please open an issue.
