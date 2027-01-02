# Known Limitations

What CanoP does not catch today. No findings does not mean the code is secure.

## Languages

CanoP scans Python files only. See the language table in the [README](README.md#language-support).

## Calls and files

- **Other files:** data passed to a function or class from another file of your project is not followed any further, and the result is treated as safe. If `helper.run(x)` passes `x` to `os.system`, or `helper.build(x)` returns `x` unchanged, a caller in a different file is not reported. This includes methods inherited from a base class in another file.
- **Same file:** calls to functions and methods defined in the same file are followed.
- **Returned closures:** arguments captured by a closure that is returned and called later are not tracked.
- **Unknown calls:** for installed libraries, and methods of objects CanoP knows nothing about, the result is assumed to still be untrusted if an argument was. This can cause false positives when a library cleans the data in a way CanoP does not know about.

## Sources and sinks

- **Parameters:** ordinary function parameters are treated as safe, with one exception: a parameter inserted into an SQL statement as a value is reported, unless it is annotated as a non-text type or the function is called in the same file. Parameters of recognized framework handlers, such as FastAPI routes, are treated as untrusted. `--taint-mode deep` also reports parameters that reach code execution or deserialization calls.
- **SQL escaping helpers:** functions whose names say they escape SQL, such as `quote_identifier`, are trusted when they come from a library.
- **Modeled calls only:** only the sources, sinks, and sanitizers in `canop/rules/taint-*.yml` are recognized.
- **Lower-confidence sources:** environment variables and HTTP responses are only treated as untrusted with `--taint-mode deep`.
- **Requests to a fixed host:** these are not reported as SSRF when untrusted input only changes the path or query, as in `requests.get("https://api.example.com/" + x)`.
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

Low-confidence findings are hidden. This includes everything in test files, and insecure settings and hardcoded passwords in example folders. Use `--min-confidence low` to see them.

## Skipped code

- Files that cannot be parsed are skipped with a warning.
- Very large or complex functions can exceed the analysis time or size limit.

## Measurement

The benchmark is a small hand-written suite. False positives were checked by hand on [six real projects](benchmarks/python/REAL_PROJECTS.md). How many real vulnerabilities are missed has not been measured yet.

Found something missing here? Please open an issue.
