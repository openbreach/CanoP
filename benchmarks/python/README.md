# Python taint benchmark

Run the deterministic, labeled corpus from the repository root:

```powershell
python benchmarks/python/run.py --check-v2
```

The runner measures CanoP's legacy and v2 analyzers against the labeled cases
and records the repository revision, corpus size, per-kind precision/recall/F1,
smoke-suite time, and the median/range from three 10,000-LOC scans. It writes
results to `SMOKE_RESULTS.md`.

Both analyzers run in fresh processes for timing; command startup is included.

Each case's first line is `# expect: none` or `# expect: <rule_id>@<line>`.
`safe_` and `vuln_` filenames are not used to infer expected results; the
annotation is authoritative. The corpus has 150 labeled cases, split evenly between vulnerable examples
and safe controls. `--check-v2` enforces at least 150 labeled cases, at least
40% safe cases, exact expected rule IDs and locations, and the 5-second
synthetic 10K LOC limit. It includes import aliases and `from ... import ...`,
nested attribute access, in-file helper flows, sanitizer controls, and Flask,
Django, and FastAPI request sources.

This is a hand-authored regression corpus, not a representative application
benchmark. Passing it does not establish real-world detection quality.
Evaluating pinned real-world repositories, manually reviewing findings, and
comparing vulnerable and patched revisions are still needed. Results apply
only to these cases and the environment documented in the report.
