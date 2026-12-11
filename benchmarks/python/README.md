# Python taint benchmark

Run the deterministic, self-contained corpus from the repository root:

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
annotation is authoritative. `--check-v2` fails if v2 misses a labeled case
or reports on a case labeled safe. It is intended for fast CI feedback, not
as evidence that the full release gates are satisfied. Results include
engine-by-engine metrics to inform CanoP's internal release evaluation.

The current corpus is a small, hand-authored smoke suite, not a
representative application benchmark. It does not contain the P10 target of
150 labeled cases, pinned real-world repositories, manual triage, or CVE
revision pairs. Results apply only to the cases and environment documented in
the report.
