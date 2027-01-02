# Python taint benchmark results

- Generated: 2027-01-02T04:03:14+00:00
- Repository revision: `3fdf67ccbd49a2ff399df7ace884e935221be5cf (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 176 labeled cases (85 vulnerable, 91 safe; 51.7% safe), 1,029 LOC
- Distinct sources: 84 vulnerable, 50 safe. The rest repeat another case under a different name.
- Hand-written regression corpus; not a real-world app benchmark.

`legacy` and `v2` are single taint engines. `cli` is `canop scan` with default options, including the other checks: what users see.

## By scope

How far the data travels: inside one function, between functions in one file, or between files. Flows between files are not followed, so those misses are expected.

| Engine | Scope | Found | Missed | False positives |
| --- | --- | ---: | ---: | ---: |
| legacy | intra | 7 | 53 | 20 |
| legacy | inter-function | 3 | 14 | 0 |
| legacy | inter-file | 2 | 6 (expected) | 3 |
| v2 | intra | 60 | 0 | 0 |
| v2 | inter-function | 17 | 0 | 0 |
| v2 | inter-file | 0 | 8 (expected) | 0 |
| cli | intra | 60 | 0 | 0 |
| cli | inter-function | 17 | 0 | 0 |
| cli | inter-file | 0 | 8 (expected) | 0 |

## Overall and per-kind metrics

Expected misses are left out here.

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 10 | 23 | 67 | 30.3% | 13.0% | 18.2% | 0.302s |
| legacy | cmd | 1 | 6 | 9 | 14.3% | 10.0% | 11.8% | 0.302s |
| legacy | code | 5 | 8 | 5 | 38.5% | 50.0% | 43.5% | 0.302s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.302s |
| legacy | path | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.302s |
| legacy | redirect | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.302s |
| legacy | sql | 4 | 9 | 8 | 30.8% | 33.3% | 32.0% | 0.302s |
| legacy | ssrf | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.302s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.302s |
| v2 | overall | 77 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | sql | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.982s |
| cli | overall | 77 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | sql | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |
| cli | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.485s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 0.509s | 0.499-0.511s |
| v2 | 2.082s | 2.016-2.107s |
| cli | 2.638s | 2.599-2.714s |

- Synthetic 10K LOC limit (<5s): **pass (2.082s)**.

## Limits of this benchmark

- Labeled-corpus thresholds (>=150 cases, >=40% safe): **pass** (176 cases; 51.7% safe).

This is a hand-written regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications. See REAL_PROJECTS.md for false positives on real projects. How many real vulnerabilities are missed has not been measured.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
