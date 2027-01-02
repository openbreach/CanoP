# Python taint benchmark results

- Generated: 2027-01-02T05:53:01+00:00
- Repository revision: `01ef632ec07ab1824638acfb4e96315dc5a16a55 (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 189 labeled cases (107 vulnerable, 82 safe; 43.4% safe), 1,148 LOC
- Hand-written regression corpus; not a real-world app benchmark.

`legacy` and `v2` are single taint engines. `cli` is `canop scan` with default options, including the other checks: what users see.

## By scope

How far the data travels: inside one function, between functions in one file, or between files. Flows between files are not followed, so those misses are expected.

| Engine | Scope | Found | Missed | False positives |
| --- | --- | ---: | ---: | ---: |
| legacy | intra | 8 | 70 | 11 |
| legacy | inter-function | 3 | 18 | 0 |
| legacy | inter-file | 2 | 6 (expected) | 3 |
| v2 | intra | 78 | 0 | 0 |
| v2 | inter-function | 21 | 0 | 0 |
| v2 | inter-file | 0 | 8 (expected) | 0 |
| cli | intra | 78 | 0 | 0 |
| cli | inter-function | 21 | 0 | 0 |
| cli | inter-file | 0 | 8 (expected) | 0 |

## Overall and per-kind metrics

Expected misses are left out here.

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 11 | 14 | 88 | 44.0% | 11.1% | 17.7% | 0.736s |
| legacy | cmd | 1 | 3 | 13 | 25.0% | 7.1% | 11.1% | 0.736s |
| legacy | code | 4 | 4 | 5 | 50.0% | 44.4% | 47.1% | 0.736s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | ldap | 0 | 0 | 3 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | path | 0 | 0 | 12 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | redirect | 0 | 0 | 11 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | sql | 6 | 7 | 7 | 46.2% | 46.2% | 46.2% | 0.736s |
| legacy | ssrf | 0 | 0 | 13 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | template | 0 | 0 | 3 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | xpath | 0 | 0 | 3 | 0.0% | 0.0% | 0.0% | 0.736s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.736s |
| v2 | overall | 99 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | cmd | 14 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | code | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | ldap | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | path | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | redirect | 11 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | sql | 13 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | ssrf | 13 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | template | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | xpath | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.178s |
| cli | overall | 99 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | cmd | 14 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | code | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | ldap | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | path | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | redirect | 11 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | sql | 13 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | ssrf | 13 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | template | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | xpath | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |
| cli | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.822s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 0.977s | 0.939-1.028s |
| v2 | 2.852s | 2.772-3.056s |
| cli | 3.672s | 3.635-3.756s |

- Synthetic 10K LOC limit (<5s): **pass (2.852s)**.

## Limits of this benchmark

- Labeled-corpus thresholds (>=150 different cases, >=40% safe): **pass** (189 cases; 43.4% safe).

This is a hand-written regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications. See REAL_PROJECTS.md for false positives on real projects. How many real vulnerabilities are missed has not been measured.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
