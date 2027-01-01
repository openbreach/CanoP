# Python taint benchmark results

- Generated: 2027-01-01T12:02:51+00:00
- Repository revision: `e3277048d34efa51d910e575338f097e6eda958a (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 154 labeled cases (77 vulnerable, 77 safe; 50.0% safe), 731 LOC
- Scope: hand-authored Python regression corpus; not a real-world app benchmark.

## Overall and per-kind metrics

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 10 | 20 | 67 | 33.3% | 13.0% | 18.7% | 0.373s |
| legacy | cmd | 1 | 5 | 9 | 16.7% | 10.0% | 12.5% | 0.373s |
| legacy | code | 5 | 7 | 5 | 41.7% | 50.0% | 45.5% | 0.373s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.373s |
| legacy | path | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.373s |
| legacy | redirect | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.373s |
| legacy | sql | 4 | 8 | 8 | 33.3% | 33.3% | 33.3% | 0.373s |
| legacy | ssrf | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.373s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.373s |
| v2 | overall | 77 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | sql | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.613s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 0.621s | 0.609-0.677s |
| v2 | 2.693s | 2.686-2.790s |

- Synthetic 10K LOC limit (<5s): **pass (2.693s)**.

## Scope

- Labeled-corpus thresholds (>=150 cases, >=40% safe): **pass** (154 cases; 50.0% safe).

This is a hand-authored regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications.

Real-world detection quality has not been measured. Evaluating pinned applications, manually reviewing findings, and comparing vulnerable and patched revisions are still needed. Treat v2 results as preliminary until this broader validation is complete.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
