# Python taint benchmark results

- Generated: 2027-01-01T15:37:10+00:00
- Repository revision: `b2ff044a1f12f53a6ed319a090f90a668af033bc (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 154 labeled cases (77 vulnerable, 77 safe; 50.0% safe), 731 LOC
- Scope: hand-authored Python regression corpus; not a real-world app benchmark.

## Overall and per-kind metrics

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 10 | 20 | 67 | 33.3% | 13.0% | 18.7% | 0.278s |
| legacy | cmd | 1 | 5 | 9 | 16.7% | 10.0% | 12.5% | 0.278s |
| legacy | code | 5 | 7 | 5 | 41.7% | 50.0% | 45.5% | 0.278s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.278s |
| legacy | path | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.278s |
| legacy | redirect | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.278s |
| legacy | sql | 4 | 8 | 8 | 33.3% | 33.3% | 33.3% | 0.278s |
| legacy | ssrf | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.278s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.278s |
| v2 | overall | 77 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | sql | 12 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.608s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 0.454s | 0.453-0.520s |
| v2 | 1.964s | 1.903-2.052s |

- Synthetic 10K LOC limit (<5s): **pass (1.964s)**.

## Scope

- Labeled-corpus thresholds (>=150 cases, >=40% safe): **pass** (154 cases; 50.0% safe).

This is a hand-authored regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications.

Real-world detection quality has not been measured. Evaluating pinned applications, manually reviewing findings, and comparing vulnerable and patched revisions are still needed. Treat v2 results as preliminary until this broader validation is complete.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
