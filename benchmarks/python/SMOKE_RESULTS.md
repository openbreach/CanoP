# Python taint benchmark results

- Generated: 2026-12-15T16:10:22+00:00
- Repository revision: `c36fdccc2a9c34bfd2cbf4b4c930f508819cf06d (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 150 labeled cases (75 vulnerable, 75 safe; 50.0% safe), 715 LOC
- Scope: hand-authored Python regression corpus; not a real-world app benchmark.

## Overall and per-kind metrics

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 10 | 16 | 65 | 38.5% | 13.3% | 19.8% | 1.008s |
| legacy | cmd | 1 | 5 | 9 | 16.7% | 10.0% | 12.5% | 1.008s |
| legacy | code | 5 | 7 | 5 | 41.7% | 50.0% | 45.5% | 1.008s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 1.008s |
| legacy | path | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 1.008s |
| legacy | redirect | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 1.008s |
| legacy | sql | 4 | 4 | 6 | 50.0% | 40.0% | 44.4% | 1.008s |
| legacy | ssrf | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 1.008s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 1.008s |
| v2 | overall | 75 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | sql | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.241s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 1.312s | 1.311-1.437s |
| v2 | 3.060s | 3.042-3.172s |

- Synthetic 10K LOC limit (<5s): **pass (3.060s)**.

## Scope

- Labeled-corpus thresholds (>=150 cases, >=40% safe): **pass** (150 cases; 50.0% safe).

This is a hand-authored regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications.

Real-world detection quality has not been measured. Evaluating pinned applications, manually reviewing findings, and comparing vulnerable and patched revisions are still needed. Keep v2 opt-in until this broader validation is complete.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
