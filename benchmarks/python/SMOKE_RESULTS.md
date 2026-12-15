# Python taint benchmark results

- Generated: 2026-12-15T14:21:45+00:00
- Repository revision: `288f85c2a8cf27738cca60d3d71880f6da4f5d7b (working tree dirty)`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 150 labeled cases (75 vulnerable, 75 safe; 50.0% safe), 715 LOC
- Scope: hand-authored Python regression corpus; not a real-world app benchmark.

## Overall and per-kind metrics

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 10 | 16 | 65 | 38.5% | 13.3% | 19.8% | 0.946s |
| legacy | cmd | 1 | 5 | 9 | 16.7% | 10.0% | 12.5% | 0.946s |
| legacy | code | 5 | 7 | 5 | 41.7% | 50.0% | 45.5% | 0.946s |
| legacy | deser | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.946s |
| legacy | path | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.946s |
| legacy | redirect | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.946s |
| legacy | sql | 4 | 4 | 6 | 50.0% | 40.0% | 44.4% | 0.946s |
| legacy | ssrf | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.946s |
| legacy | xss | 0 | 0 | 9 | 0.0% | 0.0% | 0.0% | 0.946s |
| v2 | overall | 75 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | cmd | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | code | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | deser | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | path | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | redirect | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | sql | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | ssrf | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |
| v2 | xss | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 1.077s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 1.522s | 1.233-2.500s |
| v2 | 4.567s | 4.047-4.615s |

- Synthetic 10K LOC limit (<5s): **pass (4.567s)**.

## Scope

- P10 labeled-corpus target (>=150 cases, >=40% safe): **pass** (150 cases; 50.0% safe).

This is a hand-authored regression corpus; its results apply only to these cases and the synthetic throughput input, not to real applications.

The remaining P10 release gates are not complete: pinned revisions of 10–15 real applications, manual labels for about 150 real findings, about 15 vulnerable/patched CVE pairs, and full performance/crash validation. Keep v2 opt-in until those gates pass.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
