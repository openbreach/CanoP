# Python taint benchmark results

- Generated: 2026-12-12T11:02:32+00:00
- Repository revision: `3a5d597e61ea850dfe29367fab0d870fff1e7f95`
- Python: `3.13.1`
- Platform: `Windows 11 (AMD64)`
- Corpus: 17 labeled cases (9 vulnerable, 8 safe; 47.1% safe), 67 LOC
- Scope: hand-authored smoke suite only; not a release-gate corpus.

## Overall and per-kind metrics

| Engine | Sink kind | TP | FP | FN | Precision | Recall | F1 | Scan time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| legacy | overall | 4 | 2 | 5 | 66.7% | 44.4% | 53.3% | 0.633s |
| legacy | cmd | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.633s |
| legacy | code | 2 | 1 | 0 | 66.7% | 100.0% | 80.0% | 0.633s |
| legacy | deser | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.633s |
| legacy | path | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.633s |
| legacy | redirect | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.633s |
| legacy | sql | 1 | 1 | 0 | 50.0% | 100.0% | 66.7% | 0.633s |
| legacy | ssrf | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.633s |
| legacy | xss | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.633s |
| v2 | overall | 9 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | cmd | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | code | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | deser | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | path | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | redirect | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | sql | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | ssrf | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |
| v2 | xss | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.691s |

## Synthetic 10K LOC scan

Each engine scans a deterministic, generated 10,000-line Python file containing 100 independent functions. Times are the median of three runs; the reported range shows all three measurements. This is a repeatable throughput check, not a representative substitute for a real application.

| Engine | Median wall time (3 runs) | Wall-time range |
| --- | ---: | ---: |
| legacy | 0.951s | 0.907-0.959s |
| v2 | 2.123s | 2.076-2.181s |

- Synthetic 10K LOC limit (<5s): **pass (2.123s)**.

## Scope

This is a small, hand-authored smoke suite. Its measurements describe only these cases and this synthetic input; they are not a release certification.

P10's release gates are **not met**: the target is at least 150 labeled cases (including at least 40% safe look-alikes), pinned revisions of 10–15 real applications, manual labels for about 150 real findings, about 15 vulnerable/patched CVE pairs, and full performance/crash validation. This smoke suite does not include those datasets. Keep v2 opt-in until the complete release gates pass.

No random inputs are used. The case annotations and tool configuration are version-controlled alongside this report.
