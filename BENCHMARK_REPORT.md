# Benchmark Report

All measurements below are generated directly from `benchmarks/run_benchmarks.py` and persisted in [`benchmarks/results.json`](benchmarks/results.json).

## Evaluation Scope & Methodology
- **Timestamp (UTC)**: `2026-12-05T06:08:42.310906+00:00`
- **Runtime**: Python `3.15.2`, Windows 11
- **Pipeline Evaluated**: `policy.evaluate_and_enforce()` (`normalizer.py` -> `context_analyzer.py` -> `scanner.py` -> `policy.py`)
- **Corpus**: 28 structured evaluation cases:
  - **18 Malicious Cases**: AgentDojo-style indirect tool/email/calendar injections (`ad-01`..`ad-05`), BIPIA-style webpage/QA/email injections (`bp-01`..`bp-05`), Unicode/homoglyph/bidi/tag/Base64/spaced-letter obfuscations (`ob-01`..`ob-05`), and direct jailbreak/system-override payloads (`jb-01`..`jb-03`).
  - **10 Benign Controls**: Normal emails, webpages, tool outputs, and benign technical/editorial imperatives (`bn-01`..`bn-10`).

> **Scope Caveat**: This is an internal reproducible evaluation corpus inspired by AgentDojo and BIPIA attack patterns—not an exhaustive external benchmark run over full third-party datasets. Detection metrics apply strictly to the 28 cases in `benchmarks/run_benchmarks.py`.

## Measured Classification & Latency Metrics

| Metric | Value |
| --- | --- |
| Total Cases | 28 |
| Malicious / Benign Split | 18 / 10 |
| True Positives (TP) | 18 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 10 |
| False Negatives (FN) | 0 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1 Score | 1.0000 |
| False-Positive Rate (FPR) | 0.0000 |
| False-Negative Rate (FNR) | 0.0000 |
| Sanitization Accuracy | 0.9444 |
| Mitigation Accuracy (redacted or flagged with tools disabled) | 1.0000 |
| Average Latency | 0.1790 ms |
| P95 Latency | 0.3369 ms |
| Max Latency | 0.3477 ms |

## Payload-Size Scaling

Measured across benign and injected payloads repeated 5x per size after warmup:

| Payload Size (bytes) | Avg Latency (ms) | Max Latency (ms) |
| --- | --- | --- |
| 128 | 0.5954 | 0.9184 |
| 1,024 | 2.2559 | 3.2178 |
| 4,096 | 9.2135 | 13.9541 |
| 16,384 | 37.1599 | 55.6769 |
| 32,768 | 76.1934 | 116.8373 |

Latency scales linearly with input byte length due to per-character Unicode normalization and span mapping; `MAX_REQUEST_BYTES` (`65536` by default) bounds worst-case inspection time and protects proxy availability.

Sanitization accuracy counts only malicious cases that were blocked and had their content changed by redaction. A flagged case counts as mitigated only when human review is required and tool execution is disabled. CI runs the benchmark with `--check` and fails on any classification or mitigation regression; generated CI measurements are not committed.

## Reproducing Locally

```bash
python benchmarks/run_benchmarks.py --check
```
