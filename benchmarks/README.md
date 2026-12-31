# ProveIt-SAST Benchmark Data

Synthetic benchmark dataset for evaluating the ProveIt-SAST agentic SAST platform.

This directory contains labeled ground-truth data used by `evaluation/run_benchmark.py`
to compare raw SAST findings against the agentic verification pipeline.

## Structure

- `benchmark_alerts.json` — Labeled alerts with ground-truth verdicts (proven/refuted/unknown)
- `sarif_scan_results.json` — Raw Semgrep/CodeQL SARIF output
- `projects.json` — Benchmark project configurations
- `ground_truth.json` — Ground-truth labels for precision/recall computation

## Data Categories

Each alert includes:
- CWE classification (CWE-89 SQLi, CWE-79 XSS, CWE-78 OS Command Injection, etc.)
- Severity (info, low, medium, high, critical)
- File path and line numbers
- Ground-truth verdict (proven = exploitable, refuted = false positive, unknown = inconclusive)
- Reachability status (reachable / not reachable)
- Proof status (proof fired / proof did not fire)
