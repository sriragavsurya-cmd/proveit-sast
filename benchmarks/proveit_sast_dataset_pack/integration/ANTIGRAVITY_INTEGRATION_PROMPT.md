# Antigravity integration prompt — ProveIt-SAST synthetic data pack

You are integrating `proveit_sast_synthetic_dataset_pack` into the existing ProveIt-SAST repository. First inspect the actual codebase and current database migrations; do not assume that the original architecture still matches the current implementation.

## Non-negotiable data separation

1. `demo/` is presentation-only. Import it only into a dedicated demo namespace/table set or use a read-only frontend fixture adapter. Every imported row must retain `data_source='synthetic_demo'`, `is_synthetic=true`, `is_evaluation_eligible=false`, and `is_execution_result=false`.
2. `benchmark/` contains source-code inputs and ground-truth labels only. It is not scan output. Keep labels in a separate evaluation-ground-truth store or load them directly into the evaluation harness. Never insert them into production `alerts`, `proofs`, `verdicts`, `evidence`, or `audit_log` tables as if the engine produced them.
3. Real engine results must be created only by executing the actual scanner / ProveIt pipeline. Set `data_source='real_execution'` only after execution, and retain run IDs, tool versions, timestamps, raw SARIF, and artifact hashes.
4. Do not merge demo analytics with benchmark metrics. The demo analytics JSON is explicitly illustrative and must be hidden or clearly badged as synthetic.

## Scope and execution

- Inspect the existing Semgrep adapter and active rule configuration. This pack is Python/Flask only. It does not add CodeQL or JavaScript/Node.js coverage.
- Only `PI-SQLI-001` is intended to exercise the currently described Flask string-concatenation SQL injection reachability path. Do not report the other CWE cases as AST-reachability validated.
- Validate `benchmark/semgrep/proveit_synthetic_rules.yml` with the installed Semgrep version. If a rule fails validation, fix it and add a test; do not silently skip it.
- Run each `source_path` and `remediated_path` in an isolated temporary workspace. Use no public target, no external callbacks and no destructive payloads.
- Capture actual Semgrep output as SARIF/JSON. Do not construct fake SARIF and label it as scanner output.
- Evaluate source vs. remediated results against the labels in `benchmark/manifest.json`. Preserve per-scenario TP/FP/FN/TN details.
- Confirm the current database schema before writing any importer. Prefer a dedicated `demo_*` table set or a frontend-only fixture adapter if schema changes are risky this late in the semester.

## Deliverables

1. A schema-compatible importer or frontend fixture adapter, with dry-run mode.
2. A `data_source` filter in all dashboards and evaluation queries.
3. Tests proving synthetic demo records cannot enter real evaluation aggregates.
4. Tests proving ground-truth labels cannot masquerade as generated findings/verdicts.
5. A report listing each scenario's actual scanner result, expected label, and mismatch; include tool version and rule commit/hash.
6. No schema or source changes outside the directories required for this integration. Run existing tests before and after.

Stop and report if the current schema does not have a safe place for synthetic records. Do not weaken RLS, audit integrity, sandbox isolation, or auth to make the importer work.
