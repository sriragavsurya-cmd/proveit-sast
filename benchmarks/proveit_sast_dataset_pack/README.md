# ProveIt-SAST Synthetic Dataset Pack v1.0.0

This package contains two intentionally separate data products:

- `demo/`: realistic-looking, display-only synthetic records for the Triage Board and Analytics Dashboard.
- `benchmark/`: 20 Python source fixtures (15 vulnerable-positive cases and 5 negative controls), remediated counterparts, and ground-truth labels for running the actual pipeline.

## Important truth-in-labeling rules

Nothing in this package is a real scan, real proof, real verdict, or measured research result. Demo records are not evaluation-eligible. Benchmark rows are evaluation inputs/labels, not scanner outputs. The real ProveIt pipeline must create its own findings and verdicts by executing Semgrep and the supported validation stages.

Every demo record carries `data_source=synthetic_demo`, `is_synthetic=true`, `is_evaluation_eligible=false`, and `is_execution_result=false`.
Every benchmark scenario carries `data_source=synthetic_ground_truth`, `is_synthetic=true`, `is_evaluation_input=true`, `is_execution_result=false`, and `scanner_execution_status=not_executed_by_dataset_generator`.

## Current project scope represented

- Python / Flask fixtures only.
- Semgrep-oriented rule pack; validate it with the Semgrep version installed in your repository before using it.
- No CodeQL fixtures and no JavaScript/Node.js fixtures.
- Only `PI-SQLI-001` is deliberately aligned to the stated current AST reachability scope: Flask request input concatenated into a SQL query passed to `execute()`. Other cases are scanner-oriented and must not be described as AST-validated.

## Contents

- `benchmark/manifest.json`: scenario manifest, ground-truth labels and support notes.
- `benchmark/scenarios.csv`: spreadsheet-friendly scenario index.
- `benchmark/fixtures/source/`: vulnerable-positive or safe negative-control inputs.
- `benchmark/fixtures/remediated/`: patched counterparts / safe versions.
- `benchmark/semgrep/proveit_synthetic_rules.yml`: candidate Semgrep rules for this corpus.
- `demo/*.json`: synthetic UI seed data for projects, alerts, hypotheses, proofs, refutations, verdicts, evidence, events and analytics.
- `schemas/`: JSON Schemas for basic provenance validation.
- `integration/ANTIGRAVITY_INTEGRATION_PROMPT.md`: safe integration task for Antigravity.
- `scripts/validate_dataset.py`: local structural and provenance checks.

## Quick start

```bash
python scripts/validate_dataset.py
semgrep --validate --config benchmark/semgrep/proveit_synthetic_rules.yml
semgrep scan --config benchmark/semgrep/proveit_synthetic_rules.yml --sarif --output /tmp/proveit-source.sarif benchmark/fixtures/source
semgrep scan --config benchmark/semgrep/proveit_synthetic_rules.yml --sarif --output /tmp/proveit-remediated.sarif benchmark/fixtures/remediated
```

The two Semgrep invocations above produce real scanner output from these synthetic files if Semgrep is installed and the rule pack validates. They do not run the rest of ProveIt. To evaluate the full project, import/run each fixture through the actual pipeline and compare its output with `benchmark/manifest.json`.

## Recommended evaluation method

1. Pin Semgrep version, project commit, rule-pack hash and Python version.
2. Run source and remediated fixtures independently in clean workspaces.
3. Save raw scanner artifacts under a run-specific directory with `data_source=real_execution` only after they have actually been generated.
4. Compare findings with the ground-truth labels in the manifest.
5. Report per-CWE precision, recall, F1, false-positive rate, false-negative rate and remediation regression rate.
6. Treat the six negative controls as important regression checks. A rule that catches positives but also flags safe controls may have poor precision.
7. Repeat runs only where the tool or agent behavior is nondeterministic; keep the scenario labels fixed.

## Synthetic data cautions

- All domains use `.test` and all credentials are dummy strings.
- IP addresses, if added later, should use documentation-only ranges.
- Do not test against external websites or services.
- Do not cite `demo/analytics.json` as research results.
- Do not combine `synthetic_demo` rows with `real_execution` rows in a benchmark query.
