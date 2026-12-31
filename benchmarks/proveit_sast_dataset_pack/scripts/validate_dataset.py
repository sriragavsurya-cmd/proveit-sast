#!/usr/bin/env python3
"""Validate the ProveIt-SAST synthetic dataset pack; no project DB writes."""
from pathlib import Path
import json, sys, hashlib
ROOT = Path(__file__).resolve().parents[1]
errors = []
def load(rel):
    try: return json.loads((ROOT / rel).read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"Could not load {rel}: {exc}"); return None
manifest = load("benchmark/manifest.json")
if manifest:
    rows = manifest.get("scenarios", [])
    if len(rows) != 20: errors.append(f"Expected 20 benchmark scenarios, got {len(rows)}")
    ids = [r.get("id") for r in rows]
    if len(ids) != len(set(ids)): errors.append("Duplicate scenario IDs")
    for r in rows:
        for key in ("source_path", "remediated_path"):
            p = ROOT / r.get(key, "")
            if not p.is_file(): errors.append(f"Missing fixture: {r.get(key)}")
        if r.get("data_source") != "synthetic_ground_truth": errors.append(f"Bad data_source: {r.get('id')}")
        if r.get("is_synthetic") is not True or r.get("is_evaluation_input") is not True: errors.append(f"Bad synthetic/evaluation flags: {r.get('id')}")
        if r.get("is_execution_result") is not False: errors.append(f"Ground-truth row marked as execution result: {r.get('id')}")
        if r.get("scanner_execution_status") != "not_executed_by_dataset_generator": errors.append(f"Unexpected scanner status: {r.get('id')}")
    scope = [r for r in rows if r.get("reachability_scope", "").startswith("within_current_ast_scope")]
    if [r.get("id") for r in scope] != ["PI-SQLI-001", "PI-NEG-016"]:
        errors.append("Expected SQLI-001 and its negative control to be the only current-AST-scope rows")

for rel in ["demo/projects.json", "demo/alerts.json", "demo/hypotheses.json", "demo/proofs.json", "demo/refutations.json", "demo/verdicts.json", "demo/evidence.json", "demo/timeline_events.json"]:
    data = load(rel)
    if isinstance(data, list):
        for row in data:
            if row.get("data_source") != "synthetic_demo": errors.append(f"Bad demo data_source in {rel}: {row.get('id')}")
            if row.get("is_synthetic") is not True: errors.append(f"Bad is_synthetic in {rel}: {row.get('id')}")
            if row.get("is_execution_result") is not False: errors.append(f"Demo row missing/invalid is_execution_result=false in {rel}: {row.get('id')}")
            if row.get("is_evaluation_eligible") is not False: errors.append(f"Demo row missing/invalid is_evaluation_eligible=false in {rel}: {row.get('id')}")
analytics = load("demo/analytics.json")
if analytics and (analytics.get("data_source") != "synthetic_demo" or analytics.get("is_synthetic") is not True or analytics.get("is_evaluation_eligible") is not False or analytics.get("is_execution_result") is not False):
    errors.append("Demo analytics provenance flags are invalid")
if analytics:
    summary = analytics.get("summary", {})
    counted = sum(int(summary.get(k, 0)) for k in ("proven", "refuted", "unknown", "in_progress", "new"))
    if counted != int(summary.get("alerts_total", -1)):
        errors.append(f"Demo analytics lifecycle totals do not sum to alerts_total: {counted} != {summary.get('alerts_total')}")

if errors:
    print("DATASET VALIDATION FAILED")
    for e in errors: print(" -", e)
    sys.exit(1)
print("DATASET VALIDATION PASSED")
print(f"Benchmark scenarios: {len(manifest['scenarios'])}")
print(f"Positive vulnerable cases: {manifest['positive_vulnerable_count']}")
print(f"Negative controls: {manifest['negative_control_count']}")
print("Demo data: synthetic-only and excluded from evaluation")
print("Scanner execution: NOT performed by this validator")
