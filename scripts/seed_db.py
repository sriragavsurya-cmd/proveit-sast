#!/usr/bin/env python3
"""Seed ProveIt-SAST database with synthetic benchmark data.

Inserts projects, scan runs, alerts, hypotheses, proofs, refutations,
verdicts, and evidence from two data sources:
  1. benchmarks/advanced_multi_language_vulnerabilities.json
  2. benchmarks/proveit_sast_dataset_pack/demo/ (synthetic dataset pack)
"""

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg2

DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "proveit_sast",
    "user": "postgres",
    "password": "postgres",
}

NOW = datetime.now(UTC)
BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks"


def gen_id():
    return str(uuid.uuid4())


def pg_timestamp(dt=None):
    if dt is None:
        dt = NOW
    return dt.isoformat()


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def seed():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = False
    cur = conn.cursor()

    try:
        # --- Clean slate ---
        for table in [
            "verdicts",
            "refutations",
            "proofs",
            "builds",
            "hypotheses",
            "alerts",
            "scan_runs",
            "projects",
        ]:
            cur.execute("DELETE FROM %s" % table)
        conn.commit()

        # =====================================================================
        # PART 1: Seed from advanced_multi_language_vulnerabilities.json
        # =====================================================================
        adv_data = load_json(BENCHMARK_DIR / "advanced_multi_language_vulnerabilities.json")
        vulns = adv_data["vulnerabilities"]

        # Group vulnerabilities by language/framework into projects
        project_map = {}
        project_vulns = {}

        for v in vulns:
            lang = v["language"]
            fw = v.get("framework", "generic")
            key = f"{lang}-{fw}"
            if key not in project_map:
                project_map[key] = {
                    "id": gen_id(),
                    "name": f"{fw} {lang.title()} Project",
                    "repo_url": f"https://github.com/example/{lang.lower()}-{fw.lower()}-app",
                    "build_cmd": "pip install -r requirements.txt",
                    "scope_policy": {
                        "allowed_paths": ["/app/**"],
                        "forbidden_payload_classes": ["command_injection", "data_exfiltration"],
                    },
                    "owner_id": str(uuid.uuid4()),
                    "status": "active",
                }
                project_vulns[key] = []
            project_vulns[key].append(v)

        adv_projects = list(project_map.values())
        adv_scans = []
        adv_alerts = []

        for pkey, pdata in project_map.items():
            scan_id = gen_id()
            started_at = pg_timestamp(NOW - timedelta(hours=2))
            completed_at = pg_timestamp(NOW - timedelta(hours=2) + timedelta(minutes=5))
            adv_scans.append({
                "id": scan_id,
                "project_id": pdata["id"],
                "commit_sha": "a1b2c3d" + pkey[-1] + "e5f6",
                "engine": "semgrep",
                "status": "completed",
                "started_at": started_at,
                "completed_at": completed_at,
            })

            for v in project_vulns[pkey]:
                aid = gen_id()
                adv_alerts.append({
                    "id": aid,
                    "scan_run_id": scan_id,
                    "project_id": pdata["id"],
                    "rule_id": v["cwe"],
                    "cwe": v["cwe"],
                    "file": v["file"],
                    "line_start": v["line"],
                    "line_end": v["line"],
                    "raw_severity": v["severity"],
                    "message": v.get("message", f"{v['cwe_name']} vulnerability in {v['file']}"),
                    "data_flow_steps": json.dumps([
                        {"step": 1, "node": v["source"], "type": "source"},
                        {"step": 2, "node": v["sink"], "type": "sink"},
                    ]),
                    "current_state": v["verdict"].lower(),
                    "previous_state": "hypothesizing" if v["verdict"] != "refuted" else "proven",
                    "assigned_agent": "poc_engineer" if v["verdict"] == "proven" else "refuter_validator",
                    "processing_budget": 2000,
                    "processing_timestamp": pg_timestamp(NOW - timedelta(hours=2)),
                })

        for p in adv_projects:
            cur.execute(
                """
                INSERT INTO projects (id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (p["id"], p["name"], p["repo_url"], p["build_cmd"],
                 json.dumps(p["scope_policy"]), p["owner_id"], p["status"],
                 pg_timestamp(), pg_timestamp()),
            )

        for s in adv_scans:
            cur.execute(
                """
                INSERT INTO scan_runs (id, project_id, commit_sha, engine, status, sarif_path, alert_count, started_at, completed_at, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (s["id"], s["project_id"], s["commit_sha"], s["engine"],
                 s["status"], None, len([a for a in adv_alerts if a["project_id"] == s["project_id"]]),
                 s["started_at"], s["completed_at"], pg_timestamp(), pg_timestamp()),
            )

        for a in adv_alerts:
            cur.execute(
                """
                INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file,
                    line_start, line_end, raw_severity, message, data_flow_steps,
                    current_state, previous_state, assigned_agent, processing_budget,
                    error_info, processing_timestamp, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    a["id"], a["scan_run_id"], a["project_id"], a["rule_id"], a["cwe"],
                    a["file"], a["line_start"], a["line_end"], a["raw_severity"],
                    a["message"], a["data_flow_steps"], a["current_state"],
                    a["previous_state"], a["assigned_agent"], a["processing_budget"],
                    None, a["processing_timestamp"], pg_timestamp(), pg_timestamp(),
                ),
            )

        # Create hypotheses, proofs, refutations, verdicts for advanced alerts
        for a in adv_alerts:
            hid = gen_id()
            cur.execute(
                """
                INSERT INTO hypotheses (id, alert_id, project_id, entry_point, path,
                    required_inputs, candidate_bypasses, sanitizer_analysis,
                    authentication_requirements, reachability_status, confidence,
                    created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    hid, a["id"], a["project_id"],
                    a["file"] + ":" + str(a["line_start"]),
                    json.dumps(["entry", "sink"]), json.dumps(["input1"]),
                    json.dumps([]), json.dumps({}),
                    json.dumps(["none"]),
                    "reachable" if a["current_state"] != "refuted" else "not_reachable",
                    85, pg_timestamp(), pg_timestamp(),
                ),
            )

            bid = gen_id()
            cur.execute(
                """
                INSERT INTO builds (id, project_id, commit_sha, image_digest,
                    status, dockerfile_path, buildpack_plan, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (bid, a["project_id"], gen_id()[:8], "sha256:" + uuid.uuid4().hex,
                 "completed", "FROM python:3.11-slim", json.dumps({}),
                 pg_timestamp(), pg_timestamp()),
            )

            pid_ = gen_id()
            pr = "fired" if a["current_state"] == "proven" else "not_fired"
            cur.execute(
                """
                INSERT INTO proofs (id, hypothesis_id, build_id, project_id, payload,
                    mode, result, transcript_ref, sandbox_id,
                    execution_started_at, execution_completed_at,
                    validation_status, safety_classification, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (pid_, hid, bid, a["project_id"], json.dumps({}), "verify", pr,
                 f"transcript-{uuid.uuid4()}", f"sandbox-{uuid.uuid4()}",
                 pg_timestamp(), pg_timestamp(NOW + timedelta(seconds=2)),
                 "validated", "canary_string", pg_timestamp(), pg_timestamp()),
            )

            if a["current_state"] == "refuted":
                cur.execute(
                    """
                    INSERT INTO refutations (id, proof_id, project_id, verdict, reasoning,
                        differential_test_result, protection_analysis, evidence_ref,
                        final_recommendation, confidence, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (gen_id(), pid_, a["project_id"], "refute",
                     f"Refutation analysis for {a['rule_id']}", json.dumps({}),
                     json.dumps({}), f"evidence-{uuid.uuid4()}", "REFUTE", 85,
                     pg_timestamp(), pg_timestamp()),
                )

            vid = gen_id()
            vstate = a["current_state"]
            cur.execute(
                """
                INSERT INTO verdicts (id, alert_id, project_id, final_state,
                    verified_severity, calibrated_confidence, raw_confidence,
                    scoring_explanation, cwe_base_severity,
                    demonstrated_impact, reachability_constraints,
                    created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (vid, a["id"], a["project_id"], vstate,
                 a["raw_severity"], 85, 80,
                 f"Automated verdict for {a['rule_id']}", a["raw_severity"],
                 json.dumps({"impact": "high"}), json.dumps({"reachable": True}),
                 pg_timestamp(), pg_timestamp()),
            )
            cur.execute(
                "UPDATE alerts SET final_verdict_id = %s WHERE id = %s",
                (vid, a["id"]),
            )

        print(
            "[OK] Seeded %d advanced projects, %d scans, %d alerts"
            % (len(adv_projects), len(adv_scans), len(adv_alerts))
        )

        # =====================================================================
        # PART 2: Seed from synthetic dataset pack (demo data)
        # =====================================================================
        pack_dir = BENCHMARK_DIR / "proveit_sast_dataset_pack"
        demo_dir = pack_dir / "demo"

        demo_projects = load_json(demo_dir / "projects.json")
        demo_alerts = load_json(demo_dir / "alerts.json")
        demo_hypotheses = load_json(demo_dir / "hypotheses.json")
        demo_proofs = load_json(demo_dir / "proofs.json")
        demo_refutations = load_json(demo_dir / "refutations.json")
        demo_verdicts = load_json(demo_dir / "verdicts.json")
        demo_evidence = load_json(demo_dir / "evidence.json")
        demo_timeline = load_json(demo_dir / "timeline_events.json")

        demo_project_ids = {}
        for p in demo_projects:
            pid = gen_id()
            demo_project_ids[p["id"]] = pid
            cur.execute(
                """
                INSERT INTO projects (id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    pid, p["name"], p["repository"],
                    "pip install -r requirements.txt",
                    json.dumps({"demo": True}),
                    str(uuid.uuid4()), "active",
                    pg_timestamp(), pg_timestamp(),
                ),
            )

        demo_scan_ids = {}
        for p in demo_projects:
            pid = demo_project_ids[p["id"]]
            sid = gen_id()
            demo_scan_ids[p["id"]] = sid
            started = pg_timestamp(NOW - timedelta(hours=3))
            completed = pg_timestamp(NOW - timedelta(hours=3) + timedelta(minutes=5))
            p_alerts = [a for a in demo_alerts if a["project_id"] == p["id"]]
            cur.execute(
                """
                INSERT INTO scan_runs (id, project_id, commit_sha, engine, status, sarif_path, alert_count, started_at, completed_at, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (sid, pid, "demo-sha-1234", "semgrep", "completed", None,
                 len(p_alerts), started, completed, pg_timestamp(), pg_timestamp()),
            )

        demo_alert_ids = {}
        alert_to_project = {}
        for a in demo_alerts:
            aid = gen_id()
            demo_alert_ids[a["id"]] = aid
            alert_to_project[a["id"]] = a["project_id"]
            state_map = {
                "Proven": "proven", "Refuted": "refuted", "Unknown": "unknown",
                "New": "new", "Hypothesizing": "hypothesizing",
                "Building": "building", "Proving": "proving",
            }
            cur.execute(
                """
                INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file,
                    line_start, line_end, raw_severity, message, data_flow_steps,
                    current_state, previous_state, assigned_agent, processing_budget,
                    error_info, processing_timestamp, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    aid, demo_scan_ids[a["project_id"]], demo_project_ids[a["project_id"]],
                    a["rule_id"], a["cwe_id"], a["source_file"], a["start_line"],
                    a["end_line"], a["severity"], a["title"], "[]",
                    state_map.get(a["status"], "new"), None, None, None,
                    None, pg_timestamp(), pg_timestamp(), pg_timestamp(),
                ),
            )

        demo_hyp_ids = {}
        for h in demo_hypotheses:
            hid = gen_id()
            demo_hyp_ids[h["id"]] = hid
            proj_id = demo_project_ids[alert_to_project[h["alert_id"]]]
            cur.execute(
                """
                INSERT INTO hypotheses (id, alert_id, project_id, entry_point, path,
                    required_inputs, candidate_bypasses, sanitizer_analysis,
                    authentication_requirements, reachability_status, confidence,
                    created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    hid, demo_alert_ids[h["alert_id"]], proj_id,
                    h.get("entry_point", ""), json.dumps(h.get("candidate_path", [])),
                    json.dumps([]), json.dumps([]), json.dumps({}),
                    json.dumps([]), h.get("status", "assessed"), h.get("confidence", 50),
                    pg_timestamp(), pg_timestamp(),
                ),
            )

        demo_proof_ids = {}
        for p in demo_proofs:
            pid_ = gen_id()
            demo_proof_ids[p["id"]] = pid_
            bid = gen_id()
            proj_id = demo_project_ids[alert_to_project[p["alert_id"]]]
            cur.execute(
                """
                INSERT INTO builds (id, project_id, commit_sha, image_digest,
                    status, dockerfile_path, buildpack_plan, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (bid, proj_id, gen_id()[:8], "sha256:" + uuid.uuid4().hex,
                 "completed", "FROM python:3.11-slim", json.dumps({}),
                 pg_timestamp(), pg_timestamp()),
            )
            cur.execute(
                """
                INSERT INTO proofs (id, hypothesis_id, build_id, project_id, payload,
                    mode, result, transcript_ref, sandbox_id,
                    execution_started_at, execution_completed_at,
                    validation_status, safety_classification, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (pid_, demo_hyp_ids[p["hypothesis_id"]], bid, proj_id,
                 json.dumps({}), "verify", "fired" if p["result"] == "passed_demo" else "not_fired",
                 f"transcript-{uuid.uuid4()}", f"sandbox-{uuid.uuid4()}",
                 pg_timestamp(), pg_timestamp(NOW + timedelta(seconds=2)),
                 "validated", "canary_string", pg_timestamp(), pg_timestamp()),
            )

        # Build alert_id → proof_id mapping
        alert_to_proof = {}
        for p in demo_proofs:
            alert_to_proof[p["alert_id"]] = demo_proof_ids[p["id"]]

        # Build alert_id → proof_id mapping
        alert_to_proof = {}
        for p in demo_proofs:
            alert_to_proof[p["alert_id"]] = demo_proof_ids[p["id"]]

        for r in demo_refutations:
            proj_id = demo_project_ids[alert_to_project[r["alert_id"]]]
            proof_id = alert_to_proof.get(r["alert_id"])
            verdict_val = "refute" if "refute" in r.get("reason_code", "").lower() else "inconclusive"
            if proof_id is None:
                # Create a dummy proof for refutations without one
                bid = gen_id()
                # Use an existing hypothesis_id
                dummy_hyp_id = list(demo_hyp_ids.values())[0] if demo_hyp_ids else gen_id()
                cur.execute(
                    """
                    INSERT INTO builds (id, project_id, commit_sha, image_digest,
                        status, dockerfile_path, buildpack_plan, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (bid, proj_id, gen_id()[:8], "sha256:" + uuid.uuid4().hex,
                     "completed", "FROM python:3.11-slim", json.dumps({}),
                     pg_timestamp(), pg_timestamp()),
                )
                proof_id = gen_id()
                cur.execute(
                    """
                    INSERT INTO proofs (id, hypothesis_id, build_id, project_id, payload,
                        mode, result, transcript_ref, sandbox_id,
                        execution_started_at, execution_completed_at,
                        validation_status, safety_classification, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (proof_id, dummy_hyp_id, bid, proj_id, json.dumps({}), "verify", "not_fired",
                     f"transcript-{uuid.uuid4()}", f"sandbox-{uuid.uuid4()}",
                     pg_timestamp(), pg_timestamp(NOW + timedelta(seconds=2)),
                     "validated", "canary_string", pg_timestamp(), pg_timestamp()),
                )
            cur.execute(
                """
                INSERT INTO refutations (id, proof_id, project_id, verdict, reasoning,
                    differential_test_result, protection_analysis, evidence_ref,
                    final_recommendation, confidence, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (gen_id(), proof_id, proj_id,
                 verdict_val, r["analysis"], json.dumps({}), json.dumps({}),
                 f"evidence-{uuid.uuid4()}", verdict_val.upper(), 85,
                 pg_timestamp(), pg_timestamp()),
            )

        for v in demo_verdicts:
            vid = gen_id()
            proj_id = demo_project_ids[alert_to_project[v["alert_id"]]]
            cur.execute(
                """
                INSERT INTO verdicts (id, alert_id, project_id, final_state,
                    verified_severity, calibrated_confidence, raw_confidence,
                    scoring_explanation, cwe_base_severity,
                    demonstrated_impact, reachability_constraints,
                    created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (vid, demo_alert_ids[v["alert_id"]], proj_id,
                 v["verdict"].lower(), "medium", v.get("confidence", 50),
                 v.get("confidence", 50), "Synthetic demo verdict",
                 "medium", json.dumps({}), json.dumps({}),
                 pg_timestamp(), pg_timestamp()),
            )
            cur.execute(
                "UPDATE alerts SET final_verdict_id = %s WHERE id = %s",
                (vid, demo_alert_ids[v["alert_id"]]),
            )

        for e in demo_evidence:
            proj_id = demo_project_ids[alert_to_project[e["alert_id"]]]
            kind_map = {
                "request_response_pair": "request_response",
                "transcript": "transcript",
                "diff": "diff",
                "screenshot": "screenshot",
            }
            kind_val = kind_map.get(e["kind"], "request_response")
            cur.execute(
                """
                INSERT INTO evidence (id, owner_type, owner_id, project_id, kind,
                    storage_path, content_hash, size_bytes, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (gen_id(), "alert", demo_alert_ids[e["alert_id"]], proj_id,
                 kind_val, f"synthetic://{e['id']}", e["sha256"], None, pg_timestamp()),
            )

        conn.commit()
        print(
            "[OK] Seeded %d advanced + %d demo projects, "
            "%d advanced + %d demo alerts"
            % (len(adv_projects), len(demo_projects),
               len(adv_alerts), len(demo_alerts))
        )

    except Exception as e:
        conn.rollback()
        print("[FAIL] Seeding failed: %s" % e)
        import traceback
        traceback.print_exc()
        raise
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    seed()
