-- =============================================================================
# ProveIt-SAST Synthetic Seed Data
# Run this against your local Postgres or Supabase project
# Order respects all foreign key constraints
-- =============================================================================

-- =============================================================================
-- 1. PROJECTS
-- =============================================================================
INSERT INTO projects (id, name, repo_url, build_cmd, scope_policy, owner_id, status, created_at, updated_at) VALUES
  (gen_random_uuid(), 'Acme E-Commerce Platform', 'https://github.com/acme-corp/frontend', 'npm ci && npm run build',
   '{"allowed_paths": ["src/", "pages/", "components/"], "forbidden_payload_classes": ["data_destructive", "command_injection"], "max_proofs_per_run": 5}',
   gen_random_uuid(), 'active', now() - interval '30 days', now()),
  (gen_random_uuid(), 'Banking API Backend', 'https://github.com/fintech-inc/api', 'mvn clean install -DskipTests',
   '{"allowed_paths": ["src/main/java/"], "forbidden_payload_classes": ["sql_injection", "command_injection", "path_traversal"], "max_proofs_per_run": 8}',
   gen_random_uuid(), 'active', now() - interval '20 days', now()),
  (gen_random_uuid(), 'Healthcare Portal', 'https://github.com/medico/webapp', 'dotnet build -c Release',
   '{"allowed_paths": ["Controllers/", "Models/", "Services/"], "forbidden_payload_classes": ["reverse_shell", "credential_theft"], "max_proofs_per_run": 3}',
   gen_random_uuid(), 'active', now() - interval '10 days', now()),
  (gen_random_uuid(), 'Legacy Inventory System', 'https://github.com/oldcorp/inventory', 'make build',
   '{"allowed_paths": ["legacy/"], "forbidden_payload_classes": ["all"], "max_proofs_per_run": 2}',
   gen_random_uuid(), 'inactive', now() - interval '60 days', now() - interval '5 days');

-- =============================================================================
-- 2. SCOPE POLICIES (one per project)
-- =============================================================================
INSERT INTO scope_policies (id, project_id, allowed_paths, forbidden_payload_classes, max_proofs_per_run, created_at, updated_at)
SELECT gen_random_uuid(), p.id,
  CASE p.name
    WHEN 'Acme E-Commerce Platform' THEN '["src/", "pages/", "components/"]'::jsonb
    WHEN 'Banking API Backend' THEN '["src/main/java/"]'::jsonb
    WHEN 'Healthcare Portal' THEN '["Controllers/", "Models/", "Services/"]'::jsonb
    ELSE '["legacy/"]'::jsonb
  END,
  CASE p.name
    WHEN 'Acme E-Commerce Platform' THEN '["data_destructive", "command_injection"]'::jsonb
    WHEN 'Banking API Backend' THEN '["sql_injection", "command_injection", "path_traversal"]'::jsonb
    WHEN 'Healthcare Portal' THEN '["reverse_shell", "credential_theft"]'::jsonb
    ELSE '["all"]'::jsonb
  END,
  CASE p.name
    WHEN 'Acme E-Commerce Platform' THEN 5
    WHEN 'Banking API Backend' THEN 8
    WHEN 'Healthcare Portal' THEN 3
    ELSE 2
  END,
  now(), now()
FROM projects p;

-- =============================================================================
-- 3. SCAN RUNS
-- =============================================================================
INSERT INTO scan_runs (id, project_id, commit_sha, engine, started_at, completed_at, status, sarif_path, alert_count, created_at, updated_at)
SELECT
  gen_random_uuid(),
  p.id,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'
    WHEN p.name = 'Banking API Backend' THEN 'f1e2d3c4b5a69788776655443322110099887766'
    WHEN p.name = 'Healthcare Portal' THEN 'abc123def456ghi789jkl012mno345pqr678stu901'
    ELSE 'deadbeefcafe1234567890abcdef1234567890ab'
  END,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 'semgrep'
    WHEN p.name = 'Banking API Backend' THEN 'codeql'
    WHEN p.name = 'Healthcare Portal' THEN 'semgrep'
    ELSE 'semgrep'
  END,
  now() - interval '25 days',
  now() - interval '24 days',
  'completed',
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN '/sarif/acme-scan-001.sarif'
    WHEN p.name = 'Banking API Backend' THEN '/sarif/banking-scan-002.sarif'
    WHEN p.name = 'Healthcare Portal' THEN '/sarif/health-scan-003.sarif'
    ELSE '/sarif/legacy-scan-004.sarif'
  END,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 4
    WHEN p.name = 'Banking API Backend' THEN 3
    WHEN p.name = 'Healthcare Portal' THEN 2
    ELSE 1
  END,
  now() - interval '25 days',
  now() - interval '24 days'
FROM projects p;

-- =============================================================================
-- 4. ALERTS (insert with final_verdict_id = NULL first)
-- =============================================================================
-- Acme E-Commerce Platform alerts (4 alerts)
WITH acme_project AS (SELECT id FROM projects WHERE name = 'Acme E-Commerce Platform'),
     acme_scan AS (SELECT id FROM scan_runs WHERE project_id = (SELECT id FROM projects WHERE name = 'Acme E-Commerce Platform') LIMIT 1)
INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent, processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at)
SELECT
  gen_random_uuid(),
  (SELECT id FROM acme_scan),
  (SELECT id FROM acme_project),
  v.rule_id, v.cwe, v.file, v.line_start, v.line_end, v.raw_severity, v.message,
  v.data_flow_steps, gen_random_uuid(), v.current_state, v.previous_state,
  v.assigned_agent, v.processing_budget, v.error_info, NULL,
  v.processing_timestamp, now() - interval '23 days', now() - interval '23 days'
FROM (
  VALUES
    ('semgrep-rule-xss-001', 'CWE-79', 'src/components/ProductCard.jsx', 42, 42, 'high',
     'Reflected XSS via product search query parameter',
     '[{"step": 1, "file": "src/components/ProductCard.jsx", "line": 42, "variable": "query"}, {"step": 2, "file": "src/utils/renderHtml.js", "line": 15, "variable": "html"}]'::jsonb,
     'proven', 'new', 'poc_engineer', 2000, NULL::jsonb, now() - interval '22 days'),
    ('semgrep-rule-sqli-002', 'CWE-89', 'src/pages/checkout.jsx', 115, 118, 'critical',
     'SQL injection in checkout order submission',
     '[{"step": 1, "file": "src/pages/checkout.jsx", "line": 115, "variable": "orderId"}, {"step": 2, "file": "src/db/queries.js", "line": 30, "variable": "sql"}]'::jsonb,
     'refuted', 'new', 'refuter', 2500, NULL::jsonb, now() - interval '21 days'),
    ('semgrep-rule-hardcoded-003', 'CWE-798', 'src/config/api.js', 8, 8, 'medium',
     'Hardcoded API key in frontend source',
     '[]'::jsonb,
     'proven', 'new', 'poc_engineer', 1500, NULL::jsonb, now() - interval '20 days'),
    ('semgrep-rule-open-redirect-004', 'CWE-601', 'src/pages/login.jsx', 203, 205, 'medium',
     'Open redirect vulnerability in login redirect',
     '[{"step": 1, "file": "src/pages/login.jsx", "line": 203, "variable": "redirect"}]'::jsonb,
     'unknown', 'new', 'reachability_analyst', 1800, NULL::jsonb, now() - interval '19 days')
) AS v(rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, current_state, previous_state, assigned_agent, processing_budget, error_info, processing_timestamp);

-- Banking API Backend alerts (3 alerts)
WITH banking_project AS (SELECT id FROM projects WHERE name = 'Banking API Backend'),
     banking_scan AS (SELECT id FROM scan_runs WHERE project_id = (SELECT id FROM projects WHERE name = 'Banking API Backend') LIMIT 1)
INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent, processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at)
SELECT
  gen_random_uuid(),
  (SELECT id FROM banking_scan),
  (SELECT id FROM banking_project),
  v.rule_id, v.cwe, v.file, v.line_start, v.line_end, v.raw_severity, v.message,
  v.data_flow_steps, gen_random_uuid(), v.current_state, v.previous_state,
  v.assigned_agent, v.processing_budget, v.error_info, NULL,
  v.processing_timestamp, now() - interval '23 days', now() - interval '23 days'
FROM (
  VALUES
    ('codeql-rule-sqli-005', 'CWE-89', 'src/main/java/com/bank/controller/PaymentController.java', 67, 67, 'critical',
     'Unsanitized user input in SQL query for payment lookup',
     '[{"step": 1, "file": "src/main/java/com/bank/controller/PaymentController.java", "line": 67, "variable": "transactionId"}]'::jsonb,
     'proven', 'new', 'poc_engineer', 3000, NULL::jsonb, now() - interval '18 days'),
    ('codeql-rule-path-traversal-006', 'CWE-22', 'src/main/java/com/bank/service/FileService.java', 134, 134, 'high',
     'Path traversal in document download endpoint',
     '[{"step": 1, "file": "src/main/java/com/bank/service/FileService.java", "line": 134, "variable": "filename"}]'::jsonb,
     'refuted', 'new', 'refuter', 2200, NULL::jsonb, now() - interval '17 days'),
    ('codeql-rule-csrf-007', 'CWE-352', 'src/main/java/com/bank/config/SecurityConfig.java', 89, 91, 'low',
     'Missing CSRF protection on state-changing endpoint',
     '[]'::jsonb,
     'building', 'new', 'planner', 1600, NULL::jsonb, now() - interval '16 days')
) AS v(rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, current_state, previous_state, assigned_agent, processing_budget, error_info, processing_timestamp);

-- Healthcare Portal alerts (2 alerts)
WITH health_project AS (SELECT id FROM projects WHERE name = 'Healthcare Portal'),
     health_scan AS (SELECT id FROM scan_runs WHERE project_id = (SELECT id FROM projects WHERE name = 'Healthcare Portal') LIMIT 1)
INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent, processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at)
SELECT
  gen_random_uuid(),
  (SELECT id FROM health_scan),
  (SELECT id FROM health_project),
  v.rule_id, v.cwe, v.file, v.line_start, v.line_end, v.raw_severity, v.message,
  v.data_flow_steps, gen_random_uuid(), v.current_state, v.previous_state,
  v.assigned_agent, v.processing_budget, v.error_info, NULL,
  v.processing_timestamp, now() - interval '23 days', now() - interval '23 days'
FROM (
  VALUES
    ('semgrep-rule-sqli-008', 'CWE-89', 'Controllers/PatientController.cs', 201, 201, 'critical',
     'SQL injection in patient record search',
     '[{"step": 1, "file": "Controllers/PatientController.cs", "line": 201, "variable": "patientId"}]'::jsonb,
     'proven', 'new', 'poc_engineer', 2800, NULL::jsonb, now() - interval '15 days'),
    ('semgrep-rule-idor-009', 'CWE-639', 'Controllers/RecordController.cs', 88, 88, 'high',
     'Insecure direct object reference in medical record access',
     '[{"step": 1, "file": "Controllers/RecordController.cs", "line": 88, "variable": "recordId"}]'::jsonb,
     'hypothesizing', 'new', 'reachability_analyst', 2400, NULL::jsonb, now() - interval '14 days')
) AS v(rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, current_state, previous_state, assigned_agent, processing_budget, error_info, processing_timestamp);

-- Legacy Inventory System alert (1 alert)
WITH legacy_project AS (SELECT id FROM projects WHERE name = 'Legacy Inventory System'),
     legacy_scan AS (SELECT id FROM scan_runs WHERE project_id = (SELECT id FROM projects WHERE name = 'Legacy Inventory System') LIMIT 1)
INSERT INTO alerts (id, scan_run_id, project_id, rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, dedup_group_id, current_state, previous_state, assigned_agent, processing_budget, error_info, final_verdict_id, processing_timestamp, created_at, updated_at)
SELECT
  gen_random_uuid(),
  (SELECT id FROM legacy_scan),
  (SELECT id FROM legacy_project),
  v.rule_id, v.cwe, v.file, v.line_start, v.line_end, v.raw_severity, v.message,
  v.data_flow_steps, gen_random_uuid(), v.current_state, v.previous_state,
  v.assigned_agent, v.processing_budget, v.error_info, NULL,
  v.processing_timestamp, now() - interval '23 days', now() - interval '23 days'
FROM (
  VALUES
    ('semgrep-rule-cmd-injection-010', 'CWE-78', 'legacy/stock_report.py', 55, 55, 'critical',
     'Command injection in stock report generation',
     '[{"step": 1, "file": "legacy/stock_report.py", "line": 55, "variable": "sku"}]'::jsonb,
     'new', NULL, NULL, 3500, NULL::jsonb, now() - interval '30 days')
) AS v(rule_id, cwe, file, line_start, line_end, raw_severity, message, data_flow_steps, current_state, previous_state, assigned_agent, processing_budget, error_info, processing_timestamp);

-- =============================================================================
-- 5. BUILDS
-- =============================================================================
INSERT INTO builds (id, project_id, commit_sha, image_digest, build_log_ref, status, dockerfile_path, buildpack_plan, created_at, updated_at)
SELECT
  gen_random_uuid(),
  p.id,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'
    WHEN p.name = 'Banking API Backend' THEN 'f1e2d3c4b5a69788776655443322110099887766'
    WHEN p.name = 'Healthcare Portal' THEN 'abc123def456ghi789jkl012mno345pqr678stu901'
    ELSE 'deadbeefcafe1234567890abcdef1234567890ab'
  END,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 'sha256:acme1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab'
    WHEN p.name = 'Banking API Backend' THEN 'sha256:bank1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab'
    WHEN p.name = 'Healthcare Portal' THEN 'sha256:health1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab'
    ELSE 'sha256:legacy1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab'
  END,
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN '/logs/acme-build-001.log'
    WHEN p.name = 'Banking API Backend' THEN '/logs/banking-build-002.log'
    WHEN p.name = 'Healthcare Portal' THEN '/logs/health-build-003.log'
    ELSE '/logs/legacy-build-004.log'
  END,
  'completed',
  CASE
    WHEN p.name = 'Acme E-Commerce Platform' THEN 'Dockerfile.frontend'
    WHEN p.name = 'Banking API Backend' THEN 'Dockerfile.java'
    WHEN p.name = 'Healthcare Portal' THEN 'Dockerfile.dotnet'
    ELSE 'Dockerfile.legacy'
  END,
  '{}'::jsonb,
  now() - interval '24 days',
  now() - interval '24 days'
FROM projects p;

-- =============================================================================
-- 6. HYPOTHESES
-- =============================================================================
INSERT INTO hypotheses (id, alert_id, project_id, entry_point, path, required_inputs, candidate_bypasses, sanitizer_analysis, authentication_requirements, reachability_status, confidence, created_at, updated_at)
SELECT
  gen_random_uuid(),
  a.id,
  a.project_id,
  CASE
    WHEN a.rule_id LIKE '%xss%' THEN 'search input field on product page'
    WHEN a.rule_id LIKE '%sqli%' AND a.project_id IN (SELECT id FROM projects WHERE name = 'Acme E-Commerce Platform') THEN 'checkout order ID parameter'
    WHEN a.rule_id LIKE '%sqli%' AND a.project_id IN (SELECT id FROM projects WHERE name = 'Banking API Backend') THEN 'PaymentController.transactionId'
    WHEN a.rule_id LIKE '%sqli%' AND a.project_id IN (SELECT id FROM projects WHERE name = 'Healthcare Portal') THEN 'PatientController.patientId'
    WHEN a.rule_id LIKE '%redirect%' THEN 'login redirect parameter'
    WHEN a.rule_id LIKE '%hardcoded%' THEN 'API configuration module'
    WHEN a.rule_id LIKE '%traversal%' THEN 'FileService.filename parameter'
    WHEN a.rule_id LIKE '%csrf%' THEN 'SecurityConfig filter chain'
    WHEN a.rule_id LIKE '%idor%' THEN 'RecordController.recordId parameter'
    WHEN a.rule_id LIKE '%cmd%' THEN 'stock_report.sku argument'
    ELSE 'user input'
  END,
  '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '{}'::jsonb, '[]'::jsonb,
  CASE
    WHEN a.current_state IN ('proven', 'refuted') THEN 'reachable'
    WHEN a.current_state = 'building' THEN 'partially_reachable'
    WHEN a.current_state = 'hypothesizing' THEN 'under_analysis'
    ELSE 'unknown'
  END,
  CASE
    WHEN a.raw_severity = 'critical' THEN 90
    WHEN a.raw_severity = 'high' THEN 75
    WHEN a.raw_severity = 'medium' THEN 60
    ELSE 40
  END,
  now() - interval '22 days', now() - interval '22 days'
FROM alerts a;

-- =============================================================================
-- 7. VERDICTS (insert before updating alerts.final_verdict_id to resolve circular FK)
-- =============================================================================
INSERT INTO verdicts (id, alert_id, project_id, final_state, verified_severity, calibrated_confidence, raw_confidence, scoring_explanation, cwe_base_severity, demonstrated_impact, reachability_constraints, created_at, updated_at)
SELECT
  gen_random_uuid(),
  a.id,
  a.project_id,
  CASE
    WHEN a.current_state = 'proven' THEN 'proven'
    WHEN a.current_state = 'refuted' THEN 'refuted'
    WHEN a.current_state = 'unknown' THEN 'unknown'
    ELSE 'unknown'
  END,
  CASE
    WHEN a.raw_severity = 'critical' THEN 'critical'
    WHEN a.raw_severity = 'high' THEN 'high'
    WHEN a.raw_severity = 'medium' THEN 'medium'
    ELSE 'low'
  END,
  CASE
    WHEN a.current_state = 'proven' THEN 85
    WHEN a.current_state = 'refuted' THEN 15
    WHEN a.current_state = 'unknown' THEN 45
    ELSE 30
  END,
  CASE
    WHEN a.raw_severity = 'critical' THEN 95
    WHEN a.raw_severity = 'high' THEN 80
    WHEN a.raw_severity = 'medium' THEN 65
    ELSE 50
  END,
  CASE
    WHEN a.current_state = 'proven' THEN 'Payload successfully executed in sandbox, vulnerability confirmed.'
    WHEN a.current_state = 'refuted' THEN 'Differential testing showed input is properly sanitized before reaching sink.'
    WHEN a.current_state = 'unknown' THEN 'Reachability could not be fully determined; incomplete call graph.'
    ELSE 'Pending analysis.'
  END,
  CASE
    WHEN a.cwe = 'CWE-79' THEN 'high'
    WHEN a.cwe = 'CWE-89' THEN 'critical'
    WHEN a.cwe = 'CWE-798' THEN 'medium'
    WHEN a.cwe = 'CWE-601' THEN 'medium'
    WHEN a.cwe = 'CWE-22' THEN 'high'
    WHEN a.cwe = 'CWE-352' THEN 'low'
    WHEN a.cwe = 'CWE-639' THEN 'high'
    WHEN a.cwe = 'CWE-78' THEN 'critical'
    ELSE 'medium'
  END,
  '{"impact_type": "data_breach", "affected_users": 10000, "business_impact": "high"}'::jsonb,
  '{"entry_point_required": true, "authentication_bypassable": false}'::jsonb,
  now() - interval '21 days', now() - interval '21 days'
FROM alerts a
WHERE a.current_state IN ('proven', 'refuted', 'unknown');

-- =============================================================================
-- 8. UPDATE ALERTS WITH final_verdict_id (circular FK resolution)
-- =============================================================================
UPDATE alerts a
SET final_verdict_id = v.id,
    processing_timestamp = now() - interval '20 days',
    updated_at = now() - interval '20 days'
FROM verdicts v
WHERE a.id = v.alert_id;

-- =============================================================================
-- 9. PROOFS
-- =============================================================================
INSERT INTO proofs (id, hypothesis_id, build_id, project_id, payload, mode, result, transcript_ref, sandbox_id, execution_started_at, execution_completed_at, validation_status, safety_classification, created_at, updated_at)
SELECT
  gen_random_uuid(),
  h.id,
  b.id,
  h.project_id,
  CASE
    WHEN h.entry_point LIKE '%search%' THEN '{"payload": "<script>alert(1)</script>", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%order%' THEN '"'"'{"payload": "'"'"' OR 1=1 --"'"'", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%API%' THEN '{"payload": "sk_live_51TestKey1234567890", "mode": "dry_run"}'::jsonb
    WHEN h.entry_point LIKE '%redirect%' THEN '{"payload": "http://evil.com", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%PaymentController%' THEN '{"payload": "SELECT * FROM payments WHERE id = 1 UNION SELECT * FROM users", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%FileService%' THEN '{"payload": "../../../etc/passwd", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%patientId%' THEN '{"payload": "1; DROP TABLE patients; --", "mode": "verify"}'::jsonb
    WHEN h.entry_point LIKE '%recordId%' THEN '{"payload": "99999", "mode": "dry_run"}'::jsonb
    WHEN h.entry_point LIKE '%sku%' THEN '{"payload": "item1; rm -rf /", "mode": "verify"}'::jsonb
    ELSE '{}'::jsonb
  END,
  'verify',
  CASE
    WHEN h.reachability_status = 'reachable' THEN 'fired'
    WHEN h.reachability_status = 'partially_reachable' THEN 'not_fired'
    ELSE 'errored'
  END,
  'transcript_' || gen_random_uuid()::text,
  'sandbox-' || floor(random() * 10000)::int,
  now() - interval '21 days',
  now() - interval '20 days',
  CASE
    WHEN h.reachability_status = 'reachable' THEN 'passed'
    WHEN h.reachability_status = 'partially_reachable' THEN 'passed'
    ELSE 'failed'
  END,
  CASE
    WHEN h.entry_point LIKE '%sku%' THEN 'forbidden'
    ELSE 'allowed'
  END,
  now() - interval '21 days', now() - interval '20 days'
FROM hypotheses h
JOIN builds b ON b.project_id = h.project_id;

-- =============================================================================
-- 10. REFUTATIONS
-- =============================================================================
INSERT INTO refutations (id, proof_id, project_id, verdict, reasoning, differential_test_result, protection_analysis, evidence_ref, final_recommendation, confidence, created_at, updated_at)
SELECT
  gen_random_uuid(),
  pr.id,
  pr.project_id,
  CASE
    WHEN pr.result = 'not_fired' THEN 'refute'
    WHEN pr.result = 'fired' THEN 'confirm'
    ELSE 'inconclusive'
  END,
  CASE
    WHEN pr.result = 'not_fired' THEN 'Input validation middleware strips dangerous characters before reaching the SQL sink.'
    WHEN pr.result = 'fired' THEN 'Payload executed successfully; no effective sanitization detected.'
    ELSE 'Insufficient evidence to confirm or refute.'
  END,
  '{"test_cases": 5, "passed": 3, "failed": 2}'::jsonb,
  '{"waf_enabled": true, "input_sanitization": true, "parameterized_queries": false}'::jsonb,
  'evidence/refutation_' || gen_random_uuid()::text || '.json',
  CASE
    WHEN pr.result = 'not_fired' THEN 'Vulnerability refuted; mark as false positive.'
    WHEN pr.result = 'fired' THEN 'Vulnerability confirmed; prioritize for remediation.'
    ELSE 'Requires manual review.'
  END,
  CASE
    WHEN pr.result = 'not_fired' THEN 90
    WHEN pr.result = 'fired' THEN 80
    ELSE 50
  END,
  now() - interval '20 days', now() - interval '20 days'
FROM proofs pr
WHERE pr.result IN ('not_fired', 'fired');

-- =============================================================================
-- 11. EVIDENCE
-- =============================================================================
INSERT INTO evidence (id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at)
SELECT
  gen_random_uuid(),
  'alert',
  a.id,
  a.project_id,
  'request_response',
  'evidence/alert_' || a.id::text || '_response.json',
  encode(gen_random_bytes(32), 'hex'),
  floor(random() * 5000 + 500)::int,
  now() - interval '20 days'
FROM alerts a
WHERE a.current_state IN ('proven', 'refuted');

INSERT INTO evidence (id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at)
SELECT
  gen_random_uuid(),
  'proof',
  pr.id,
  pr.project_id,
  'transcript',
  'evidence/proof_' || pr.id::text || '_transcript.txt',
  encode(gen_random_bytes(32), 'hex'),
  floor(random() * 10000 + 1000)::int,
  now() - interval '20 days'
FROM proofs pr;

-- =============================================================================
-- 12. REPORTS (only for proven alerts)
-- =============================================================================
INSERT INTO reports (id, project_id, alert_id, markdown_body, executive_summary, generated_at, verification_passed, evidence_references, created_at)
SELECT
  gen_random_uuid(),
  a.project_id,
  a.id,
  '# Security Report: ' || a.message || E'\n\n## Vulnerability Details\n- **Rule:** ' || a.rule_id || E'\n- **CWE:** ' || COALESCE(a.cwe, 'N/A') || E'\n- **File:** ' || a.file || ':' || a.line_start || E'\n- **Severity:** ' || a.raw_severity || E'\n- **Status:** ' || a.current_state || E'\n\n## Reproduction Steps\n1. Navigate to the affected page.\n2. Submit the malicious payload.\n3. Observe the vulnerability in action.\n\n## Remediation\nSanitize all user inputs before rendering or querying.',
  'This vulnerability has been verified and requires immediate attention.',
  now() - interval '19 days',
  true,
  '[]'::jsonb,
  now() - interval '19 days'
FROM alerts a
WHERE a.current_state = 'proven';

-- =============================================================================
-- 13. AUDIT LOG
-- =============================================================================
INSERT INTO audit_log (id, actor, action, target_table, target_id, prev_hash, hash, details, created_at)
SELECT
  gen_random_uuid(),
  'security-engineer-' || floor(random() * 5 + 1)::text,
  v.action_type,
  v.target_table,
  v.target_id,
  NULL,
  encode(gen_random_bytes(32), 'hex'),
  '{"source": "synthetic_seed", "automated": true}'::jsonb,
  now() - interval '18 days'
FROM (
  VALUES
    ('created', 'projects', (SELECT id FROM projects WHERE name = 'Acme E-Commerce Platform')),
    ('scanned', 'scan_runs', (SELECT id FROM scan_runs LIMIT 1 OFFSET 0)),
    ('analyzed', 'alerts', (SELECT id FROM alerts WHERE current_state = 'proven' LIMIT 1)),
    ('proven', 'verdicts', (SELECT id FROM verdicts WHERE final_state = 'proven' LIMIT 1)),
    ('reported', 'reports', (SELECT id FROM reports LIMIT 1))
) AS v(action_type, target_table, target_id);

-- =============================================================================
-- Summary query
-- =============================================================================
SELECT 'projects' AS table_name, count(*) AS row_count FROM projects
UNION ALL SELECT 'scope_policies', count(*) FROM scope_policies
UNION ALL SELECT 'scan_runs', count(*) FROM scan_runs
UNION ALL SELECT 'alerts', count(*) FROM alerts
UNION ALL SELECT 'builds', count(*) FROM builds
UNION ALL SELECT 'hypotheses', count(*) FROM hypotheses
UNION ALL SELECT 'verdicts', count(*) FROM verdicts
UNION ALL SELECT 'proofs', count(*) FROM proofs
UNION ALL SELECT 'refutations', count(*) FROM refutations
UNION ALL SELECT 'evidence', count(*) FROM evidence
UNION ALL SELECT 'reports', count(*) FROM reports
UNION ALL SELECT 'audit_log', count(*) FROM audit_log
ORDER BY table_name;

-- =============================================================================
-- Sample queries to explore the data
-- =============================================================================

-- View all alerts with their verdicts
-- SELECT a.id, a.rule_id, a.cwe, a.file, a.line_start, a.raw_severity, a.current_state, v.final_state, v.verified_severity
-- FROM alerts a LEFT JOIN verdicts v ON a.final_verdict_id = v.id
-- ORDER BY a.created_at DESC;

-- View proven vulnerabilities only
-- SELECT p.name AS project, a.rule_id, a.cwe, a.file, a.line_start, a.raw_severity, v.scoring_explanation
-- FROM alerts a
-- JOIN verdicts v ON a.final_verdict_id = v.id
-- JOIN projects p ON a.project_id = p.id
-- WHERE v.final_state = 'proven';
