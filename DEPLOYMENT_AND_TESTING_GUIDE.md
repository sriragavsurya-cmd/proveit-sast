# ProveIt-SAST — Complete Deployment & Testing Guide

> **Project:** ProveIt-SAST — Static Analysis Security Testing with Agentic AI Validation  
> **Frontend:** `https://proveit-sast-frontend.vercel.app`  
> **GitHub:** `https://github.com/sriragavsurya-cmd/proveit-sast`  
> **Supabase Project:** `nuzvbgoqgfigewrsdsre`  
> **Date:** December 18, 2026

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Phase 1 — Project Setup](#phase-1-project-setup)
3. [Phase 2 — Supabase Configuration](#phase-2-supabase-configuration)
4. [Phase 3 — Backend & MCP Servers (Docker)](#phase-3-backend--mcp-servers-docker)
5. [Phase 4 — Expose Backend Publicly (ngrok)](#phase-4-expose-backend-publicly-ngrok)
6. [Phase 5 — Test Suite](#phase-5-test-suite)
7. [Phase 6 — Component-by-Component Testing](#phase-6-component-by-component-testing)
8. [Phase 7 — Full End-to-End Workflow](#phase-7-full-end-to-end-workflow)
9. [Phase 8 — Stop / Cleanup](#phase-8-stop--cleanup)
10. [Quick Reference URLs](#quick-reference-urls)
11. [Troubleshooting](#troubleshooting)
12. [Component Summary](#component-summary)

---

## Prerequisites

Install the following on your Windows machine:

| Tool | Install From |
|------|-------------|
| Docker Desktop | https://www.docker.com/products/docker-desktop |
| Node.js 18+ | https://nodejs.org/ |
| Python 3.11+ | https://python.org/ |
| Git | https://git-scm.com/ |
| GitHub CLI (`gh`) | https://cli.github.com/ |
| Vercel CLI | `npm i -g vercel` |
| ngrok | https://ngrok.com/ |

Verify installations:

```powershell
docker --version
node --version
python --version
gh --version
vercel whoami
```

---

## Phase 1 — Project Setup

Navigate to the project root:

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast
```

### 1.1 Configure `.env`

Open `C:\Users\hngga\Downloads\sast\proveit-sast\.env` and set these values:

```env
# Supabase / PostgreSQL (Cloud)
SUPABASE_URL=https://nuzvbgoqgfigewrsdsre.supabase.co
SUPABASE_ANON_KEY=your-supabase-anon-key
SUPABASE_SERVICE_ROLE_KEY=your-supabase-service-role-key
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@db.nuzvbgoqgfigewrsdsre.supabase.co:5432/postgres

# CORS — add your Vercel frontend domain
CORS_ORIGINS=http://localhost:3000,https://proveit-sast-frontend.vercel.app

# LLM Provider (NVIDIA Nemotron)
LLM_PROVIDER=nvidia
NVIDIA_API_KEY=YOUR_NVIDIA_API_KEY
NVIDIA_BASE_URL=https://integrate.api.nvidia.com/v1
NVIDIA_MODEL=nemotron-3-4b

# JWT
JWT_SECRET_KEY=change-this-to-a-secure-random-key-in-production
JWT_ALGORITHM=HS256
JWT_EXPIRATION_HOURS=24

# Security
SECRET_KEY=change-this-to-a-secure-random-key-in-production
ALGORITHM=HS256
BCRYPT_ROUNDS=12
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Application
APP_NAME=proveit-sast
APP_ENV=production
APP_DEBUG=false
API_HOST=0.0.0.0
API_PORT=8000
FRONTEND_URL=https://proveit-sast-frontend.vercel.app

# Agent token budgets
PLANNER_TOKEN_BUDGET=2000
REACHABILITY_TOKEN_BUDGET=5000
POC_TOKEN_BUDGET=8000
REFUTER_TOKEN_BUDGET=5000
REPORTER_TOKEN_BUDGET=6000
AGENT_MAX_STEPS=10

# Docker / Sandbox
DOCKER_HOST=unix:///var/run/docker.sock
SANDBOX_NETWORK=proveit-sandbox-net
SANDBOX_CPU_LIMIT=1.0
SANDBOX_MEMORY_LIMIT=512m
SANDBOX_TIMEOUT_SECONDS=120
SANDBOX_IMAGE_PREFIX=proveit-sast

# Scanners
SEMGREP_ENABLED=true
SEMGREP_RULES=auto
CODEQL_ENABLED=true
CODEQL_CLI_PATH=codeql

# MCP Ports
SAST_MCP_PORT=8101
SANDBOX_BUILD_MCP_PORT=8102
SANDBOX_RUN_MCP_PORT=8103
EXPLOIT_PROOF_MCP_PORT=8104
REPORT_MCP_PORT=8105

# Evidence
EVIDENCE_STORAGE_PATH=./evidence
EVIDENCE_MAX_SIZE_MB=100

# Audit
AUDIT_LOG_ENABLED=true
AUDIT_HASH_ALGORITHM=sha256

# Rate Limiting
RATE_LIMIT_REQUESTS_PER_MINUTE=60
RATE_LIMIT_BURST=10

# Benchmark
BENCHMARK_DATA_PATH=./benchmarks
ENABLE_CALIBRATION=false

# Logging
LOG_LEVEL=INFO
LOG_FORMAT=json
```

**Where to get values:**
- **DATABASE_URL:** Supabase Dashboard → Settings → Database → Connection string
- **NVIDIA_API_KEY:** https://build.nvidia.com/
- **SUPABASE_ANON_KEY / SUPABASE_SERVICE_ROLE_KEY:** Supabase Dashboard → Settings → API

### 1.2 Configure Frontend Environment

Create `C:\Users\hngga\Downloads\sast\proveit-sast\frontend\.env` with:

```env
VITE_API_URL=http://localhost:8000
# For remote testing via ngrok, use:
# VITE_API_URL=https://your-ngrok-url.ngrok-free.dev
```

---

## Phase 2 — Supabase Configuration

1. Open https://supabase.com/dashboard/project/nuzvbgoqgfigewrsdsre
2. **SQL Editor** → Paste and run the migration from `supabase/migrations/0001_init_schema.sql`
3. **Settings → API** → Copy `anon public` key and `service_role` secret key into `.env`
4. **Settings → Database** → Copy connection string into `.env` as `DATABASE_URL`
5. **Authentication → Settings** → Configure email confirmations if needed

Verify tables exist in **Table Editor**: `projects`, `alerts`, `scans`, `evidence`, `reports`, `audit_logs`

---

## Phase 3 — Backend & MCP Servers (Docker)

### 3.1 Start Docker Desktop

Launch Docker Desktop from the Start menu. Wait for "Docker Desktop is running" in the system tray.

### 3.2 Start all containers

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast
docker compose up -d
```

Expected output (all 8 containers):

```
✔ Container proveit-api-gateway Started
✔ Container proveit-orchestrator Started
✔ Container proveit-postgres Started
✔ Container proveit-sast-mcp Started
✔ Container proveit-sandbox-build-mcp Started
✔ Container proveit-sandbox-run-mcp Started
✔ Container proveit-exploit-proof-mcp Started
✔ Container proveit-report-mcp Started
```

### 3.3 Verify containers

```powershell
docker compose ps
```

All should show `Running` or `healthy`.

### 3.4 Test backend API

```powershell
# Health check
Invoke-RestMethod http://localhost:8000/health
```

Expected: JSON response like `{"status": "healthy"}`

---

## Phase 4 — Expose Backend Publicly (ngrok)

Since your frontend is hosted on Vercel, `localhost:8000` won't work from the browser. You need a public URL.

### 4.1 Authenticate ngrok

1. Go to https://dashboard.ngrok.com/signup and create an account
2. Go to https://dashboard.ngrok.com/get-started/your-authtoken
3. Copy your authtoken
4. Run:

```powershell
ngrok config add-authtoken YOUR_AUTHTOKEN_HERE
```

### 4.2 Start the tunnel

```powershell
ngrok http 8000
```

You will see output like:

```
Forwarding https://rewind-gravity-boneless.ngrok-free.dev -> http://localhost:8000
```

**Copy the `https://...ngrok-free.dev` URL.**

> ⚠️ **Warning:** The ngrok URL changes every time you restart ngrok. If you close and restart it, you must update `VITE_API_URL` in Vercel again.

### 4.3 Update Vercel Environment Variable

1. Go to https://vercel.com/sriragavsurya
2. Select project **proveit-sast-frontend**
3. Go to **Settings → Environment Variables**
4. Edit `VITE_API_URL` → change value to your ngrok URL (e.g., `https://rewind-gravity-boneless.ngrok-free.dev`)
5. Click **Save**

### 4.4 Redeploy frontend

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast\frontend
vercel deploy --prod --yes
```

Wait for "Ready in 15s" message.

---

## Phase 5 — Test Suite

### 5.1 Install Python dependencies

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast\backend
pip install -r requirements.txt
```

### 5.2 Run all tests

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast
pytest tests/ -v
```

Expected result: **62 tests passing** (unit, integration, security)

### 5.3 Run specific test categories

```powershell
# Unit tests only
pytest tests/unit/ -v

# Integration tests only
pytest tests/integration/ -v

# Security tests only
pytest tests/security/ -v
```

---

## Phase 6 — Component-by-Component Testing

### 6.1 Frontend (React + Vite + TypeScript)

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast\frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

**Pages to test:**
| Page | Path | Purpose |
|------|------|---------|
| Projects | `/projects` | Project onboarding & management |
| Dashboard | `/dashboard` | Triage board (Kanban states) |
| Alert Detail | `/alerts/:id` | Individual vulnerability findings |
| Analytics | `/analytics` | Dashboard with metrics |
| Admin | `/admin` | Governance and user management |

### 6.2 Backend API (FastAPI)

Base URL: `http://localhost:8000` (or your ngrok URL)

Test endpoints:

```powershell
# Projects CRUD
Invoke-RestMethod http://localhost:8000/api/v1/projects/
Invoke-RestMethod http://localhost:8000/api/v1/scans/
Invoke-RestMethod http://localhost:8000/api/v1/alerts/

# Ingestion
Invoke-RestMethod http://localhost:8000/api/v1/ingest -Method POST

# Orchestrator / Workflow
Invoke-RestMethod http://localhost:8000/api/v1/orchestrator/process -Method POST -Body @{alert_id="test"; action="start"} -ContentType "application/json"

# Evidence
Invoke-RestMethod http://localhost:8000/api/v1/evidence/

# Health
Invoke-RestMethod http://localhost:8000/health
```

### 6.3 MCP Servers (5 servers)

All MCP servers run inside Docker containers. Check logs:

```powershell
docker compose logs proveit-sast-mcp
docker compose logs proveit-sandbox-build-mcp
docker compose logs proveit-sandbox-run-mcp
docker compose logs proveit-exploit-proof-mcp
docker compose logs proveit-report-mcp
```

MCP servers located in `C:\Users\hngga\Downloads\sast\proveit-sast\mcp_servers/`:
- `sast_mcp/` — Static analysis scanning
- `sandbox_build_mcp/` — Isolated Docker builds
- `sandbox_run_mcp/` — Container execution
- `exploit_proof_mcp/` — Payload validation
- `report_mcp/` — Evidence bundle assembly

### 6.4 Agents (5 LLM Agents)

Located in `C:\Users\hngga\Downloads\sast\proveit-sast\agents/`:

| Agent | Path | Purpose |
|-------|------|---------|
| Planner | `planner/planner_agent.py` | Creates remediation plans |
| Reachability Analyst | `reachability_analyst/reachability_agent.py` | Call graph & reachability tracing |
| PoC Engineer | `poc_engineer/poc_agent.py` | Proof-of-concept artifact construction |
| Refuter / Validator | `refuter/refuter_agent.py` | Independent refutation & differential testing |
| Reporter | `reporter/reporter_agent.py` | Vulnerability report generation |

Test individual agent loading:

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast\agents
python -c "from planner.planner_agent import PlannerAgent; print('Planner agent loaded OK')"
python -c "from reachability_analyst.reachability_agent import ReachabilityAnalystAgent; print('Reachability agent loaded OK')"
python -c "from poc_engineer.poc_agent import PoCEngineerAgent; print('PoC agent loaded OK')"
python -c "from refuter.refuter_agent import RefuterValidatorAgent; print('Refuter agent loaded OK')"
python -c "from reporter.reporter_agent import ReporterAgent; print('Reporter agent loaded OK')"
```

### 6.5 Supabase Database

1. Go to https://supabase.com/dashboard/project/nuzvbgoqgfigewrsdsre
2. **Table Editor** → Verify tables: `projects`, `alerts`, `scans`, `evidence`, `reports`, `audit_logs`
3. **SQL Editor** → Run test query:

```sql
SELECT * FROM projects LIMIT 5;
```

### 6.6 Docker Sandbox

Verify sandbox containers:

```powershell
docker ps | findstr sandbox
```

Sandbox Dockerfiles in `C:\Users\hngga\Downloads\sast\proveit-sast\sandbox/`:
- `base.Dockerfile`
- `node-app.Dockerfile`
- `python-app.Dockerfile`

### 6.7 Evaluation Framework

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast\evaluation
python run_benchmark.py
```

Baselines:
- `evaluation/baselines/raw_scanner_baseline.py`
- `evaluation/baselines/no_refuter_ablation.py`

Metrics:
- `evaluation/metrics/calibration.py`
- `evaluation/metrics/cost_tracking.py`
- `evaluation/metrics/precision_recall.py`

---

## Phase 7 — Full End-to-End Workflow Test

This tests the complete SAST pipeline:

1. **Create a project** via frontend or API
2. **Run a scan** (Semgrep/CodeQL via ingestion service)
3. **View alerts** on the triage board
4. **Trigger workflow** → Planner → Reachability Analyst → PoC Engineer → Refuter → Reporter
5. **View evidence** and reports
6. **Verify verdict** (Proven / Refuted / Unknown)

Trigger workflow via API:

```powershell
Invoke-RestMethod http://localhost:8000/api/v1/orchestrator/process -Method POST -Body @{alert_id="YOUR_ALERT_ID"; action="start"} -ContentType "application/json"
```

Replay proof:

```powershell
Invoke-RestMethod http://localhost:8000/api/v1/orchestrator/workflow/replay-proof -Method POST -Body @{alert_id="YOUR_ALERT_ID"; project_id="YOUR_PROJECT_ID"} -ContentType "application/json"
```

---

## Phase 8 — Stop / Cleanup

```powershell
# Stop all Docker containers
cd C:\Users\hngga\Downloads\sast\proveit-sast
docker compose down

# Stop ngrok — press Ctrl+C in its terminal window
# Stop frontend — press Ctrl+C in its terminal window
```

---

## Quick Reference URLs

| Service | URL |
|---------|-----|
| Frontend (Vercel) | `https://proveit-sast-frontend.vercel.app` |
| Backend API (local) | `http://localhost:8000` |
| Backend API (ngrok) | `https://rewind-gravity-boneless.ngrok-free.dev` *(changes on restart)* |
| Supabase Dashboard | `https://supabase.com/dashboard/project/nuzvbgoqgfigewrsdsre` |
| GitHub Repository | `https://github.com/sriragavsurya-cmd/proveit-sast` |
| ngrok Web UI | `http://127.0.0.1:4040` |
| Vercel Dashboard | `https://vercel.com/sriragavsurya` |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Docker daemon not running | Start Docker Desktop from Start menu |
| `vercel link` fails | Project already linked — run `vercel deploy --prod --yes` directly |
| Frontend can't reach backend | Ensure `VITE_API_URL` in Vercel points to ngrok URL, not `localhost` |
| Tests fail | Ensure `.env` has valid Supabase keys and Docker containers are running |
| ngrok authentication error | Run `ngrok config add-authtoken YOUR_TOKEN` first |
| `pytest` not found | Install dependencies: `pip install -r backend/requirements.txt` |
| `docker compose` command not found | Use `docker-compose` (hyphen) instead of `docker compose` (space) |

---

## Component Summary

| Component | Location | Status |
|-----------|----------|--------|
| Frontend | `frontend/` | Deployed on Vercel |
| Backend API | `backend/app/` | Docker container (port 8000) |
| MCP Servers | `mcp_servers/` | 5 Docker containers |
| Agents | `agents/` | 5 agents |
| Database | Supabase cloud | `nuzvbgoqgfigewrsdsre` |
| Tests | `tests/` | 62 tests |
| Docker Compose | `docker-compose.yml` | Orchestrates all containers |
| Sandbox | `sandbox/` | Dockerfiles for isolated execution |
| Evaluation | `evaluation/` | Benchmark & metrics framework |
| Scripts | `scripts/` | `demo.py`, `start_proveit.py` |
| Automation | `AUTO_DEPLOY.ps1` | GitHub + Vercel deploy script |

---

## Important Notes

1. **Keep ngrok running.** If you close the ngrok terminal, the frontend won't reach the backend. Restart with `ngrok http 8000` and update `VITE_API_URL` in Vercel with the new URL.
2. **`.env` is gitignored.** It contains secrets and will not be pushed to GitHub. Keep it backed up locally.
3. **For permanent production deployment**, replace ngrok with a cloud backend (Render, Railway, Fly.io, or your own server) and update `VITE_API_URL` accordingly.
4. **Re-run full deployment anytime:**

```powershell
cd C:\Users\hngga\Downloads\sast\proveit-sast
.\AUTO_DEPLOY.ps1
```

---

**End of Guide**
