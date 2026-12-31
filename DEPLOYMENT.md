# ProveIt-SAST Backend Deployment Guide

This guide deploys the ProveIt-SAST FastAPI backend to **Render** (free tier, no Docker required).

## Prerequisites

1. **Render account** — sign up at https://render.com
2. **GitHub repository** — push this code to GitHub (Render connects via GitHub)
3. **Vercel frontend** — already deployed at https://proveit-sast-frontend.vercel.app

## Step 1: Push Code to GitHub

```bash
cd /Users/hngga/Downloads/sast/proveit-sast
git add .
git commit -m "feat: add production deployment configuration"
git push origin main
```

## Step 2: Create Render PostgreSQL Database

1. Log in to Render Dashboard: https://dashboard.render.com
2. Click **"New +"** → **"PostgreSQL"**
3. Configure:
   - **Name:** `proveit-sast-db`
   - **Database:** `proveit_sast`
   - **User:** `proveit_sast_user`
   - **Region:** Oregon (same as API service)
   - **Plan:** Free
4. Click **"Create Database"**
5. Copy the **Internal Connection String** (you'll need it for the API service)

## Step 3: Deploy the API Service

### Option A: Using `render.yaml` (Recommended)

1. In Render Dashboard, click **"New +"** → **"Blueprint"**
2. Connect your GitHub repository
3. Select the `render.yaml` file at the repository root
4. Render will auto-detect:
   - Web service: `proveit-sast-api` (Python)
   - Database: `proveit-sast-db` (PostgreSQL)
5. Click **"Apply"**

### Option B: Manual Service Creation

1. In Render Dashboard, click **"New +"** → **"Web Service"**
2. Connect your GitHub repository
3. Configure:
   - **Name:** `proveit-sast-api`
   - **Environment:** `Python 3`
   - **Region:** Oregon (same as database)
   - **Branch:** `main`
   - **Build Command:** `pip install --no-cache-dir -r backend/requirements.prod.txt`
   - **Start Command:** `cd backend && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Plan:** Free
4. Add Environment Variables (from `backend/.env.production.example`):
   | Key | Value |
   |-----|-------|
   | `APP_ENV` | `production` |
   | `APP_DEBUG` | `false` |
   | `SECRET_KEY` | `(generate a secure random key)` |
   | `DATABASE_URL` | `(from your Render PostgreSQL)` |
   | `CORS_ORIGINS` | `https://proveit-sast-frontend.vercel.app` |
   | `LOG_LEVEL` | `INFO` |
   | `LOG_FORMAT` | `json` |
   | `ENABLE_CALIBRATION` | `false` |
5. Click **"Create Web Service"**

## Step 4: Seed the Database

Once the API is deployed, seed the database with synthetic data:

```bash
# Get your Render API URL (e.g., https://proveit-sast-api.onrender.com)
API_URL="https://your-service.onrender.com"

# Authenticate and get a token
TOKEN=$(curl -s -X POST "$API_URL/api/v1/auth/token" \
  -d "username=testuser&password=testpass" | jq -r '.access_token')

# The seed script runs locally against your local DB.
# For production, you'll need to run it against Render's DB or
# use the API endpoints to create data.
```

**Note:** The seed script (`scripts/seed_db.py`) connects to local PostgreSQL. For production, you have two options:
1. Run `seed_db.py` against your Render PostgreSQL (update `DB_CONFIG` in the script)
2. Use the API endpoints to create projects, scans, and alerts manually

## Step 5: Update Vercel Frontend

Set the `VITE_API_URL` environment variable in Vercel:

```bash
# Install Vercel CLI
npm install -g vercel

# Login
vercel login

# Set environment variable
vercel env add VITE_API_URL production
# Enter: https://your-proveit-sast-api.onrender.com

# Redeploy
vercel --prod
```

Or via Vercel Dashboard:
1. Go to https://vercel.com/sriragavsurya/proveit-sast-frontend/settings
2. Click **"Environment Variables"**
3. Add: `VITE_API_URL` = `https://your-proveit-sast-api.onrender.com`
4. Click **"Redeploy"**

## Step 5: Verify Deployment

```bash
# Health check
curl https://your-proveit-sast-api.onrender.com/health

# Projects
curl -H "Authorization: Bearer $TOKEN" \
  https://your-proveit-sast-api.onrender.com/api/v1/projects/

# Alerts
curl -H "Authorization: Bearer $TOKEN" \
  https://your-proveit-sast-api.onrender.com/api/v1/alerts/

# Analytics
curl -H "Authorization: Bearer $TOKEN" \
  https://your-proveit-sast-api.onrender.com/api/v1/analytics/summary
```

## Architecture Overview

```
┌─────────────────┐      HTTPS      ┌──────────────────┐
│  Vercel Frontend │ ─────────────→ │  Render API      │
│  (static site)   │                │  (Python/FastAPI)│
└─────────────────┘      HTTPS      │  Port $PORT      │
                                    └─────────┬────────┘
                                              │
                                    ┌─────────┴────────┐
                                    │  Render PostgreSQL│
                                    │  (managed DB)     │
                                    └──────────────────┘
```

## Known Limitations (Render Free Tier)

| Feature | Status | Notes |
|---------|--------|-------|
| Docker / Sandbox | ❌ Disabled | No Docker daemon on Render free tier |
| Semgrep / CodeQL | ❌ Disabled | Requires system binaries |
| MCP Servers | ⚠️ Limited | Only API gateway runs; MCP servers not deployed |
| WebSocket | ❌ Not supported | Render free tier doesn't support WebSockets |
| Sleep after inactivity | ⚠️ Yes | Free tier spins down after 15 min idle |

For full MCP server and sandbox functionality, deploy to a platform with Docker support (Railway, Fly.io, AWS ECS, etc.).

## Files Created/Modified

| File | Purpose |
|------|---------|
| `render.yaml` | Render blueprint (web service + PostgreSQL) |
| `backend/requirements.prod.txt` | Production dependencies (slimmed down) |
| `backend/.env.production.example` | Production environment variable template |
| `DEPLOYMENT.md` | This deployment guide |
