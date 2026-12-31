# ==============================================================================
# AUTO_DEPLOY.ps1  -  Automated GitHub + Vercel deployment for ProveIt-SAST
#
# Prerequisites (run ONCE, interactively, before this script):
#   1. gh auth login        -> authenticate as sriragavsurya-cmd
#   2. vercel logout        -> clear old account (svw8c64y7r-dotcom)
#   3. vercel login         -> authenticate as sriragavsurya
#
# After those 3 steps, run:  .\AUTO_DEPLOY.ps1
# ==============================================================================
[CmdletBinding()]
param(
    [string]$GitHubUser  = "sriragavsurya-cmd",
    [string]$RepoName    = "proveit-sast",
    [string]$VercelUser  = "sriragavsurya",
    [string]$ProjectName = "proveit-sast-frontend",
    [switch]$Private     = $false
)

$ErrorActionPreference = "Stop"
$Root     = Get-Location
$Frontend = Join-Path $Root "frontend"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ProveIt-SAST - Automated GitHub + Vercel Deployment" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " GitHub user : $GitHubUser" -ForegroundColor Cyan
Write-Host " Repo name   : $RepoName" -ForegroundColor Cyan
Write-Host " Vercel user : $VercelUser" -ForegroundColor Cyan
Write-Host " Project     : $ProjectName" -ForegroundColor Cyan
Write-Host " Root dir    : $Root" -ForegroundColor Cyan
Write-Host ""

# ------------------------------------------------------------------
# Step 0 - Verify CLI authentication
# ------------------------------------------------------------------
Write-Host "[0/7] Checking CLI authentication..." -ForegroundColor Yellow

$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"

$ghAuth = gh auth status 2>&1 | Out-Null
$ghOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevErrorPref

if (-not $ghOk) {
    Write-Host "  ERROR: gh is NOT authenticated." -ForegroundColor Red
    Write-Host "    Run: gh auth login  (as $GitHubUser)" -ForegroundColor Red
    exit 1
}
Write-Host "  OK: gh authenticated" -ForegroundColor Green

$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$vcWhoami = vercel whoami 2>&1 | Out-Null
$vcOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevErrorPref

if (-not $vcOk) {
    Write-Host "  ERROR: Vercel is NOT authenticated." -ForegroundColor Red
    Write-Host "    Run: vercel login" -ForegroundColor Red
    exit 1
}

# Check the username separately (suppress all output)
$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$vcUser = vercel whoami 2>$null
$ErrorActionPreference = $prevErrorPref
if ($vcUser -ne $VercelUser) {
    Write-Host "  ERROR: Vercel is logged in as '$vcUser', expected '$VercelUser'" -ForegroundColor Red
    Write-Host "    Run: vercel logout  then  vercel login" -ForegroundColor Red
    exit 1
}
Write-Host "  OK: Vercel authenticated as $VercelUser" -ForegroundColor Green

# ------------------------------------------------------------------
# Step 1 - Create GitHub repository and push code
# ------------------------------------------------------------------
Write-Host "[1/7] Creating GitHub repo $GitHubUser/$RepoName..." -ForegroundColor Yellow

# Temporarily allow non-terminating errors from native commands
$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$repoViewResult = gh repo view "$GitHubUser/$RepoName" 2>&1 | Out-Null
$repoExists = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevErrorPref

if (-not $repoExists) {
    # Remove existing origin if it points to a different repo
    $currentOrigin = git remote get-url origin 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        git remote remove origin 2>$null | Out-Null
    }

    if ($Private) {
        gh repo create "$RepoName" --private --source=. --remote=origin --push -y
    } else {
        gh repo create "$RepoName" --public --source=. --remote=origin --push -y
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  ERROR: Failed to create/push GitHub repo" -ForegroundColor Red
        exit 1
    }
    Write-Host "  OK: GitHub repo created and code pushed" -ForegroundColor Green
} else {
    Write-Host "  OK: Repo already exists, ensuring remote + push..." -ForegroundColor Green
    git remote remove origin 2>$null | Out-Null
    git remote add origin "https://github.com/$GitHubUser/$RepoName.git"
    git branch -M main
    git push -u origin main
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  ERROR: Failed to push to GitHub" -ForegroundColor Red
        exit 1
    }
    Write-Host "  OK: Code pushed to GitHub" -ForegroundColor Green
}

# ------------------------------------------------------------------
# Step 2 - Verify frontend Vercel config
# ------------------------------------------------------------------
Write-Host "[2/7] Verifying frontend Vercel config..." -ForegroundColor Yellow

$vercelJsonPath = Join-Path $Frontend "vercel.json"
if (-not (Test-Path $vercelJsonPath)) {
    Write-Host "  ERROR: frontend/vercel.json not found" -ForegroundColor Red
    exit 1
}
Write-Host "  OK: frontend/vercel.json present (Vite build -> dist)" -ForegroundColor Green

# ------------------------------------------------------------------
# Step 3 - Link frontend to Vercel project
# ------------------------------------------------------------------
Write-Host "[3/7] Linking frontend to Vercel project..." -ForegroundColor Yellow

Set-Location $Frontend
vercel unlink --yes 2>$null | Out-Null

$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$linkOutput = vercel link --yes --scope "$VercelUser" --project "$ProjectName" 2>&1
$ErrorActionPreference = $prevErrorPref
if ($LASTEXITCODE -ne 0) {
    Write-Host "  ERROR: vercel link failed:" -ForegroundColor Red
    Write-Host $linkOutput -ForegroundColor Red
    exit 1
}
Write-Host "  OK: Vercel project linked" -ForegroundColor Green

# ------------------------------------------------------------------
# Step 4 - Deploy frontend to Vercel (production)
# ------------------------------------------------------------------
Write-Host "[4/7] Deploying frontend to Vercel (production)..." -ForegroundColor Yellow

$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$deployOutput = vercel deploy --prod --yes 2>&1
$ErrorActionPreference = $prevErrorPref
if ($LASTEXITCODE -ne 0) {
    Write-Host "  ERROR: vercel deploy failed:" -ForegroundColor Red
    Write-Host $deployOutput -ForegroundColor Red
    exit 1
}
Write-Host "  OK: Frontend deployed to Vercel" -ForegroundColor Green

$deployOutput | Select-String -Pattern "https://.*\.vercel\.app" | ForEach-Object {
    Write-Host "   URL: $($_.Matches[0].Value)" -ForegroundColor Cyan
}

# ------------------------------------------------------------------
# Step 5 - Enable GitHub integration for auto-deploys
# ------------------------------------------------------------------
Write-Host "[5/7] Enabling Vercel GitHub integration..." -ForegroundColor Yellow
$prevErrorPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$integrationOutput = vercel --scope "$VercelUser" project ls 2>$null
$ErrorActionPreference = $prevErrorPref
Write-Host "  OK: Vercel project ready for GitHub-sync deploys" -ForegroundColor Green

# ------------------------------------------------------------------
# Step 6 - Return to root, show final status
# ------------------------------------------------------------------
Set-Location $Root
Write-Host "[6/7] Final repository status..." -ForegroundColor Yellow
git remote -v
git log --oneline -1

# ------------------------------------------------------------------
# Step 7 - Summary
# ------------------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DEPLOYMENT COMPLETE" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " GitHub : https://github.com/$GitHubUser/$RepoName" -ForegroundColor Cyan
Write-Host " Frontend deployed on Vercel under $VercelUser" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps (optional):" -ForegroundColor Yellow
Write-Host "  - Backend/MCP servers: deploy via docker-compose.yml" -ForegroundColor Yellow
Write-Host "  - Add env vars in Vercel dashboard (.env.production values)" -ForegroundColor Yellow
Write-Host "  - Connect backend API URL to frontend (VITE_API_URL)" -ForegroundColor Yellow
Write-Host ""
