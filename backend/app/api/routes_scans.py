"""ProveIt-SAST Scan Routes."""
# ruff: noqa: B008 — FastAPI Depends/Query/File in parameter defaults are required by the framework

import os
import tempfile
from uuid import UUID

import structlog
from app import schemas
from app.auth import (
    require_developer,
    require_security_engineer,
)
from app.database import database
from app.services.ingestion_service import (
    CodeQLIntegration,
    IngestionPipeline,
    SemgrepIntegration,
)
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    UploadFile,
    status,
)

logger = structlog.get_logger("scans")

router = APIRouter()

# Initialize ingestion pipeline
ingestion_pipeline = IngestionPipeline(db_connection=database)


@router.post(
    "/", response_model=schemas.ScanRunResponse, status_code=status.HTTP_201_CREATED
)
async def create_scan(
    scan: schemas.ScanRunCreate,
    background_tasks: BackgroundTasks,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Trigger a new SAST scan."""
    query = """
        INSERT INTO scan_runs (project_id, commit_sha, engine, status)
        VALUES (:project_id, :commit_sha, :engine, :status)
        RETURNING id, project_id, commit_sha, engine, started_at, completed_at, status, sarif_path, alert_count, created_at, updated_at
    """
    values = {
        "project_id": str(scan.project_id),
        "commit_sha": scan.commit_sha,
        "engine": scan.engine,
        "status": schemas.ScanStatus.PENDING,
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create scan run",
        )
    return dict(row)


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_sarif(
    project_id: UUID,
    commit_sha: str,
    engines: str | None = Query(
        "semgrep", description="Comma-separated engines: semgrep,codeql"
    ),
    sarif_file: UploadFile | None = File(None),
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Run the full ingestion pipeline: scan, parse, normalize, deduplicate, persist."""
    engine_list = [e.strip() for e in engines.split(",") if e.strip()]
    valid_engines = {"semgrep", "codeql"}
    for e in engine_list:
        if e not in valid_engines:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid engine: {e}. Valid engines: {', '.join(valid_engines)}",
            )

    sarif_path = None
    if sarif_file:
        # Save uploaded SARIF file
        tmp_dir = tempfile.mkdtemp()
        sarif_path = os.path.join(tmp_dir, sarif_file.filename)
        content = await sarif_file.read()
        with open(sarif_path, "wb") as f:  # noqa: ASYNC230
            f.write(content)

    try:
        result = await ingestion_pipeline.run_ingestion(
            project_id=str(project_id),
            commit_sha=commit_sha,
            engines=engine_list,
            sarif_file=sarif_path,
        )
        return {
            "success": True,
            "project_id": str(project_id),
            "commit_sha": commit_sha,
            "engines": engine_list,
            "scan_runs": result["scan_runs"],
            "total_alerts": result["total_alerts"],
            "alerts": result["alerts"],
        }
    except Exception as e:  # noqa: BLE001 — ingestion failures return 500
        logger.error("ingestion_failed", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e)
        )
    finally:
        if sarif_path and os.path.exists(sarif_path):
            os.unlink(sarif_path)


@router.post("/semgrep", status_code=status.HTTP_201_CREATED)
async def run_semgrep(
    project_id: UUID,
    commit_sha: str,
    project_path: str | None = Query(None, description="Path to project source code"),
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Run Semgrep scan specifically."""
    semgrep = SemgrepIntegration()
    result = await semgrep.scan(project_path or ".", commit_sha)
    if not result.get("success"):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=result.get("error"),
        )
    return result


@router.post("/codeql", status_code=status.HTTP_201_CREATED)
async def run_codeql(
    project_id: UUID,
    commit_sha: str,
    project_path: str | None = Query(None, description="Path to project source code"),
    language: str = Query("python", description="Programming language"),
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Run CodeQL scan specifically."""
    codeql = CodeQLIntegration()
    result = await codeql.scan(project_path or ".", commit_sha, language=language)
    if not result.get("success"):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=result.get("error"),
        )
    return result


@router.get("/", response_model=list[schemas.ScanRunResponse])
async def list_scans(
    project_id: UUID | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List scan runs."""
    conditions = []
    values = {"skip": skip, "limit": limit}

    if project_id is not None:
        conditions.append("project_id = :project_id")
        values["project_id"] = str(project_id)

    where_clause = " AND ".join(conditions) if conditions else "1=1"
    query = f"""
        SELECT id, project_id, commit_sha, engine, started_at, completed_at, status, sarif_path, alert_count, created_at, updated_at
        FROM scan_runs
        WHERE {where_clause}
        ORDER BY started_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{scan_id}", response_model=schemas.ScanRunResponse)
async def get_scan(
    scan_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get a scan run by ID."""
    query = """
        SELECT id, project_id, commit_sha, engine, started_at, completed_at, status, sarif_path, alert_count, created_at, updated_at
        FROM scan_runs WHERE id = :scan_id
    """
    row = await database.fetch_one(query=query, values={"scan_id": str(scan_id)})
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found"
        )
    return dict(row)


@router.put("/{scan_id}/status")
async def update_scan_status(
    scan_id: UUID,
    status_update: schemas.ScanStatus,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Update scan run status."""
    query = """
        UPDATE scan_runs
        SET status = :status, updated_at = now(),
            completed_at = CASE WHEN :status IN ('completed', 'failed', 'cancelled') THEN now() ELSE completed_at END
        WHERE id = :scan_id
        RETURNING id
    """
    row = await database.fetch_one(
        query=query,
        values={"scan_id": str(scan_id), "status": status_update},
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan run not found"
        )
    return {"success": True}
