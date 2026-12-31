"""ProveIt-SAST Reports Routes."""
# ruff: noqa: B008 — FastAPI Depends/Query in parameter defaults are required by the framework

from uuid import UUID

import structlog
from app import schemas
from app.auth import require_developer, require_security_engineer
from app.database import database
from fastapi import APIRouter, Depends, HTTPException, Query, status

logger = structlog.get_logger("reports")

router = APIRouter()


@router.get("/", response_model=list[schemas.ReportResponse])
async def list_reports(
    project_id: UUID | None = Query(None),
    alert_id: UUID | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List reports."""
    values = {"skip": skip, "limit": limit}
    values["project_id"] = str(project_id) if project_id else None
    values["alert_id"] = str(alert_id) if alert_id else None

    query = """
        SELECT id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
        FROM reports
        WHERE (:project_id IS NULL OR project_id = :project_id)
          AND (:alert_id IS NULL OR alert_id = :alert_id)
        ORDER BY generated_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{report_id}", response_model=schemas.ReportResponse)
async def get_report(
    report_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get a report by ID."""
    query = """
        SELECT id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
        FROM reports WHERE id = :report_id
    """
    row = await database.fetch_one(query=query, values={"report_id": str(report_id)})
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Report not found"
        )
    return dict(row)


@router.post(
    "/", response_model=schemas.ReportResponse, status_code=status.HTTP_201_CREATED
)
async def create_report(
    report: schemas.ReportCreate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Create a new report."""
    query = """
        INSERT INTO reports (project_id, alert_id, markdown_body, executive_summary,
                             verification_passed, evidence_references)
        VALUES (:project_id, :alert_id, :markdown_body, :executive_summary,
                :verification_passed, :evidence_references)
        RETURNING id, project_id, alert_id, markdown_body, executive_summary, generated_at,
               verification_passed, evidence_references
    """
    values = {
        "project_id": str(report.project_id),
        "alert_id": str(report.alert_id) if report.alert_id else None,
        "markdown_body": report.markdown_body,
        "executive_summary": report.executive_summary,
        "verification_passed": report.verification_passed,
        "evidence_references": [str(r) for r in (report.evidence_references or [])],
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create report",
        )
    return dict(row)
