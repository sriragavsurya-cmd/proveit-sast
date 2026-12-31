"""ProveIt-SAST Analytics Routes."""
# ruff: noqa: B008 — FastAPI Depends/Query in parameter defaults are required by the framework

from uuid import UUID

import structlog
from app import schemas
from app.auth import require_developer
from app.database import database
from fastapi import APIRouter, Depends, Query

logger = structlog.get_logger("analytics")

router = APIRouter()


@router.get("/summary", response_model=schemas.AnalyticsSummary)
async def get_analytics_summary(
    project_id: UUID | None = Query(None),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get analytics summary for a project or all projects."""
    values = {}
    where_clause = "1=1"

    if project_id is not None:
        where_clause = "project_id = :project_id"
        values["project_id"] = str(project_id)

    query = f"""
        SELECT
            COUNT(*) as total_alerts,
            COUNT(CASE WHEN current_state = 'proven' THEN 1 END) as proven_count,
            COUNT(CASE WHEN current_state = 'refuted' THEN 1 END) as refuted_count,
            COUNT(CASE WHEN current_state = 'unknown' THEN 1 END) as unknown_count
        FROM alerts
        WHERE {where_clause}
    """
    row = await database.fetch_one(query=query, values=values)

    total = row["total_alerts"] or 0
    proven = row["proven_count"] or 0
    refuted = row["refuted_count"] or 0
    unknown = row["unknown_count"] or 0

    fpr_rate = (refuted / total * 100) if total > 0 else 0.0

    cwe_values = dict(values)
    cwe_query = f"""
        SELECT cwe, COUNT(*) as count
        FROM alerts
        WHERE {where_clause}
          AND cwe IS NOT NULL
        GROUP BY cwe
        ORDER BY count DESC
    """
    cwe_rows = await database.fetch_all(
        query=cwe_query,
        values=cwe_values,
    )
    sev_values = dict(values)
    sev_query = f"""
        SELECT raw_severity, COUNT(*) as count
        FROM alerts
        WHERE {where_clause}
        GROUP BY raw_severity
    """
    sev_rows = await database.fetch_all(
        query=sev_query,
        values=sev_values,
    )

    return schemas.AnalyticsSummary(
        total_alerts=total,
        proven_count=proven,
        refuted_count=refuted,
        unknown_count=unknown,
        false_positive_reduction_rate=round(fpr_rate, 2),
        mean_time_to_verdict_seconds=0.0,
        average_proof_cost=0.0,
        total_tokens=0,
        total_compute_seconds=0.0,
        verdict_distribution={"proven": proven, "refuted": refuted, "unknown": unknown},
        severity_distribution={row["raw_severity"]: row["count"] for row in sev_rows},
        cwe_distribution={row["cwe"]: row["count"] for row in cwe_rows},
    )


@router.get("/calibration", response_model=schemas.CalibrationMetrics)
async def get_calibration_metrics(
    project_id: UUID | None = Query(None),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get confidence calibration metrics."""
    from app.services.calibration_engine import calibration_engine

    metrics = calibration_engine.get_calibration_metrics()
    return schemas.CalibrationMetrics(
        expected_calibration_error=metrics["expected_calibration_error"],
        brier_score=metrics["brier_score"],
        reliability_diagram_data=metrics["reliability_diagram_data"],
    )


@router.get("/verdicts")
async def get_verdict_distribution(
    project_id: UUID | None = Query(None),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get verdict distribution."""
    values = {}
    if project_id:
        values["project_id"] = str(project_id)
    else:
        values["project_id"] = None

    query = """
        SELECT final_state, COUNT(*) as count
        FROM verdicts
        WHERE (:project_id IS NULL OR project_id = :project_id)
        GROUP BY final_state
    """
    rows = await database.fetch_all(query=query, values=values)
    return {row["final_state"]: row["count"] for row in rows}


@router.get("/cwe")
async def get_cwe_distribution(
    project_id: UUID | None = Query(None),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get CWE distribution."""
    values = {}
    if project_id:
        values["project_id"] = str(project_id)
    else:
        values["project_id"] = None

    query = """
        SELECT cwe, COUNT(*) as count
        FROM alerts
        WHERE (:project_id IS NULL OR project_id = :project_id)
          AND cwe IS NOT NULL
        GROUP BY cwe
        ORDER BY count DESC
    """
    rows = await database.fetch_all(query=query, values=values)
    return {row["cwe"]: row["count"] for row in rows}
