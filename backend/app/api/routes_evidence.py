"""ProveIt-SAST Evidence Routes."""
# ruff: noqa: B008 — FastAPI Depends/Query in parameter defaults are required by the framework

from uuid import UUID

import structlog
from app import schemas
from app.auth import require_developer, require_security_engineer
from app.database import database
from fastapi import APIRouter, Depends, HTTPException, Query, status

logger = structlog.get_logger("evidence")

router = APIRouter()


@router.get("/", response_model=list[schemas.EvidenceResponse])
async def list_evidence(
    project_id: UUID | None = Query(None),
    owner_type: str | None = Query(None),
    owner_id: UUID | None = Query(None),
    alert_id: UUID | None = Query(None),
    kind: schemas.EvidenceKind | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    current_user: schemas.TokenData = Depends(require_developer),
):
    """List evidence records."""
    values = {"skip": skip, "limit": limit}
    values["project_id"] = str(project_id) if project_id else None
    values["owner_type"] = owner_type
    effective_owner_id = owner_id or alert_id
    values["owner_id"] = str(effective_owner_id) if effective_owner_id else None
    values["kind"] = kind

    query = """
        SELECT id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
        FROM evidence
        WHERE (:project_id IS NULL OR project_id = :project_id)
          AND (:owner_type IS NULL OR owner_type = :owner_type)
          AND (:owner_id IS NULL OR owner_id = :owner_id)
          AND (:kind IS NULL OR kind = :kind)
        ORDER BY created_at DESC
        LIMIT :limit OFFSET :skip
    """
    rows = await database.fetch_all(query=query, values=values)
    return [dict(row) for row in rows]


@router.get("/{evidence_id}", response_model=schemas.EvidenceResponse)
async def get_evidence(
    evidence_id: UUID,
    current_user: schemas.TokenData = Depends(require_developer),
):
    """Get evidence by ID."""
    query = """
        SELECT id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
        FROM evidence WHERE id = :evidence_id
    """
    row = await database.fetch_one(
        query=query, values={"evidence_id": str(evidence_id)}
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found"
        )
    return dict(row)


@router.post(
    "/", response_model=schemas.EvidenceResponse, status_code=status.HTTP_201_CREATED
)
async def create_evidence(
    evidence: schemas.EvidenceCreate,
    current_user: schemas.TokenData = Depends(require_security_engineer),
):
    """Create a new evidence record."""
    query = """
        INSERT INTO evidence (owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes)
        VALUES (:owner_type, :owner_id, :project_id, :kind, :storage_path, :content_hash, :size_bytes)
        RETURNING id, owner_type, owner_id, project_id, kind, storage_path, content_hash, size_bytes, created_at
    """
    values = {
        "owner_type": evidence.owner_type,
        "owner_id": str(evidence.owner_id),
        "project_id": str(evidence.project_id),
        "kind": evidence.kind,
        "storage_path": evidence.storage_path,
        "content_hash": evidence.content_hash,
        "size_bytes": evidence.size_bytes,
    }
    row = await database.fetch_one(query=query, values=values)
    if not row:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create evidence",
        )
    return dict(row)
