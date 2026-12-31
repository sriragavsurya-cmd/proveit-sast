"""ProveIt-SAST Proof Repository - Database operations for proofs."""

from typing import Any
from uuid import UUID

from app.database import database


class ProofsRepository:
    """Repository for proof CRUD operations."""

    async def create(self, proof_data: dict[str, Any]) -> dict[str, Any]:
        """Create a new proof."""
        query = """
            INSERT INTO proofs (id, hypothesis_id, build_id, project_id, payload,
                                mode, result, transcript_ref, sandbox_id,
                                execution_started_at, execution_completed_at,
                                validation_status, safety_classification,
                                created_at, updated_at)
            VALUES (:id, :hypothesis_id, :build_id, :project_id, :payload,
                    :mode, :result, :transcript_ref, :sandbox_id,
                    :execution_started_at, :execution_completed_at,
                    :validation_status, :safety_classification,
                    now(), now())
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=proof_data)
        return dict(row) if row else {}

    async def get_by_id(self, proof_id: UUID) -> dict[str, Any] | None:
        """Get a proof by ID."""
        query = "SELECT * FROM proofs WHERE id = :proof_id"
        row = await database.fetch_one(query=query, values={"proof_id": str(proof_id)})
        return dict(row) if row else None

    async def get_by_hypothesis(self, hypothesis_id: UUID) -> list[dict[str, Any]]:
        """Get proofs by hypothesis ID."""
        query = "SELECT * FROM proofs WHERE hypothesis_id = :hypothesis_id ORDER BY created_at DESC"
        rows = await database.fetch_all(query=query, values={"hypothesis_id": str(hypothesis_id)})
        return [dict(row) for row in rows]

    async def update_result(
        self,
        proof_id: UUID,
        result: str,
        transcript_ref: str | None = None,
        sandbox_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Update proof execution result."""
        query = """
            UPDATE proofs
            SET result = :result, transcript_ref = :transcript_ref,
                sandbox_id = :sandbox_id, execution_completed_at = now(),
                updated_at = now()
            WHERE id = :proof_id
            RETURNING *
        """
        row = await database.fetch_one(
            query=query,
            values={
                "proof_id": str(proof_id),
                "result": result,
                "transcript_ref": transcript_ref,
                "sandbox_id": sandbox_id,
            },
        )
        return dict(row) if row else None