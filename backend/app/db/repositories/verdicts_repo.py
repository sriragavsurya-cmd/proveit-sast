"""ProveIt-SAST Verdict Repository - Database operations for verdicts."""

from typing import Any
from uuid import UUID

from app.database import database


class VerdictsRepository:
    """Repository for verdict CRUD operations."""

    async def create(self, verdict_data: dict[str, Any]) -> dict[str, Any]:
        """Create a new verdict."""
        query = """
            INSERT INTO verdicts (id, alert_id, project_id, final_state,
                                  verified_severity, calibrated_confidence,
                                  raw_confidence, scoring_explanation,
                                  cwe_base_severity, demonstrated_impact,
                                  reachability_constraints, created_at, updated_at)
            VALUES (:id, :alert_id, :project_id, :final_state,
                    :verified_severity, :calibrated_confidence,
                    :raw_confidence, :scoring_explanation,
                    :cwe_base_severity, :demonstrated_impact,
                    :reachability_constraints, now(), now())
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=verdict_data)
        return dict(row) if row else {}

    async def get_by_id(self, verdict_id: UUID) -> dict[str, Any] | None:
        """Get a verdict by ID."""
        query = "SELECT * FROM verdicts WHERE id = :verdict_id"
        row = await database.fetch_one(
            query=query, values={"verdict_id": str(verdict_id)}
        )
        return dict(row) if row else None

    async def get_by_alert(self, alert_id: UUID) -> dict[str, Any] | None:
        """Get verdict by alert ID."""
        query = "SELECT * FROM verdicts WHERE alert_id = :alert_id"
        row = await database.fetch_one(query=query, values={"alert_id": str(alert_id)})
        return dict(row) if row else None

    async def update(
        self, verdict_id: UUID, update_data: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Update a verdict."""
        set_clauses = []
        values = {"verdict_id": str(verdict_id)}
        allowed_fields = {
            "final_state",
            "verified_severity",
            "calibrated_confidence",
            "raw_confidence",
            "scoring_explanation",
            "cwe_base_severity",
            "demonstrated_impact",
            "reachability_constraints",
        }
        for field, value in update_data.items():
            if field not in ("id", "created_at") and field in allowed_fields:
                set_clauses.append(f"{field} = :{field}")
                values[field] = value
        if not set_clauses:
            return await self.get_by_id(verdict_id)
        set_clauses.append("updated_at = now()")
        query = f"""
            UPDATE verdicts
            SET {", ".join(set_clauses)}
            WHERE id = :verdict_id
            RETURNING *
        """
        row = await database.fetch_one(query=query, values=values)
        return dict(row) if row else None
