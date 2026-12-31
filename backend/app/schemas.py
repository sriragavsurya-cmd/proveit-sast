"""ProveIt-SAST API Schemas - Pydantic models for request/response validation."""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

# =============================================================================
# Enums
# =============================================================================

class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EngineType(str, Enum):
    SEMGREP = "semgrep"
    CODEQL = "codeql"


class SeverityLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertState(str, Enum):
    NEW = "new"
    HYPOTHESIZING = "hypothesizing"
    BUILDING = "building"
    PROVING = "proving"
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class ProofMode(str, Enum):
    DRY_RUN = "dry_run"
    VERIFY = "verify"


class ProofResult(str, Enum):
    FIRED = "fired"
    NOT_FIRED = "not_fired"
    ERRORED = "errored"


class RefutationVerdict(str, Enum):
    CONFIRM = "confirm"
    REFUTE = "refute"
    INCONCLUSIVE = "inconclusive"


class FinalVerdict(str, Enum):
    PROVEN = "proven"
    REFUTED = "refuted"
    UNKNOWN = "unknown"


class EvidenceKind(str, Enum):
    REQUEST_RESPONSE = "request_response"
    TRANSCRIPT = "transcript"
    DIFF = "diff"
    SCREENSHOT = "screenshot"


class UserRole(str, Enum):
    ADMIN = "admin"
    SECURITY_ENGINEER = "security-engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


# =============================================================================
# Projects
# =============================================================================

class ProjectBase(BaseModel):
    name: str = Field(..., min=1, max=255)
    repo_url: str | None = None
    build_cmd: str | None = None
    scope_policy: dict[str, Any] | None = None
    owner_id: UUID


class ProjectCreate(BaseModel):
    name: str = Field(..., min=1, max=255)
    repo_url: str | None = None
    build_cmd: str | None = None
    scope_policy: dict[str, Any] | None = None
    owner_id: UUID | None = None


class ProjectUpdate(BaseModel):
    name: str | None = Field(None, min=1, max=255)
    repo_url: str | None = None
    build_cmd: str | None = None
    scope_policy: dict[str, Any] | None = None
    status: str | None = None


class ProjectResponse(ProjectBase):
    id: UUID
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Scan Runs
# =============================================================================

class ScanRunBase(BaseModel):
    project_id: UUID
    commit_sha: str = Field(..., min=1, max=64)
    engine: EngineType


class ScanRunCreate(ScanRunBase):
    pass


class ScanRunResponse(ScanRunBase):
    id: UUID
    started_at: datetime
    completed_at: datetime | None = None
    status: ScanStatus
    sarif_path: str | None = None
    alert_count: int
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Alerts
# =============================================================================

class AlertBase(BaseModel):
    scan_run_id: UUID
    project_id: UUID
    rule_id: str = Field(..., min=1, max=255)
    cwe: str | None = Field(None, max=20)
    file: str
    line_start: int
    line_end: int
    raw_severity: SeverityLevel
    message: str | None = None
    data_flow_steps: list[dict[str, Any]] | None = None
    dedup_group_id: UUID | None = None


class AlertCreate(AlertBase):
    pass


class AlertUpdate(BaseModel):
    current_state: AlertState | None = None
    previous_state: AlertState | None = None
    assigned_agent: str | None = None
    processing_budget: int | None = None
    error_info: dict[str, Any] | None = None
    final_verdict_id: UUID | None = None
    processing_timestamp: datetime | None = None


class AlertResponse(AlertBase):
    id: UUID
    current_state: AlertState
    previous_state: AlertState | None = None
    assigned_agent: str | None = None
    processing_budget: int | None = None
    error_info: dict[str, Any] | None = None
    final_verdict_id: UUID | None = None
    processing_timestamp: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Hypotheses
# =============================================================================

class HypothesisBase(BaseModel):
    alert_id: UUID
    project_id: UUID
    entry_point: str | None = None
    path: list[dict[str, Any]] | None = None
    required_inputs: list[dict[str, Any]] | None = None
    candidate_bypasses: list[dict[str, Any]] | None = None
    sanitizer_analysis: dict[str, Any] | None = None
    authentication_requirements: list[dict[str, Any]] | None = None
    reachability_status: str | None = None
    confidence: int | None = Field(None, ge=0, le=100)


class HypothesisCreate(HypothesisBase):
    pass


class HypothesisResponse(HypothesisBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Builds
# =============================================================================

class BuildBase(BaseModel):
    project_id: UUID
    commit_sha: str = Field(..., min=1, max=64)
    image_digest: str | None = None
    build_log_ref: str | None = None
    status: ScanStatus = ScanStatus.PENDING
    dockerfile_path: str | None = None
    buildpack_plan: dict[str, Any] | None = None


class BuildCreate(BuildBase):
    pass


class BuildResponse(BuildBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Proofs
# =============================================================================

class ProofBase(BaseModel):
    hypothesis_id: UUID
    build_id: UUID
    project_id: UUID
    payload: dict[str, Any] | None = None
    mode: ProofMode
    result: ProofResult | None = None
    transcript_ref: str | None = None
    sandbox_id: str | None = None
    validation_status: str | None = None
    safety_classification: str | None = None


class ProofCreate(ProofBase):
    pass


class ProofResponse(ProofBase):
    id: UUID
    execution_started_at: datetime | None = None
    execution_completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Refutations
# =============================================================================

class RefutationBase(BaseModel):
    proof_id: UUID
    project_id: UUID
    verdict: RefutationVerdict
    reasoning: str = Field(..., min=1)
    differential_test_result: dict[str, Any] | None = None
    protection_analysis: dict[str, Any] | None = None
    evidence_ref: str | None = None
    final_recommendation: str | None = None
    confidence: int | None = Field(None, ge=0, le=100)


class RefutationCreate(RefutationBase):
    pass


class RefutationResponse(RefutationBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Verdicts
# =============================================================================

class VerdictBase(BaseModel):
    alert_id: UUID
    project_id: UUID
    final_state: FinalVerdict
    verified_severity: SeverityLevel | None = None
    calibrated_confidence: int | None = Field(None, ge=0, le=100)
    raw_confidence: int | None = Field(None, ge=0, le=100)
    scoring_explanation: str | None = None
    cwe_base_severity: SeverityLevel | None = None
    demonstrated_impact: dict[str, Any] | None = None
    reachability_constraints: dict[str, Any] | None = None


class VerdictCreate(VerdictBase):
    pass


class VerdictResponse(VerdictBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Evidence
# =============================================================================

class EvidenceBase(BaseModel):
    owner_type: str = Field(..., min=1, max=50)
    owner_id: UUID
    project_id: UUID
    kind: EvidenceKind
    storage_path: str
    content_hash: str = Field(..., min=64, max=64)
    size_bytes: int | None = None


class EvidenceCreate(EvidenceBase):
    pass


class EvidenceResponse(EvidenceBase):
    id: UUID
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Reports
# =============================================================================

class ReportBase(BaseModel):
    project_id: UUID
    alert_id: UUID | None = None
    markdown_body: str
    executive_summary: str | None = None
    verification_passed: bool = False
    evidence_references: list[UUID] | None = None


class ReportCreate(ReportBase):
    pass


class ReportResponse(ReportBase):
    id: UUID
    generated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Audit Log
# =============================================================================

class AuditLogBase(BaseModel):
    actor: str = Field(..., min=1, max=255)
    action: str = Field(..., min=1, max=100)
    target_table: str = Field(..., min=1, max=50)
    target_id: UUID | None = None
    prev_hash: str | None = None
    hash: str = Field(..., min=64, max=64)
    details: dict[str, Any] | None = None


class AuditLogResponse(AuditLogBase):
    id: UUID
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Scope Policies
# =============================================================================

class ScopePolicyBase(BaseModel):
    project_id: UUID
    allowed_paths: list[str] | None = None
    forbidden_payload_classes: list[str] | None = None
    max_proofs_per_run: int = Field(default=10, ge=1)


class ScopePolicyCreate(ScopePolicyBase):
    pass


class ScopePolicyUpdate(BaseModel):
    allowed_paths: list[str] | None = None
    forbidden_payload_classes: list[str] | None = None
    max_proofs_per_run: int | None = Field(None, ge=1)


class ScopePolicyResponse(ScopePolicyBase):
    id: UUID
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Authentication
# =============================================================================

class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: str | None = None
    user_id: UUID | None = None
    role: UserRole | None = None


class UserLogin(BaseModel):
    username: str
    password: str


class UserRegister(BaseModel):
    username: str = Field(..., min=3, max=50)
    email: str
    password: str = Field(..., min=8)
    role: UserRole = UserRole.SECURITY_ENGINEER


class UserResponse(BaseModel):
    id: UUID
    username: str
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# Agent / Orchestration
# =============================================================================

class AgentAction(str, Enum):
    INGEST = "ingest"
    HYPOTHESIZE = "hypothesize"
    BUILD = "build"
    PROVE = "prove"
    REFUTE = "refute"
    SCORE = "score"
    REPORT = "report"


class StateTransition(BaseModel):
    alert_id: UUID
    from_state: AlertState
    to_state: AlertState
    actor: str
    details: dict[str, Any] | None = None


class OrchestrationRequest(BaseModel):
    alert_id: UUID
    action: AgentAction
    budget: int | None = None


class OrchestrationResponse(BaseModel):
    alert_id: UUID
    previous_state: AlertState
    current_state: AlertState
    success: bool
    message: str
    evidence_ids: list[UUID] = []


# =============================================================================
# Analytics
# =============================================================================

class AnalyticsSummary(BaseModel):
    total_alerts: int
    proven_count: int
    refuted_count: int
    unknown_count: int
    false_positive_reduction_rate: float
    mean_time_to_verdict_seconds: float
    average_proof_cost: float
    total_tokens: int
    total_compute_seconds: float
    verdict_distribution: dict[str, int]
    severity_distribution: dict[str, int]
    cwe_distribution: dict[str, int]


class CalibrationMetrics(BaseModel):
    expected_calibration_error: float
    brier_score: float
    reliability_diagram_data: list[dict[str, Any]]


# =============================================================================
# Error
# =============================================================================

class ErrorResponse(BaseModel):
    error: str
    detail: str | None = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)