"""
API request and response models.

Pydantic models for API validation and documentation.
"""

from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field, ConfigDict


# ============================================================================
# Workflow Models
# ============================================================================

class WorkflowSubmitRequest(BaseModel):
    """Request to submit a new workflow."""

    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$", description="CVE identifier")
    priority: str = Field(
        default="normal",
        pattern="^(critical|high|normal|low|background)$",
        description="Workflow priority"
    )
    options: Optional[dict[str, Any]] = Field(
        default=None,
        description="Additional workflow options"
    )

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "cve_id": "CVE-2023-0001",
                "priority": "high",
                "options": {"max_attempts": 3, "timeout": 300}
            }
        }
    )


class WorkflowBatchRequest(BaseModel):
    """Request to submit multiple workflows."""

    cve_ids: list[str] = Field(..., min_length=1, max_length=100)
    priority: str = Field(default="normal", pattern="^(critical|high|normal|low|background)$")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "cve_ids": ["CVE-2023-0001", "CVE-2023-0002"],
                "priority": "normal"
            }
        }
    )


class WorkflowResponse(BaseModel):
    """Workflow information response."""

    workflow_id: str
    cve_id: str
    status: str
    priority: str
    submitted_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    wait_time: Optional[float] = None
    execution_time: Optional[float] = None
    result: Optional[dict[str, Any]] = None
    error: Optional[str] = None


class WorkflowStatusResponse(BaseModel):
    """Workflow status response."""

    workflow_id: str
    status: str
    progress: Optional[int] = Field(None, ge=0, le=100, description="Progress percentage")
    current_phase: Optional[str] = None


class WorkflowListResponse(BaseModel):
    """List of workflows response."""

    workflows: list[WorkflowResponse]
    total: int
    page: int
    page_size: int


# ============================================================================
# CVE Models
# ============================================================================

class CVEResponse(BaseModel):
    """CVE information response."""

    cve_id: str
    description: str
    vulnerability_type: str
    cvss_score: float
    severity: str
    published_date: Optional[datetime] = None
    cwe_id: Optional[str] = None
    references: list[str] = Field(default_factory=list)


class CVEListResponse(BaseModel):
    """List of CVEs response."""

    cves: list[CVEResponse]
    total: int
    page: int
    page_size: int


class CVEScrapeRequest(BaseModel):
    """Request to scrape CVE data."""

    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    include_github: bool = Field(default=True)
    include_references: bool = Field(default=True)


# ============================================================================
# Metrics Models
# ============================================================================

class MetricsCurrentResponse(BaseModel):
    """Current session metrics response."""

    active_workflows: int
    total_workflows: int
    successful_workflows: int
    failed_workflows: int
    success_rate: float


class MetricsDailyResponse(BaseModel):
    """Daily metrics response."""

    date: str
    total_workflows: int
    successful_workflows: int
    failed_workflows: int
    success_rate: float
    avg_time: float
    total_cost: float
    avg_cost: float
    cache_hit_rate: float


class MetricsPeriodRequest(BaseModel):
    """Request for period metrics."""

    start_date: datetime
    end_date: datetime


class MetricsPeriodResponse(BaseModel):
    """Period metrics response."""

    start_date: str
    end_date: str
    total_workflows: int
    successful_workflows: int
    failed_workflows: int
    success_rate: float
    total_time: float
    avg_time: float
    total_cost: float
    cache_hit_rate: float
    daily_breakdown: list[MetricsDailyResponse]


class CostBreakdownResponse(BaseModel):
    """Cost breakdown response."""

    date: str
    total_cost: float
    total_tokens: int
    avg_cost_per_workflow: float
    total_workflows: int


# ============================================================================
# Pattern Models
# ============================================================================

class PatternResponse(BaseModel):
    """Exploit pattern response."""

    pattern_id: str
    vulnerability_type: str
    cwe_id: Optional[str] = None
    attack_vector: str
    success_rate: float
    usage_count: int
    created_at: datetime
    updated_at: datetime


class PatternListResponse(BaseModel):
    """List of patterns response."""

    patterns: list[PatternResponse]
    total: int


class PatternCreateRequest(BaseModel):
    """Request to create pattern."""

    vulnerability_type: str
    cwe_id: Optional[str] = None
    exploit_code: str
    metadata: Optional[dict[str, Any]] = None


class PatternStatsResponse(BaseModel):
    """Pattern statistics response."""

    total_patterns: int
    avg_success_rate: float
    total_usage: int
    patterns_by_type: dict[str, Any]


# ============================================================================
# Cache Models
# ============================================================================

class CacheStatsResponse(BaseModel):
    """Cache statistics response."""

    cache_size: int
    max_pool_size: int
    cache_hit_rate: float
    available_environments: int
    in_use_environments: int
    cache_hits: int
    cache_misses: int
    environments_created: int
    environments_reused: int
    environments_evicted: int


class CacheWarmupRequest(BaseModel):
    """Request to warm up cache."""

    template_configs: list[tuple[str, int]] = Field(
        ...,
        description="List of (template_name, count) tuples"
    )

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "template_configs": [["sqli", 2], ["xss", 1]]
            }
        }
    )


class EnvironmentResponse(BaseModel):
    """Environment information response."""

    environment_id: str
    template_name: str
    age: float
    idle_time: float
    usage_count: int
    is_available: bool
    created_at: datetime
    last_used: datetime


# ============================================================================
# Error Models
# ============================================================================

class ErrorResponse(BaseModel):
    """Error response."""

    error: str
    message: str
    details: Optional[dict[str, Any]] = None


# ============================================================================
# Health Models
# ============================================================================

class HealthResponse(BaseModel):
    """Health check response."""

    status: str
    version: str
    timestamp: datetime
    components: dict[str, str] = Field(
        description="Status of system components"
    )
