"""
Data models for learning system.

Defines structures for feedback, patterns, and learning data.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class FailureReason(str, Enum):
    """Common failure reasons for exploit validation."""

    TIMEOUT = "timeout"
    SYNTAX_ERROR = "syntax_error"
    CONNECTION_REFUSED = "connection_refused"
    AUTHENTICATION_FAILED = "authentication_failed"
    WRONG_TARGET = "wrong_target"
    PAYLOAD_BLOCKED = "payload_blocked"
    EXPLOIT_LOGIC_ERROR = "exploit_logic_error"
    ENVIRONMENT_ERROR = "environment_error"
    UNKNOWN = "unknown"


class RefinementType(str, Enum):
    """Types of refinements for failed exploits."""

    INCREASE_TIMEOUT = "increase_timeout"
    FIX_SYNTAX = "fix_syntax"
    UPDATE_TARGET_URL = "update_target_url"
    ADJUST_PAYLOAD = "adjust_payload"
    ADD_AUTHENTICATION = "add_authentication"
    CHANGE_STRATEGY = "change_strategy"
    IMPROVE_ERROR_HANDLING = "improve_error_handling"


@dataclass
class FeedbackData:
    """
    Feedback data from exploit validation.

    Contains information about validation results and suggested improvements.
    """

    cve_id: str
    exploit_id: str
    success: bool
    attempt_number: int
    timestamp: datetime = field(default_factory=datetime.utcnow)

    # Failure analysis
    failure_reasons: list[FailureReason] = field(default_factory=list)
    error_messages: list[str] = field(default_factory=list)

    # Suggestions for improvement
    suggestions: list[str] = field(default_factory=list)
    refinements: list["RefinementSuggestion"] = field(default_factory=list)

    # Validation details
    execution_time: Optional[float] = None
    exit_code: Optional[int] = None
    stdout: Optional[str] = None
    stderr: Optional[str] = None

    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "cve_id": self.cve_id,
            "exploit_id": self.exploit_id,
            "success": self.success,
            "attempt_number": self.attempt_number,
            "timestamp": self.timestamp.isoformat(),
            "failure_reasons": [r.value for r in self.failure_reasons],
            "error_messages": self.error_messages,
            "suggestions": self.suggestions,
            "refinements": [r.to_dict() for r in self.refinements],
            "execution_time": self.execution_time,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeedbackData":
        """Create from dictionary."""
        return cls(
            cve_id=data["cve_id"],
            exploit_id=data["exploit_id"],
            success=data["success"],
            attempt_number=data["attempt_number"],
            timestamp=datetime.fromisoformat(data["timestamp"]),
            failure_reasons=[
                FailureReason(r) for r in data.get("failure_reasons", [])
            ],
            error_messages=data.get("error_messages", []),
            suggestions=data.get("suggestions", []),
            refinements=[
                RefinementSuggestion.from_dict(r)
                for r in data.get("refinements", [])
            ],
            execution_time=data.get("execution_time"),
            exit_code=data.get("exit_code"),
            stdout=data.get("stdout"),
            stderr=data.get("stderr"),
            metadata=data.get("metadata", {}),
        )


@dataclass
class RefinementSuggestion:
    """
    Suggestion for refining a failed exploit.

    Contains specific recommendations for improving exploit code.
    """

    refinement_type: RefinementType
    description: str
    priority: int = 5  # 1-10, higher is more important
    code_changes: Optional[str] = None
    parameters: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "refinement_type": self.refinement_type.value,
            "description": self.description,
            "priority": self.priority,
            "code_changes": self.code_changes,
            "parameters": self.parameters,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RefinementSuggestion":
        """Create from dictionary."""
        return cls(
            refinement_type=RefinementType(data["refinement_type"]),
            description=data["description"],
            priority=data.get("priority", 5),
            code_changes=data.get("code_changes"),
            parameters=data.get("parameters", {}),
        )


@dataclass
class ExploitPattern:
    """
    Pattern extracted from successful exploits.

    Used for pattern matching and reuse in similar vulnerabilities.
    """

    pattern_id: str
    vulnerability_type: str
    cwe_id: Optional[str] = None
    attack_vector: str = ""

    # Pattern details
    exploit_template: str = ""
    success_rate: float = 0.0
    usage_count: int = 0

    # Configuration
    parameters: dict[str, Any] = field(default_factory=dict)
    environment_requirements: list[str] = field(default_factory=list)

    # Metadata
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "pattern_id": self.pattern_id,
            "vulnerability_type": self.vulnerability_type,
            "cwe_id": self.cwe_id,
            "attack_vector": self.attack_vector,
            "exploit_template": self.exploit_template,
            "success_rate": self.success_rate,
            "usage_count": self.usage_count,
            "parameters": self.parameters,
            "environment_requirements": self.environment_requirements,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExploitPattern":
        """Create from dictionary."""
        return cls(
            pattern_id=data["pattern_id"],
            vulnerability_type=data["vulnerability_type"],
            cwe_id=data.get("cwe_id"),
            attack_vector=data.get("attack_vector", ""),
            exploit_template=data.get("exploit_template", ""),
            success_rate=data.get("success_rate", 0.0),
            usage_count=data.get("usage_count", 0),
            parameters=data.get("parameters", {}),
            environment_requirements=data.get("environment_requirements", []),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
        )


@dataclass
class LearningMetrics:
    """
    Metrics for learning system performance.

    Tracks how well the learning system is improving exploit generation.
    """

    total_exploits: int = 0
    successful_exploits: int = 0
    failed_exploits: int = 0

    # Pattern metrics
    patterns_created: int = 0
    patterns_reused: int = 0
    pattern_success_rate: float = 0.0

    # Improvement metrics
    avg_attempts_per_exploit: float = 0.0
    success_rate_improvement: float = 0.0  # Compared to baseline

    # Time metrics
    avg_time_per_exploit: float = 0.0
    time_saved_by_patterns: float = 0.0

    # Metadata
    period_start: datetime = field(default_factory=datetime.utcnow)
    period_end: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "total_exploits": self.total_exploits,
            "successful_exploits": self.successful_exploits,
            "failed_exploits": self.failed_exploits,
            "patterns_created": self.patterns_created,
            "patterns_reused": self.patterns_reused,
            "pattern_success_rate": self.pattern_success_rate,
            "avg_attempts_per_exploit": self.avg_attempts_per_exploit,
            "success_rate_improvement": self.success_rate_improvement,
            "avg_time_per_exploit": self.avg_time_per_exploit,
            "time_saved_by_patterns": self.time_saved_by_patterns,
            "period_start": self.period_start.isoformat(),
            "period_end": self.period_end.isoformat(),
        }

    @property
    def overall_success_rate(self) -> float:
        """Calculate overall success rate."""
        if self.total_exploits == 0:
            return 0.0
        return self.successful_exploits / self.total_exploits
