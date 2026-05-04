"""
Workflow state management for exploit generation.

Defines workflow states, transitions, and state machine logic.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import structlog

logger = structlog.get_logger()


class WorkflowState(str, Enum):
    """Workflow state enumeration."""

    # Initial states
    IDLE = "idle"
    INITIALIZING = "initializing"

    # Data ingestion
    SCRAPING = "scraping"
    SCRAPING_FAILED = "scraping_failed"

    # Analysis
    ANALYZING = "analyzing"
    ANALYZING_FAILED = "analyzing_failed"

    # Environment provisioning (LLM-driven, per-CVE)
    PROVISIONING_ENV = "provisioning_env"
    PROVISIONING_ENV_FAILED = "provisioning_env_failed"

    # Generation
    GENERATING = "generating"
    GENERATING_FAILED = "generating_failed"

    # Validation
    VALIDATING = "validating"
    VALIDATING_FAILED = "validating_failed"

    # Reporting
    REPORTING = "reporting"
    REPORTING_FAILED = "reporting_failed"

    # Terminal states
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class WorkflowTransition(str, Enum):
    """Valid workflow transitions."""

    START = "start"
    SCRAPE_SUCCESS = "scrape_success"
    SCRAPE_FAILURE = "scrape_failure"
    ANALYZE_SUCCESS = "analyze_success"
    ANALYZE_FAILURE = "analyze_failure"
    PROVISION_ENV_SUCCESS = "provision_env_success"
    PROVISION_ENV_FAILURE = "provision_env_failure"
    GENERATE_SUCCESS = "generate_success"
    GENERATE_FAILURE = "generate_failure"
    VALIDATE_SUCCESS = "validate_success"
    VALIDATE_FAILURE = "validate_failure"
    REPORT_SUCCESS = "report_success"
    REPORT_FAILURE = "report_failure"
    RETRY = "retry"
    CANCEL = "cancel"


# State transition rules
VALID_TRANSITIONS: dict[WorkflowState, list[tuple[WorkflowTransition, WorkflowState]]] = {
    WorkflowState.IDLE: [
        (WorkflowTransition.START, WorkflowState.INITIALIZING),
    ],
    WorkflowState.INITIALIZING: [
        (WorkflowTransition.START, WorkflowState.SCRAPING),
    ],
    WorkflowState.SCRAPING: [
        (WorkflowTransition.SCRAPE_SUCCESS, WorkflowState.ANALYZING),
        (WorkflowTransition.SCRAPE_FAILURE, WorkflowState.SCRAPING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.CANCELLED),
    ],
    WorkflowState.SCRAPING_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.SCRAPING),
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
    WorkflowState.ANALYZING: [
        (WorkflowTransition.ANALYZE_SUCCESS, WorkflowState.PROVISIONING_ENV),
        (WorkflowTransition.ANALYZE_FAILURE, WorkflowState.ANALYZING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.CANCELLED),
    ],
    WorkflowState.ANALYZING_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.ANALYZING),
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
    WorkflowState.PROVISIONING_ENV: [
        (WorkflowTransition.PROVISION_ENV_SUCCESS, WorkflowState.GENERATING),
        # Honest path: if environment can't be built, skip generation and go
        # straight to reporting so the user learns *why* we stopped.
        (WorkflowTransition.PROVISION_ENV_FAILURE, WorkflowState.PROVISIONING_ENV_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.CANCELLED),
    ],
    WorkflowState.PROVISIONING_ENV_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.PROVISIONING_ENV),
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
    WorkflowState.GENERATING: [
        (WorkflowTransition.GENERATE_SUCCESS, WorkflowState.VALIDATING),
        (WorkflowTransition.GENERATE_FAILURE, WorkflowState.GENERATING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.CANCELLED),
    ],
    WorkflowState.GENERATING_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.GENERATING),
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
    WorkflowState.VALIDATING: [
        (WorkflowTransition.VALIDATE_SUCCESS, WorkflowState.REPORTING),
        (WorkflowTransition.VALIDATE_FAILURE, WorkflowState.VALIDATING_FAILED),
        (WorkflowTransition.CANCEL, WorkflowState.CANCELLED),
    ],
    WorkflowState.VALIDATING_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.GENERATING),  # Go back to generation
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),  # Allow reporting even after validation failure
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),  # Allow reporting even after validation failure
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
    WorkflowState.REPORTING: [
        (WorkflowTransition.REPORT_SUCCESS, WorkflowState.COMPLETED),
        (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),
    ],
    WorkflowState.REPORTING_FAILED: [
        (WorkflowTransition.RETRY, WorkflowState.REPORTING),
        (WorkflowTransition.CANCEL, WorkflowState.FAILED),
    ],
}


@dataclass
class WorkflowContext:
    """Context for a workflow execution."""

    workflow_id: str
    cve_id: str
    state: WorkflowState = WorkflowState.IDLE
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None

    # Task results
    scraping_result: Optional[dict[str, Any]] = None
    analysis_result: Optional[dict[str, Any]] = None
    environment_result: Optional[dict[str, Any]] = None
    generation_result: Optional[dict[str, Any]] = None
    validation_result: Optional[dict[str, Any]] = None
    report_result: Optional[dict[str, Any]] = None

    # Error tracking
    errors: list[dict[str, Any]] = field(default_factory=list)
    retry_counts: dict[str, int] = field(default_factory=dict)

    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "workflow_id": self.workflow_id,
            "cve_id": self.cve_id,
            "state": self.state.value,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "scraping_result": self.scraping_result,
            "analysis_result": self.analysis_result,
            "environment_result": self.environment_result,
            "generation_result": self.generation_result,
            "validation_result": self.validation_result,
            "report_result": self.report_result,
            "errors": self.errors,
            "retry_counts": self.retry_counts,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkflowContext":
        """Create from dictionary."""
        return cls(
            workflow_id=data["workflow_id"],
            cve_id=data["cve_id"],
            state=WorkflowState(data["state"]),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
            completed_at=datetime.fromisoformat(data["completed_at"]) if data.get("completed_at") else None,
            scraping_result=data.get("scraping_result"),
            analysis_result=data.get("analysis_result"),
            environment_result=data.get("environment_result"),
            generation_result=data.get("generation_result"),
            validation_result=data.get("validation_result"),
            report_result=data.get("report_result"),
            errors=data.get("errors", []),
            retry_counts=data.get("retry_counts", {}),
            metadata=data.get("metadata", {}),
        )


class WorkflowStateMachine:
    """
    Workflow state machine.

    Manages workflow state transitions and validation.
    """

    def __init__(self, context: WorkflowContext):
        """Initialize state machine with context."""
        self.context = context
        self.logger = logger.bind(
            workflow_id=context.workflow_id,
            cve_id=context.cve_id,
        )

    def transition(
        self,
        transition: WorkflowTransition,
        result: Optional[dict[str, Any]] = None,
        error: Optional[dict[str, Any]] = None,
    ) -> bool:
        """
        Transition to a new state.

        Args:
            transition: Transition to perform
            result: Optional result data
            error: Optional error data

        Returns:
            True if transition was successful
        """
        current_state = self.context.state

        # Check if transition is valid
        valid_transitions = VALID_TRANSITIONS.get(current_state, [])
        next_state = None

        for valid_transition, target_state in valid_transitions:
            if valid_transition == transition:
                next_state = target_state
                break

        if next_state is None:
            self.logger.warning(
                "invalid_transition",
                current_state=current_state.value,
                transition=transition.value,
            )
            return False

        # Update state
        old_state = self.context.state
        self.context.state = next_state
        self.context.updated_at = datetime.now(timezone.utc)

        # Store result based on transition
        if result:
            self._store_result(transition, result)

        # Store error if provided
        if error:
            self.context.errors.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "state": old_state.value,
                "transition": transition.value,
                "error": error,
            })

        # Mark as completed if terminal state
        if next_state in [WorkflowState.COMPLETED, WorkflowState.FAILED, WorkflowState.CANCELLED]:
            self.context.completed_at = datetime.now(timezone.utc)

        self.logger.info(
            "state_transition",
            old_state=old_state.value,
            new_state=next_state.value,
            transition=transition.value,
        )

        return True

    def _store_result(self, transition: WorkflowTransition, result: dict[str, Any]) -> None:
        """Store result based on transition type."""
        if transition == WorkflowTransition.SCRAPE_SUCCESS:
            self.context.scraping_result = result
        elif transition == WorkflowTransition.ANALYZE_SUCCESS:
            self.context.analysis_result = result
        elif transition == WorkflowTransition.PROVISION_ENV_SUCCESS:
            self.context.environment_result = result
        elif transition == WorkflowTransition.GENERATE_SUCCESS:
            self.context.generation_result = result
        elif transition in (WorkflowTransition.VALIDATE_SUCCESS, WorkflowTransition.VALIDATE_FAILURE):
            # Store validation result for both success and failure so the report
            # always has evidence to show, even when the exploit didn't confirm.
            self.context.validation_result = result
        elif transition == WorkflowTransition.REPORT_SUCCESS:
            self.context.report_result = result

    def can_retry(self, max_retries: int = 3) -> bool:
        """Check if workflow can be retried."""
        state_key = self.context.state.value
        retry_count = self.context.retry_counts.get(state_key, 0)
        return retry_count < max_retries

    def increment_retry(self) -> None:
        """Increment retry counter for current state."""
        state_key = self.context.state.value
        self.context.retry_counts[state_key] = self.context.retry_counts.get(state_key, 0) + 1

    def get_progress(self) -> dict[str, Any]:
        """Get workflow progress information."""
        state_order = [
            WorkflowState.SCRAPING,
            WorkflowState.ANALYZING,
            WorkflowState.PROVISIONING_ENV,
            WorkflowState.GENERATING,
            WorkflowState.VALIDATING,
            WorkflowState.REPORTING,
        ]

        completed_steps = []
        for state in state_order:
            result_key = f"{state.value.replace('ing', '')}_result"
            if getattr(self.context, result_key, None):
                completed_steps.append(state.value)

        total_steps = len(state_order)
        completed = len(completed_steps)

        result = {
            "workflow_id": self.context.workflow_id,
            "cve_id": self.context.cve_id,
            "current_state": self.context.state.value,
            "progress_percentage": (completed / total_steps) * 100,
            "completed_steps": completed_steps,
            "total_steps": total_steps,
            "errors": len(self.context.errors),
            "elapsed_time": (self.context.updated_at - self.context.created_at).total_seconds(),
        }
        if self.context.metadata:
            result["metadata"] = self.context.metadata
        return result

    def is_terminal(self) -> bool:
        """Check if workflow is in a terminal state."""
        return self.context.state in [
            WorkflowState.COMPLETED,
            WorkflowState.FAILED,
            WorkflowState.CANCELLED,
        ]

    def is_failed(self) -> bool:
        """Check if workflow is in a failed state."""
        return self.context.state.value.endswith("_failed") or self.context.state == WorkflowState.FAILED
