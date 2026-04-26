"""
Communication protocol definitions.

Defines message formats, types, and validation for agent communication.
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


def _serialize_for_json(obj: Any) -> Any:
    """Recursively serialize objects for JSON."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, dict):
        return {k: _serialize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_serialize_for_json(item) for item in obj]
    elif isinstance(obj, Enum):
        return obj.value
    return obj


class MessageType(str, Enum):
    """Message type enumeration."""

    REQUEST = "request"
    RESPONSE = "response"
    EVENT = "event"
    COMMAND = "command"


class Priority(int, Enum):
    """Message priority levels."""

    CRITICAL = 1
    HIGH = 2
    NORMAL = 5
    LOW = 8
    BACKGROUND = 10


class ActionType(str, Enum):
    """Agent action types."""

    # Scraper actions
    SCRAPE_CVE = "scrape_cve"
    SCRAPE_GITHUB = "scrape_github"
    SCRAPE_REFERENCES = "scrape_references"

    # Analyzer actions
    ANALYZE_VULNERABILITY = "analyze_vulnerability"
    ANALYZE_SOURCE_CODE = "analyze_source_code"
    IDENTIFY_ATTACK_SURFACE = "identify_attack_surface"

    # Generator actions
    GENERATE_EXPLOIT = "generate_exploit"
    REFINE_EXPLOIT = "refine_exploit"

    # Validator actions
    VALIDATE_EXPLOIT = "validate_exploit"

    # Environment provisioning (LLM-driven, CVE-only)
    PROVISION_ENVIRONMENT = "provision_environment"
    TEARDOWN_ENVIRONMENT = "teardown_environment"

    # Reporting actions
    GENERATE_REPORT = "generate_report"

    # Orchestrator actions
    START_WORKFLOW = "start_workflow"
    PAUSE_WORKFLOW = "pause_workflow"
    RESUME_WORKFLOW = "resume_workflow"
    CANCEL_WORKFLOW = "cancel_workflow"

    # Agent management
    REGISTER_AGENT = "register_agent"
    UNREGISTER_AGENT = "unregister_agent"
    HEALTH_CHECK = "health_check"


class EventType(str, Enum):
    """System event types."""

    AGENT_STARTED = "agent_started"
    AGENT_STOPPED = "agent_stopped"
    AGENT_ERROR = "agent_error"
    AGENT_HEALTHY = "agent_healthy"
    AGENT_UNHEALTHY = "agent_unhealthy"

    WORKFLOW_STARTED = "workflow_started"
    WORKFLOW_COMPLETED = "workflow_completed"
    WORKFLOW_FAILED = "workflow_failed"

    TASK_STARTED = "task_started"
    TASK_COMPLETED = "task_completed"
    TASK_FAILED = "task_failed"


class MessageMetadata(BaseModel):
    """Message metadata."""

    priority: Priority = Field(default=Priority.NORMAL)
    ttl: int = Field(default=3600, description="Time to live in seconds")
    retry_count: int = Field(default=0)
    max_retries: int = Field(default=3)
    timeout: int = Field(default=300, description="Timeout in seconds")

    @field_validator("ttl", "timeout")
    @classmethod
    def validate_positive(cls, v: int) -> int:
        """Validate positive integers."""
        if v <= 0:
            raise ValueError("Value must be positive")
        return v


class Message(BaseModel):
    """Base message format for agent communication."""

    message_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    correlation_id: Optional[str] = Field(
        default=None, description="Links request/response pairs"
    )
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    sender: str = Field(..., description="Sender agent ID")
    recipient: str = Field(..., description="Recipient agent ID")
    message_type: MessageType = Field(...)
    action: Optional[ActionType] = Field(default=None)
    event_type: Optional[EventType] = Field(default=None)
    payload: dict[str, Any] = Field(default_factory=dict)
    metadata: MessageMetadata = Field(default_factory=MessageMetadata)
    error: Optional[dict[str, Any]] = Field(default=None)

    @model_validator(mode="after")
    def set_correlation_id(self) -> "Message":
        """Default correlation_id to message_id when not explicitly supplied."""
        if self.correlation_id is None:
            self.correlation_id = self.message_id
        return self

    def to_dict(self) -> dict[str, Any]:
        """Convert message to dictionary for serialization."""
        data = self.model_dump()
        data["timestamp"] = self.timestamp.isoformat()
        data["message_type"] = self.message_type.value
        if self.action:
            data["action"] = self.action.value
        if self.event_type:
            data["event_type"] = self.event_type.value
        data["metadata"]["priority"] = self.metadata.priority.value
        # Serialize payload and error fields recursively
        if data.get("payload"):
            data["payload"] = _serialize_for_json(data["payload"])
        if data.get("error"):
            data["error"] = _serialize_for_json(data["error"])
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Message":
        """Create message from dictionary."""
        if isinstance(data["timestamp"], str):
            data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        if "message_type" in data and isinstance(data["message_type"], str):
            data["message_type"] = MessageType(data["message_type"])
        if "action" in data and data["action"] and isinstance(data["action"], str):
            data["action"] = ActionType(data["action"])
        if "event_type" in data and data["event_type"] and isinstance(data["event_type"], str):
            data["event_type"] = EventType(data["event_type"])
        if "priority" in data.get("metadata", {}):
            data["metadata"]["priority"] = Priority(data["metadata"]["priority"])

        # Instantiate the correct subclass based on message_type
        if cls == Message:
            message_type = data.get("message_type")
            if message_type == MessageType.REQUEST:
                return RequestMessage(**data)
            elif message_type == MessageType.RESPONSE:
                return ResponseMessage(**data)
            elif message_type == MessageType.EVENT:
                return EventMessage(**data)

        return cls(**data)


class RequestMessage(Message):
    """Request message from one agent to another."""

    message_type: MessageType = Field(default=MessageType.REQUEST)
    action: ActionType = Field(...)

    def create_response(
        self,
        sender: str,
        payload: dict[str, Any],
        error: Optional[dict[str, Any]] = None,
    ) -> "ResponseMessage":
        """Create a response message for this request."""
        return ResponseMessage(
            correlation_id=self.message_id,
            sender=sender,
            recipient=self.sender,
            action=self.action,
            payload=payload,
            error=error,
        )


class ResponseMessage(Message):
    """Response message to a request."""

    message_type: MessageType = Field(default=MessageType.RESPONSE)
    action: ActionType = Field(...)


class EventMessage(Message):
    """Event message for system events."""

    message_type: MessageType = Field(default=MessageType.EVENT)
    event_type: EventType = Field(...)


class CommandMessage(Message):
    """Command message for orchestrator commands."""

    message_type: MessageType = Field(default=MessageType.COMMAND)
    action: ActionType = Field(...)


# Convenience functions
def create_request(
    sender: str,
    recipient: str,
    action: ActionType,
    payload: dict[str, Any],
    priority: Priority = Priority.NORMAL,
    correlation_id: Optional[str] = None,
) -> RequestMessage:
    """Create a request message."""
    return RequestMessage(
        sender=sender,
        recipient=recipient,
        action=action,
        payload=payload,
        correlation_id=correlation_id,
        metadata=MessageMetadata(priority=priority),
    )


def create_response(
    request: RequestMessage,
    sender: str,
    payload: dict[str, Any],
    error: Optional[dict[str, Any]] = None,
) -> ResponseMessage:
    """Create a response message for a request."""
    return request.create_response(sender, payload, error)


def create_event(
    sender: str,
    event_type: EventType,
    payload: dict[str, Any],
    priority: Priority = Priority.NORMAL,
) -> EventMessage:
    """Create an event message."""
    return EventMessage(
        sender=sender,
        recipient="orchestrator",
        event_type=event_type,
        payload=payload,
        metadata=MessageMetadata(priority=priority),
    )


def create_command(
    sender: str,
    recipient: str,
    action: ActionType,
    payload: dict[str, Any],
    priority: Priority = Priority.HIGH,
) -> CommandMessage:
    """Create a command message."""
    return CommandMessage(
        sender=sender,
        recipient=recipient,
        action=action,
        payload=payload,
        metadata=MessageMetadata(priority=priority),
    )
