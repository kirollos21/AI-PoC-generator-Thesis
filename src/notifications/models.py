"""
Notification system data models.
"""

from enum import Enum
from typing import Optional, Any
from pydantic import BaseModel, Field


class NotificationChannel(str, Enum):
    """Notification delivery channels."""
    EMAIL = "email"
    SLACK = "slack"
    TEAMS = "teams"
    WEBHOOK = "webhook"


class NotificationEvent(str, Enum):
    """Types of notification events."""
    WORKFLOW_STARTED = "workflow_started"
    WORKFLOW_COMPLETED = "workflow_completed"
    WORKFLOW_FAILED = "workflow_failed"
    HIGH_SEVERITY_CVE = "high_severity_cve"
    VALIDATION_FAILED = "validation_failed"
    SYSTEM_ALERT = "system_alert"
    DAILY_SUMMARY = "daily_summary"
    WEEKLY_SUMMARY = "weekly_summary"


class NotificationPriority(str, Enum):
    """Notification priority levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class NotificationRule(BaseModel):
    """
    Rule for determining when to send notifications.
    """
    event: NotificationEvent
    channels: list[NotificationChannel]
    enabled: bool = True
    priority: NotificationPriority = NotificationPriority.MEDIUM
    conditions: Optional[dict[str, Any]] = None  # Additional conditions


class NotificationContext(BaseModel):
    """
    Context data for notifications.
    """
    cve_id: Optional[str] = None
    workflow_id: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    vulnerability_type: Optional[str] = None
    report_url: Optional[str] = None
    error_message: Optional[str] = None
    duration: Optional[float] = None
    success_rate: Optional[float] = None
    additional_data: Optional[dict[str, Any]] = None


class EmailNotification(BaseModel):
    """Email notification configuration."""
    to: list[str]
    subject: str
    body: str
    html: Optional[str] = None
    attachments: Optional[list[str]] = None


class SlackNotification(BaseModel):
    """Slack notification configuration."""
    webhook_url: str
    text: str
    blocks: Optional[list[dict]] = None
    channel: Optional[str] = None


class TeamsNotification(BaseModel):
    """Microsoft Teams notification configuration."""
    webhook_url: str
    title: str
    text: str
    theme_color: Optional[str] = None
    sections: Optional[list[dict]] = None


class WebhookNotification(BaseModel):
    """Generic webhook notification."""
    url: str
    method: str = "POST"
    headers: Optional[dict[str, str]] = None
    payload: dict[str, Any]
