"""
Notification system for POC Generator.

Supports multiple notification channels: email, Slack, Teams, webhooks.
"""

from .notification_service import NotificationService, get_notification_service
from .models import NotificationEvent, NotificationChannel, NotificationRule

__all__ = [
    "NotificationService",
    "get_notification_service",
    "NotificationEvent",
    "NotificationChannel",
    "NotificationRule",
]
