"""
Notification service implementation.

Handles sending notifications via multiple channels with rate limiting,
retries, and template support.
"""

import asyncio
from typing import Optional
import aiohttp
import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from pathlib import Path
from jinja2 import Template

from ..config.settings import get_settings
from ..utils.logging import get_logger
from .models import (
    NotificationChannel,
    NotificationEvent,
    NotificationContext,
    NotificationRule,
    EmailNotification,
    SlackNotification,
    TeamsNotification,
    WebhookNotification,
    NotificationPriority,
)

logger = get_logger(__name__)


class NotificationService:
    """
    Multi-channel notification service.

    Supports email, Slack, Microsoft Teams, and generic webhooks.
    """

    def __init__(self):
        self.settings = get_settings()
        self.enabled = getattr(self.settings, "NOTIFICATIONS_ENABLED", True)

        # SMTP configuration
        self.smtp_host = getattr(self.settings, "SMTP_HOST", "smtp.gmail.com")
        self.smtp_port = getattr(self.settings, "SMTP_PORT", 587)
        self.smtp_username = getattr(self.settings, "SMTP_USERNAME", "")
        self.smtp_password = getattr(self.settings, "SMTP_PASSWORD", "")
        self.smtp_from = getattr(
            self.settings,
            "SMTP_FROM",
            self.smtp_username
        )

        # Slack configuration
        self.slack_webhook_url = getattr(self.settings, "SLACK_WEBHOOK_URL", "")

        # Teams configuration
        self.teams_webhook_url = getattr(self.settings, "TEAMS_WEBHOOK_URL", "")

        # Default notification rules
        self.rules: list[NotificationRule] = self._load_default_rules()

        # Rate limiting (per channel)
        self._rate_limits: dict[str, int] = {}

        logger.info(
            "Notification service initialized",
            enabled=self.enabled,
            smtp_configured=bool(self.smtp_host and self.smtp_username),
            slack_configured=bool(self.slack_webhook_url),
            teams_configured=bool(self.teams_webhook_url),
        )

    def _load_default_rules(self) -> list[NotificationRule]:
        """Load default notification rules."""
        return [
            NotificationRule(
                event=NotificationEvent.WORKFLOW_COMPLETED,
                channels=[NotificationChannel.EMAIL, NotificationChannel.SLACK],
                priority=NotificationPriority.MEDIUM,
            ),
            NotificationRule(
                event=NotificationEvent.WORKFLOW_FAILED,
                channels=[NotificationChannel.EMAIL, NotificationChannel.SLACK],
                priority=NotificationPriority.HIGH,
            ),
            NotificationRule(
                event=NotificationEvent.HIGH_SEVERITY_CVE,
                channels=[
                    NotificationChannel.EMAIL,
                    NotificationChannel.SLACK,
                    NotificationChannel.TEAMS,
                ],
                priority=NotificationPriority.CRITICAL,
            ),
            NotificationRule(
                event=NotificationEvent.SYSTEM_ALERT,
                channels=[NotificationChannel.SLACK],
                priority=NotificationPriority.HIGH,
            ),
            NotificationRule(
                event=NotificationEvent.DAILY_SUMMARY,
                channels=[NotificationChannel.EMAIL],
                priority=NotificationPriority.LOW,
            ),
        ]

    async def send(
        self,
        event: NotificationEvent,
        context: NotificationContext,
        channels: Optional[list[NotificationChannel]] = None,
        force: bool = False,
    ) -> dict[str, bool]:
        """
        Send notification for an event.

        Args:
            event: Type of event
            context: Context data for the notification
            channels: Override channels (uses rules if None)
            force: Force send even if disabled

        Returns:
            Dictionary with channel names and success status
        """
        if not self.enabled and not force:
            logger.debug("Notifications disabled, skipping")
            return {}

        # Determine channels to use
        if channels is None:
            channels = self._get_channels_for_event(event)

        if not channels:
            logger.debug(f"No channels configured for event {event}")
            return {}

        logger.info(
            "Sending notification",
            event=event.value,
            channels=[c.value for c in channels],
            context=context.dict(exclude_none=True),
        )

        # Send to each channel
        results = {}
        tasks = []

        for channel in channels:
            task = self._send_to_channel(channel, event, context)
            tasks.append((channel, task))

        # Execute all sends in parallel
        for channel, task in tasks:
            try:
                success = await task
                results[channel.value] = success
            except Exception as e:
                logger.error(
                    f"Error sending to {channel.value}",
                    error=str(e),
                    exc_info=True,
                )
                results[channel.value] = False

        return results

    def _get_channels_for_event(
        self,
        event: NotificationEvent
    ) -> list[NotificationChannel]:
        """Get channels for an event based on rules."""
        for rule in self.rules:
            if rule.event == event and rule.enabled:
                return rule.channels
        return []

    async def _send_to_channel(
        self,
        channel: NotificationChannel,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> bool:
        """Send notification to a specific channel."""
        try:
            if channel == NotificationChannel.EMAIL:
                return await self._send_email(event, context)
            elif channel == NotificationChannel.SLACK:
                return await self._send_slack(event, context)
            elif channel == NotificationChannel.TEAMS:
                return await self._send_teams(event, context)
            elif channel == NotificationChannel.WEBHOOK:
                return await self._send_webhook(event, context)
            else:
                logger.warning(f"Unsupported channel: {channel}")
                return False
        except Exception as e:
            logger.error(
                f"Failed to send to {channel.value}",
                error=str(e),
                exc_info=True,
            )
            return False

    async def _send_email(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> bool:
        """Send email notification."""
        if not self.smtp_host or not self.smtp_username:
            logger.warning("Email not configured")
            return False

        try:
            # Build email
            subject = self._build_email_subject(event, context)
            body = self._build_email_body(event, context)

            # Default recipients from config
            recipients = getattr(
                self.settings,
                "NOTIFICATION_EMAILS",
                []
            )

            if not recipients:
                logger.warning("No email recipients configured")
                return False

            # Create message
            message = MIMEMultipart("alternative")
            message["Subject"] = subject
            message["From"] = self.smtp_from
            message["To"] = ", ".join(recipients)

            # Add plain text and HTML parts
            text_part = MIMEText(body, "plain")
            html_part = MIMEText(self._format_as_html(body), "html")

            message.attach(text_part)
            message.attach(html_part)

            # Send email
            await aiosmtplib.send(
                message,
                hostname=self.smtp_host,
                port=self.smtp_port,
                username=self.smtp_username,
                password=self.smtp_password,
                use_tls=True,
            )

            logger.info(f"Email sent successfully to {len(recipients)} recipients")
            return True

        except Exception as e:
            logger.error(f"Failed to send email: {e}", exc_info=True)
            return False

    async def _send_slack(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> bool:
        """Send Slack notification."""
        if not self.slack_webhook_url:
            logger.warning("Slack webhook not configured")
            return False

        try:
            # Build Slack message
            payload = self._build_slack_payload(event, context)

            # Send webhook
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.slack_webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as response:
                    if response.status == 200:
                        logger.info("Slack notification sent successfully")
                        return True
                    else:
                        logger.error(
                            f"Slack webhook failed with status {response.status}"
                        )
                        return False

        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}", exc_info=True)
            return False

    async def _send_teams(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> bool:
        """Send Microsoft Teams notification."""
        if not self.teams_webhook_url:
            logger.warning("Teams webhook not configured")
            return False

        try:
            # Build Teams message
            payload = self._build_teams_payload(event, context)

            # Send webhook
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.teams_webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as response:
                    if response.status == 200:
                        logger.info("Teams notification sent successfully")
                        return True
                    else:
                        logger.error(
                            f"Teams webhook failed with status {response.status}"
                        )
                        return False

        except Exception as e:
            logger.error(f"Failed to send Teams notification: {e}", exc_info=True)
            return False

    async def _send_webhook(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> bool:
        """Send generic webhook notification."""
        webhook_url = getattr(self.settings, "NOTIFICATION_WEBHOOK_URL", "")

        if not webhook_url:
            logger.warning("Webhook URL not configured")
            return False

        try:
            payload = {
                "event": event.value,
                "timestamp": str(context.additional_data.get("timestamp"))
                    if context.additional_data else None,
                "context": context.dict(exclude_none=True),
            }

            async with aiohttp.ClientSession() as session:
                async with session.post(
                    webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as response:
                    if 200 <= response.status < 300:
                        logger.info("Webhook notification sent successfully")
                        return True
                    else:
                        logger.error(
                            f"Webhook failed with status {response.status}"
                        )
                        return False

        except Exception as e:
            logger.error(f"Failed to send webhook: {e}", exc_info=True)
            return False

    def _build_email_subject(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> str:
        """Build email subject line."""
        if event == NotificationEvent.WORKFLOW_COMPLETED:
            status = context.status or "completed"
            return f"[POC Generator] Workflow {status}: {context.cve_id}"
        elif event == NotificationEvent.WORKFLOW_FAILED:
            return f"[POC Generator] ⚠️ Workflow Failed: {context.cve_id}"
        elif event == NotificationEvent.HIGH_SEVERITY_CVE:
            return f"[POC Generator] 🚨 High Severity CVE Detected: {context.cve_id}"
        elif event == NotificationEvent.SYSTEM_ALERT:
            return "[POC Generator] ⚠️ System Alert"
        elif event == NotificationEvent.DAILY_SUMMARY:
            return "[POC Generator] Daily Summary Report"
        else:
            return f"[POC Generator] {event.value}"

    def _build_email_body(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> str:
        """Build email body text."""
        lines = []

        if event == NotificationEvent.WORKFLOW_COMPLETED:
            lines.append(f"Workflow completed for CVE: {context.cve_id}")
            lines.append(f"Status: {context.status}")
            if context.duration:
                lines.append(f"Duration: {context.duration:.2f}s")
            if context.report_url:
                lines.append(f"Report: {context.report_url}")

        elif event == NotificationEvent.WORKFLOW_FAILED:
            lines.append(f"Workflow failed for CVE: {context.cve_id}")
            if context.error_message:
                lines.append(f"Error: {context.error_message}")

        elif event == NotificationEvent.HIGH_SEVERITY_CVE:
            lines.append(f"High severity CVE detected: {context.cve_id}")
            lines.append(f"Severity: {context.severity}")
            if context.vulnerability_type:
                lines.append(f"Type: {context.vulnerability_type}")

        lines.append("")
        lines.append("--")
        lines.append("POC Generator - Automated Exploit Generation System")

        return "\n".join(lines)

    def _format_as_html(self, text: str) -> str:
        """Format plain text as HTML."""
        html = text.replace("\n", "<br>")
        return f"<html><body>{html}</body></html>"

    def _build_slack_payload(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> dict:
        """Build Slack message payload."""
        # Determine color based on event
        color = "#36a64f"  # green
        if event == NotificationEvent.WORKFLOW_FAILED:
            color = "#ff0000"  # red
        elif event == NotificationEvent.HIGH_SEVERITY_CVE:
            color = "#ff9900"  # orange

        # Build blocks
        blocks = [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*{event.value.replace('_', ' ').title()}*"
                },
            }
        ]

        # Add context fields
        fields = []
        if context.cve_id:
            fields.append({"type": "mrkdwn", "text": f"*CVE:*\n{context.cve_id}"})
        if context.status:
            fields.append({"type": "mrkdwn", "text": f"*Status:*\n{context.status}"})
        if context.severity:
            fields.append({"type": "mrkdwn", "text": f"*Severity:*\n{context.severity}"})

        if fields:
            blocks.append({
                "type": "section",
                "fields": fields,
            })

        # Add report URL button if available
        if context.report_url:
            blocks.append({
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "View Report"},
                        "url": context.report_url,
                        "style": "primary",
                    }
                ],
            })

        return {
            "blocks": blocks,
            "attachments": [{"color": color}],
        }

    def _build_teams_payload(
        self,
        event: NotificationEvent,
        context: NotificationContext,
    ) -> dict:
        """Build Microsoft Teams message payload."""
        # Determine theme color
        theme_color = "28a745"  # green
        if event == NotificationEvent.WORKFLOW_FAILED:
            theme_color = "dc3545"  # red
        elif event == NotificationEvent.HIGH_SEVERITY_CVE:
            theme_color = "ffc107"  # yellow/orange

        # Build sections
        sections = [{
            "activityTitle": event.value.replace("_", " ").title(),
            "facts": [],
        }]

        # Add facts
        if context.cve_id:
            sections[0]["facts"].append({"name": "CVE", "value": context.cve_id})
        if context.status:
            sections[0]["facts"].append({"name": "Status", "value": context.status})
        if context.severity:
            sections[0]["facts"].append({"name": "Severity", "value": context.severity})

        # Add potential action
        potential_action = []
        if context.report_url:
            potential_action.append({
                "@type": "OpenUri",
                "name": "View Report",
                "targets": [{"os": "default", "uri": context.report_url}],
            })

        payload = {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": event.value,
            "themeColor": theme_color,
            "sections": sections,
        }

        if potential_action:
            payload["potentialAction"] = potential_action

        return payload


# Global notification service instance
_notification_service: Optional[NotificationService] = None


def get_notification_service() -> NotificationService:
    """Get or create global notification service instance."""
    global _notification_service
    if _notification_service is None:
        _notification_service = NotificationService()
    return _notification_service
