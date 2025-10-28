"""
Unit tests for communication protocol.

Tests message formats, validation, and serialization.
"""

import pytest
from datetime import datetime

from src.communication.protocol import (
    ActionType,
    EventType,
    Message,
    MessageType,
    Priority,
    RequestMessage,
    ResponseMessage,
    EventMessage,
    CommandMessage,
    create_request,
    create_response,
    create_event,
    create_command,
)


class TestMessageTypes:
    """Test message type definitions."""

    def test_message_types(self):
        """Test message type enumeration."""
        assert MessageType.REQUEST == "request"
        assert MessageType.RESPONSE == "response"
        assert MessageType.EVENT == "event"
        assert MessageType.COMMAND == "command"

    def test_priority_levels(self):
        """Test priority enumeration."""
        assert Priority.CRITICAL < Priority.HIGH
        assert Priority.HIGH < Priority.NORMAL
        assert Priority.NORMAL < Priority.LOW

    def test_action_types(self):
        """Test action type enumeration."""
        assert ActionType.SCRAPE_CVE == "scrape_cve"
        assert ActionType.ANALYZE_VULNERABILITY == "analyze_vulnerability"
        assert ActionType.GENERATE_EXPLOIT == "generate_exploit"


class TestMessage:
    """Test base Message class."""

    def test_message_creation(self):
        """Test creating a message."""
        msg = Message(
            sender="agent1",
            recipient="agent2",
            message_type=MessageType.REQUEST,
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
        )

        assert msg.sender == "agent1"
        assert msg.recipient == "agent2"
        assert msg.message_type == MessageType.REQUEST
        assert msg.action == ActionType.SCRAPE_CVE
        assert msg.payload["cve_id"] == "CVE-2023-0001"
        assert msg.message_id is not None
        assert msg.correlation_id == msg.message_id  # Auto-set

    def test_message_with_correlation_id(self):
        """Test message with explicit correlation ID."""
        msg = Message(
            sender="agent1",
            recipient="agent2",
            message_type=MessageType.RESPONSE,
            correlation_id="test-correlation-id",
        )

        assert msg.correlation_id == "test-correlation-id"

    def test_message_serialization(self):
        """Test message to/from dict."""
        msg = Message(
            sender="agent1",
            recipient="agent2",
            message_type=MessageType.REQUEST,
            action=ActionType.SCRAPE_CVE,
            payload={"test": "data"},
        )

        # To dict
        data = msg.to_dict()
        assert data["sender"] == "agent1"
        assert data["message_type"] == "request"
        assert data["action"] == "scrape_cve"
        assert isinstance(data["timestamp"], str)

        # From dict
        restored = Message.from_dict(data)
        assert restored.sender == msg.sender
        assert restored.message_type == msg.message_type
        assert restored.action == msg.action


class TestRequestMessage:
    """Test RequestMessage class."""

    def test_request_creation(self):
        """Test creating a request message."""
        request = RequestMessage(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
        )

        assert request.message_type == MessageType.REQUEST
        assert request.action == ActionType.SCRAPE_CVE

    def test_create_response(self):
        """Test creating response from request."""
        request = RequestMessage(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
        )

        response = request.create_response(
            sender="agent2",
            payload={"data": "scraped"},
        )

        assert response.message_type == MessageType.RESPONSE
        assert response.correlation_id == request.message_id
        assert response.sender == "agent2"
        assert response.recipient == "agent1"
        assert response.action == ActionType.SCRAPE_CVE

    def test_create_error_response(self):
        """Test creating error response."""
        request = RequestMessage(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )

        response = request.create_response(
            sender="agent2",
            payload={},
            error={"message": "Scraping failed", "code": "SCRAPE_ERROR"},
        )

        assert response.error is not None
        assert response.error["message"] == "Scraping failed"


class TestEventMessage:
    """Test EventMessage class."""

    def test_event_creation(self):
        """Test creating an event message."""
        event = EventMessage(
            sender="agent1",
            recipient="orchestrator",
            event_type=EventType.AGENT_STARTED,
            payload={"agent_id": "agent1"},
        )

        assert event.message_type == MessageType.EVENT
        assert event.event_type == EventType.AGENT_STARTED


class TestCommandMessage:
    """Test CommandMessage class."""

    def test_command_creation(self):
        """Test creating a command message."""
        command = CommandMessage(
            sender="orchestrator",
            recipient="agent1",
            action=ActionType.START_WORKFLOW,
            payload={"cve_id": "CVE-2023-0001"},
        )

        assert command.message_type == MessageType.COMMAND
        assert command.action == ActionType.START_WORKFLOW


class TestConvenienceFunctions:
    """Test convenience functions for message creation."""

    def test_create_request(self):
        """Test create_request helper."""
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
            priority=Priority.HIGH,
        )

        assert isinstance(request, RequestMessage)
        assert request.metadata.priority == Priority.HIGH

    def test_create_response(self):
        """Test create_response helper."""
        request = RequestMessage(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )

        response = create_response(
            request=request,
            sender="agent2",
            payload={"data": "test"},
        )

        assert isinstance(response, ResponseMessage)
        assert response.correlation_id == request.message_id

    def test_create_event(self):
        """Test create_event helper."""
        event = create_event(
            sender="agent1",
            event_type=EventType.TASK_COMPLETED,
            payload={"task_id": "123"},
        )

        assert isinstance(event, EventMessage)
        assert event.event_type == EventType.TASK_COMPLETED

    def test_create_command(self):
        """Test create_command helper."""
        command = create_command(
            sender="orchestrator",
            recipient="agent1",
            action=ActionType.HEALTH_CHECK,
            payload={},
        )

        assert isinstance(command, CommandMessage)
        assert command.metadata.priority == Priority.HIGH  # Default for commands


class TestMessageMetadata:
    """Test message metadata."""

    def test_default_metadata(self):
        """Test default metadata values."""
        msg = Message(
            sender="agent1",
            recipient="agent2",
            message_type=MessageType.REQUEST,
        )

        assert msg.metadata.priority == Priority.NORMAL
        assert msg.metadata.ttl == 3600
        assert msg.metadata.retry_count == 0
        assert msg.metadata.max_retries == 3

    def test_custom_metadata(self):
        """Test custom metadata values."""
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
            priority=Priority.CRITICAL,
        )

        assert request.metadata.priority == Priority.CRITICAL

    def test_metadata_validation(self):
        """Test metadata validation."""
        from pydantic import ValidationError
        from src.communication.protocol import MessageMetadata

        with pytest.raises(ValidationError):
            MessageMetadata(ttl=-1)  # Negative TTL should fail

        with pytest.raises(ValidationError):
            MessageMetadata(timeout=0)  # Zero timeout should fail


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
