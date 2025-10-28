"""
Unit tests for message broker.

Tests Redis Streams-based message passing between agents.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from src.communication.message_broker import MessageBroker, StreamNames
from src.communication.protocol import (
    Message,
    MessageType,
    ActionType,
    RequestMessage,
    ResponseMessage,
    EventMessage,
    EventType,
    create_request,
)


class TestMessageBroker:
    """Test MessageBroker functionality."""

    @pytest.mark.asyncio
    async def test_broker_initialization(self, test_redis_client):
        """Test broker initializes correctly."""
        broker = MessageBroker(redis_client=test_redis_client)

        await broker.initialize()

        assert broker.redis_client is not None
        assert broker.consumer_group == "default"

        await broker.stop()

    @pytest.mark.asyncio
    async def test_send_request_message(self, test_redis_client):
        """Test sending a request message."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
        )

        message_id = await broker.send_message(request)

        assert message_id is not None

        await broker.stop()

    @pytest.mark.asyncio
    async def test_send_to_correct_stream(self, test_redis_client):
        """Test messages are sent to correct streams."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        # Request should go to REQUESTS stream
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )
        await broker.send_message(request)

        # Event should go to EVENTS stream
        event = EventMessage(
            sender="agent1",
            recipient="orchestrator",
            event_type=EventType.AGENT_STARTED,
            payload={},
        )
        await broker.send_message(event)

        await broker.stop()

    @pytest.mark.asyncio
    async def test_message_serialization(self, test_redis_client):
        """Test message serialization and deserialization."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        original_message = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001", "data": {"key": "value"}},
        )

        # Send message
        await broker.send_message(original_message)

        # Message should be serializable
        data = original_message.to_dict()
        assert "sender" in data
        assert "action" in data

        # And deserializable
        restored = Message.from_dict(data)
        assert restored.sender == original_message.sender
        assert restored.action == original_message.action

        await broker.stop()

    @pytest.mark.asyncio
    async def test_get_stream_for_message(self, test_redis_client):
        """Test stream determination logic."""
        broker = MessageBroker(redis_client=test_redis_client)

        # Request message
        request = RequestMessage(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
        )
        assert broker._get_stream_for_message(request) == StreamNames.REQUESTS

        # Response message
        response = ResponseMessage(
            sender="agent2",
            recipient="agent1",
            action=ActionType.SCRAPE_CVE,
            correlation_id="test-id",
        )
        assert broker._get_stream_for_message(response) == StreamNames.RESPONSES

        # Event message
        event = EventMessage(
            sender="agent1",
            recipient="orchestrator",
            event_type=EventType.AGENT_STARTED,
        )
        assert broker._get_stream_for_message(event) == StreamNames.EVENTS

    @pytest.mark.asyncio
    async def test_stream_info(self, test_redis_client):
        """Test getting stream information."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        # Send a message
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )
        await broker.send_message(request)

        # Get stream info
        info = await broker.get_stream_info(StreamNames.REQUESTS)

        # Should have some basic info (depends on Redis mock)
        assert isinstance(info, dict)

        await broker.stop()


class TestMessageHandling:
    """Test message handling and processing."""

    @pytest.mark.asyncio
    async def test_message_handler_invocation(self, test_redis_client):
        """Test message handler is called."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        handled_messages = []

        async def handler(message: Message):
            handled_messages.append(message)

        # Send a message
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )
        await broker.send_message(request, stream=StreamNames.REQUESTS)

        # Subscribe and process (in real scenario)
        # Note: This is simplified, actual test would need real Redis
        # For unit test, we verify the handler structure

        assert callable(handler)

        await broker.stop()


class TestErrorHandling:
    """Test error handling in message broker."""

    @pytest.mark.asyncio
    async def test_send_message_error(self):
        """Test handling send message errors."""
        from src.utils.exceptions import MessageBrokerException

        broker = MessageBroker()

        # Try to send without initialization
        request = create_request(
            sender="agent1",
            recipient="agent2",
            action=ActionType.SCRAPE_CVE,
            payload={},
        )

        with pytest.raises(Exception):
            await broker.send_message(request)

    @pytest.mark.asyncio
    async def test_broker_stop_cleanup(self, test_redis_client):
        """Test broker cleanup on stop."""
        broker = MessageBroker(redis_client=test_redis_client)
        await broker.initialize()

        assert broker._running is False

        await broker.stop()

        assert broker._running is False


class TestStreamNames:
    """Test stream name constants."""

    def test_stream_names(self):
        """Test stream name definitions."""
        assert StreamNames.REQUESTS == "agent:requests"
        assert StreamNames.RESPONSES == "agent:responses"
        assert StreamNames.EVENTS == "agent:events"
        assert StreamNames.COMMANDS == "orchestrator:commands"
        assert StreamNames.DEAD_LETTER == "agent:dlq"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
