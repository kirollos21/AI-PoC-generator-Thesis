"""
Message broker implementation using Redis Streams.

Provides reliable message delivery between agents with persistence,
consumer groups, and acknowledgment.
"""

import asyncio
import json
import time
from typing import Any, Callable, Optional

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

from src.communication.protocol import Message, MessageType, EventType
from src.communication.redis_client import RedisClient
from src.utils.exceptions import MessageBrokerException

logger = structlog.get_logger()


class StreamNames:
    """Redis stream names."""

    REQUESTS = "agent:requests"
    RESPONSES = "agent:responses"
    EVENTS = "agent:events"
    COMMANDS = "orchestrator:commands"
    DEAD_LETTER = "agent:dlq"


class MessageBroker:
    """
    Message broker for agent communication using Redis Streams.

    Features:
    - Reliable message delivery with persistence
    - Consumer groups for load balancing
    - Message acknowledgment
    - Dead letter queue for failed messages
    - Message TTL and cleanup
    """

    def __init__(
        self,
        redis_client: Optional[RedisClient] = None,
        consumer_group: str = "default",
        consumer_name: Optional[str] = None,
    ):
        """
        Initialize message broker.

        Args:
            redis_client: Redis client instance
            consumer_group: Consumer group name
            consumer_name: Consumer name (auto-generated if not provided)
        """
        self.redis_client = redis_client or RedisClient()
        self.consumer_group = consumer_group
        self.consumer_name = consumer_name or f"consumer-{int(time.time())}"
        self._running = False
        self._tasks: list[asyncio.Task] = []
        self.logger = logger.bind(
            component="message_broker",
            consumer_group=consumer_group,
            consumer_name=self.consumer_name,
        )

    async def initialize(self) -> None:
        """Initialize the message broker and create consumer groups."""
        try:
            await self.redis_client.init_async()

            # Create consumer groups for each stream
            streams = [
                StreamNames.REQUESTS,
                StreamNames.RESPONSES,
                StreamNames.EVENTS,
                StreamNames.COMMANDS,
            ]

            for stream in streams:
                try:
                    # Create consumer group (starts from beginning of stream)
                    await self.redis_client._async_client.xgroup_create(
                        name=stream,
                        groupname=self.consumer_group,
                        id="0",
                        mkstream=True,
                    )
                    self.logger.info(
                        "consumer_group_created", stream=stream, group=self.consumer_group
                    )
                except RedisError as e:
                    if "BUSYGROUP" in str(e):
                        # Group already exists
                        self.logger.debug(
                            "consumer_group_exists", stream=stream, group=self.consumer_group
                        )
                    else:
                        raise

            self.logger.info("message_broker_initialized")

        except Exception as e:
            self.logger.error("initialization_failed", error=str(e))
            raise MessageBrokerException(f"Failed to initialize message broker: {e}")

    async def send_message(
        self,
        message: Message,
        stream: Optional[str] = None,
    ) -> str:
        """
        Send a message to the appropriate stream.

        Args:
            message: Message to send
            stream: Optional stream name (auto-determined if not provided)

        Returns:
            Message ID from Redis Streams
        """
        if stream is None:
            stream = self._get_stream_for_message(message)

        try:
            # Serialize message
            message_data = {"data": json.dumps(message.to_dict())}

            # Add to stream
            message_id = await self.redis_client._async_client.xadd(
                name=stream,
                fields=message_data,
                maxlen=10000,  # Keep last 10k messages
                approximate=True,
            )

            self.logger.debug(
                "message_sent",
                message_id=message_id,
                stream=stream,
                action=message.action.value if message.action else None,
            )

            return message_id.decode() if isinstance(message_id, bytes) else message_id

        except Exception as e:
            self.logger.error(
                "send_message_failed",
                error=str(e),
                message_id=message.message_id,
                stream=stream,
            )
            raise MessageBrokerException(f"Failed to send message: {e}")

    async def receive_messages(
        self,
        stream: str,
        handler: Callable[[Message], Any],
        block: int = 5000,
        count: int = 10,
    ) -> None:
        """
        Receive and process messages from a stream.

        Args:
            stream: Stream name to read from
            handler: Async function to handle messages
            block: Block time in milliseconds
            count: Number of messages to read per batch
        """
        self._running = True

        try:
            while self._running:
                try:
                    # Read from stream using consumer group
                    messages = await self.redis_client._async_client.xreadgroup(
                        groupname=self.consumer_group,
                        consumername=self.consumer_name,
                        streams={stream: ">"},
                        count=count,
                        block=block,
                    )

                    if not messages:
                        continue

                    for stream_name, stream_messages in messages:
                        for message_id, message_data in stream_messages:
                            await self._process_message(
                                stream, message_id, message_data, handler
                            )

                except asyncio.CancelledError:
                    self.logger.info("receive_cancelled")
                    break
                except Exception as e:
                    self.logger.error(
                        "receive_error", error=str(e), stream=stream
                    )
                    await asyncio.sleep(1)  # Back off on error

        finally:
            self._running = False

    async def _process_message(
        self,
        stream: str,
        message_id: bytes,
        message_data: dict,
        handler: Callable[[Message], Any],
    ) -> None:
        """Process a single message."""
        msg_id_str = message_id.decode() if isinstance(message_id, bytes) else message_id

        try:
            # Deserialize message (handle both bytes and string keys)
            message_content = message_data.get(b"data") or message_data.get("data")
            if isinstance(message_content, bytes):
                message_content = message_content.decode()
            data = json.loads(message_content)
            message = Message.from_dict(data)

            self.logger.debug(
                "processing_message",
                message_id=msg_id_str,
                correlation_id=message.correlation_id,
                action=message.action.value if message.action else None,
            )

            # Handle message
            if asyncio.iscoroutinefunction(handler):
                await handler(message)
            else:
                handler(message)

            # Acknowledge message
            await self.redis_client._async_client.xack(
                stream, self.consumer_group, msg_id_str
            )

            self.logger.debug("message_acknowledged", message_id=msg_id_str)

        except Exception as e:
            self.logger.error(
                "message_processing_failed",
                error=str(e),
                message_id=msg_id_str,
            )

            # Move to dead letter queue if max retries exceeded
            retry_count = message_data.get(b"retry_count") or message_data.get("retry_count", "0")
            if isinstance(retry_count, bytes):
                retry_count = retry_count.decode()
            retry_count = int(retry_count)

            if retry_count >= 3:
                await self._move_to_dlq(stream, msg_id_str, message_data, str(e))
                await self.redis_client._async_client.xack(
                    stream, self.consumer_group, msg_id_str
                )
            else:
                # Increment retry count and requeue
                message_data[b"retry_count"] = str(retry_count + 1).encode()
                # Message will be redelivered after timeout

    async def _move_to_dlq(
        self,
        stream: str,
        message_id: str,
        message_data: dict,
        error: str,
    ) -> None:
        """Move failed message to dead letter queue."""
        try:
            dlq_data = {
                "original_stream": stream,
                "original_message_id": message_id,
                "error": error,
                "timestamp": time.time(),
                **{k.decode() if isinstance(k, bytes) else k:
                   v.decode() if isinstance(v, bytes) else v
                   for k, v in message_data.items()},
            }

            await self.redis_client._async_client.xadd(
                name=StreamNames.DEAD_LETTER,
                fields=dlq_data,
                maxlen=1000,
            )

            self.logger.warning(
                "message_moved_to_dlq",
                message_id=message_id,
                stream=stream,
                error=error,
            )

        except Exception as e:
            self.logger.error("dlq_move_failed", error=str(e))

    def _get_stream_for_message(self, message: Message) -> str:
        """Determine the appropriate stream for a message."""
        if message.message_type == MessageType.REQUEST:
            return StreamNames.REQUESTS
        elif message.message_type == MessageType.RESPONSE:
            return StreamNames.RESPONSES
        elif message.message_type == MessageType.EVENT:
            return StreamNames.EVENTS
        elif message.message_type == MessageType.COMMAND:
            return StreamNames.COMMANDS
        else:
            return StreamNames.REQUESTS  # Default

    async def subscribe_to_stream(
        self,
        stream: str,
        handler: Callable[[Message], Any],
    ) -> asyncio.Task:
        """
        Subscribe to a stream and process messages in the background.

        Args:
            stream: Stream name
            handler: Message handler function

        Returns:
            Background task
        """
        task = asyncio.create_task(
            self.receive_messages(stream, handler),
            name=f"stream-{stream}",
        )
        self._tasks.append(task)
        self.logger.info("subscribed_to_stream", stream=stream)
        return task

    async def wait_for_response(
        self,
        correlation_id: str,
        timeout: int = 30,
    ) -> Optional[Message]:
        """
        Wait for a response message with the given correlation ID.

        Args:
            correlation_id: Correlation ID to wait for
            timeout: Timeout in seconds

        Returns:
            Response message or None if timeout
        """
        start_time = time.time()

        while time.time() - start_time < timeout:
            try:
                # Read from responses stream
                messages = await self.redis_client._async_client.xread(
                    streams={StreamNames.RESPONSES: "0"},
                    count=100,
                    block=1000,
                )

                for stream_name, stream_messages in messages:
                    for message_id, message_data in stream_messages:
                        data = json.loads(message_data[b"data"].decode())
                        message = Message.from_dict(data)

                        if message.correlation_id == correlation_id:
                            return message

            except Exception as e:
                self.logger.error("wait_for_response_error", error=str(e))

            await asyncio.sleep(0.1)

        self.logger.warning("response_timeout", correlation_id=correlation_id)
        return None

    async def stop(self) -> None:
        """Stop the message broker and cancel all tasks."""
        self.logger.info("stopping_message_broker")
        self._running = False

        # Cancel all tasks
        for task in self._tasks:
            if not task.done():
                task.cancel()

        # Wait for tasks to complete
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

        await self.redis_client.close_async()
        self.logger.info("message_broker_stopped")

    async def get_stream_info(self, stream: str) -> dict[str, Any]:
        """Get information about a stream."""
        try:
            info = await self.redis_client._async_client.xinfo_stream(stream)
            return info
        except Exception as e:
            self.logger.error("get_stream_info_failed", error=str(e), stream=stream)
            return {}

    async def cleanup_old_messages(self, stream: str, max_age_seconds: int = 86400) -> int:
        """
        Clean up old messages from a stream.

        Args:
            stream: Stream name
            max_age_seconds: Maximum age in seconds (default 24 hours)

        Returns:
            Number of messages deleted
        """
        try:
            cutoff_time = int((time.time() - max_age_seconds) * 1000)
            deleted = await self.redis_client._async_client.xtrim(
                stream,
                minid=cutoff_time,
                approximate=True,
            )
            self.logger.info(
                "old_messages_cleaned",
                stream=stream,
                deleted=deleted,
            )
            return deleted
        except Exception as e:
            self.logger.error("cleanup_failed", error=str(e), stream=stream)
            return 0
