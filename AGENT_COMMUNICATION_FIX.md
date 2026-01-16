# Agent Communication Fix

## Issue Summary

The autonomous pipeline was timing out because agents were not receiving messages from each other. All agents were experiencing "Timeout reading from localhost:6379 stream=agent:requests" errors.

## Root Cause

**Primary Issue**: Agents were only subscribing to the `agent:requests` stream, but the message broker routes different message types to different streams:

- **REQUEST** messages → `agent:requests` stream
- **RESPONSE** messages → `agent:responses` stream
- **EVENT** messages → `agent:events` stream

**Communication Flow Problem**:
1. Orchestrator sends a REQUEST to scraper via `agent:requests` ✓
2. Scraper receives it and processes it ✓
3. Scraper sends a RESPONSE back via `agent:responses` ✓
4. **Orchestrator never receives the response** ✗ (not subscribed to `agent:responses`)
5. All agents timeout waiting for messages that never arrive

**Secondary Issue**: The scraper was returning data nested under `vulnerability_data`, but the orchestrator expected flat fields like `description`, `vulnerability_type`, etc.

## Fixes Applied

### 1. Enhanced Base Agent Stream Subscription (src/agents/base_agent.py)

Added a new method `get_subscribed_streams()` that agents can override to subscribe to multiple streams:

```python
def get_subscribed_streams(self) -> list[str]:
    """
    Return list of streams this agent should subscribe to.
    Default is to only subscribe to REQUESTS stream.
    """
    return [StreamNames.REQUESTS]
```

Updated the `start()` method to subscribe to all configured streams:

```python
# Start message handling - subscribe to all configured streams
self._running = True
streams_to_subscribe = self.get_subscribed_streams()

for stream in streams_to_subscribe:
    task = await self.message_broker.subscribe_to_stream(
        stream,
        self._handle_incoming_message,
    )
```

### 2. Updated Message Handler (src/agents/base_agent.py)

Modified `_handle_incoming_message()` to properly handle all message types (REQUEST, RESPONSE, EVENT) instead of only REQUEST messages:

- Removed the strict RequestMessage type check
- Made status updates conditional (only for REQUEST messages)
- Made error responses conditional (only for REQUEST messages)
- Properly passes all message types to the agent's `handle_message()` method

### 3. Orchestrator Multi-Stream Subscription (src/orchestration/orchestrator.py)

Added the `get_subscribed_streams()` override to make the orchestrator subscribe to all three streams:

```python
def get_subscribed_streams(self) -> list[str]:
    """
    Orchestrator subscribes to REQUESTS, RESPONSES, and EVENTS streams.
    """
    return [
        StreamNames.REQUESTS,  # For workflow control requests
        StreamNames.RESPONSES,  # For responses from other agents
        StreamNames.EVENTS,  # For events from agents
    ]
```

### 4. Scraper Response Format Fix (src/agents/scraper_agent.py)

Flattened the vulnerability_data structure in the scraper's response to match what the orchestrator expects:

```python
# Flatten vulnerability_data to top level for orchestrator compatibility
response_payload = {
    "cve_id": cve_id,
    "workflow_id": workflow_id,
    "has_github_data": github_data is not None,
    **vulnerability_data,  # Merge vulnerability_data fields to top level
}
```

This ensures fields like `description`, `vulnerability_type`, `source_code`, etc. are at the top level where the orchestrator looks for them.

## Testing

To verify the fix works:

```bash
# Make sure Redis is running
redis-cli ping

# Run the autonomous pipeline with a CVE
python autonomous_pipeline.py CVE-2019-5418 --verbose
```

Expected behavior:
- ✓ No more timeout errors
- ✓ Workflow progresses through all phases: scraping → analysis → generation → validation → reporting
- ✓ Complete security report generated

## Files Modified

1. `src/agents/base_agent.py`
   - Added `get_subscribed_streams()` method
   - Updated `start()` to support multiple stream subscriptions
   - Enhanced `_handle_incoming_message()` to handle all message types

2. `src/orchestration/orchestrator.py`
   - Added import for `StreamNames`
   - Overrode `get_subscribed_streams()` to subscribe to REQUESTS, RESPONSES, and EVENTS

3. `src/agents/scraper_agent.py`
   - Flattened response payload structure in `_handle_scrape_cve()`

## Architecture Notes

The hub-and-spoke model with Redis Streams now properly supports:
- **Requests**: Orchestrator → Specialized agents
- **Responses**: Specialized agents → Orchestrator
- **Events**: Any agent → Orchestrator (for monitoring)

All agents can now send and receive the appropriate message types on their respective streams.
