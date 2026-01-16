# Fixes Applied to Autonomous Pipeline

## Summary

This document describes all the fixes applied to resolve issues when running `poetry run python autonomous_pipeline.py CVE-XXXX-XXXX`.

## Issues Fixed

### 1. Syntax Errors - Invalid `break` Statements
**Files**: `src/agents/validator_agent.py`, `src/agents/reporting_agent.py`
**Issue**: Invalid `break` statements outside loops
**Fix**: Removed all invalid `break` statements

### 2. Agent Status Race Condition
**File**: `src/agents/base_agent.py`
**Issue**: Heartbeat loop was overwriting agent status from READY back to STARTING
**Fix**: Moved status update to READY before starting heartbeat loop

### 3. Message Deserialization
**File**: `src/communication/protocol.py`
**Issue**: Messages were being deserialized as base `Message` class instead of proper subclasses (`RequestMessage`, `ResponseMessage`, `EventMessage`)
**Fix**: Updated `Message.from_dict()` to properly instantiate the correct subclass based on `message_type`

### 4. Message Broker Key Handling
**File**: `src/communication/message_broker.py`
**Issue**: Message data keys could be either bytes or strings, causing KeyError
**Fix**: Added fallback handling for both bytes and string keys in message deserialization

### 5. Consumer Name Collision
**Files**: `src/agents/base_agent.py`, `autonomous_pipeline.py`, all agent files
**Issue**: All agents were using the same consumer name (timestamp-based), causing only one agent to receive messages from Redis Streams
**Fix**:
- Updated `BaseAgent.__init__()` to accept `redis_client` and create unique `MessageBroker` per agent using `agent_id` as consumer name
- Updated all agent constructors to accept and pass `redis_client` and `agent_registry` to base class
- Simplified `autonomous_pipeline.py` to pass `redis_client` to agents instead of manually creating/assigning message brokers

### 6. DateTime Serialization in Messages
**File**: `src/communication/protocol.py`
**Issue**: Payload containing datetime objects caused "Object of type datetime is not JSON serializable" error
**Fix**: Added recursive serialization helper `_serialize_for_json()` to convert datetime objects to ISO format strings in message payloads

### 7. Request Message Type Annotations
**Files**: All agent files (`scraper_agent.py`, `validator_agent.py`, `reporting_agent.py`, `base_agent.py`)
**Issue**: `handle_message()` methods typed to accept `Message` instead of `RequestMessage`, causing missing `create_response()` method errors
**Fix**: Updated all `handle_message()` signatures to accept `RequestMessage` type

### 8. Database Setup
**Created**: `scripts/setup_database.sh`
**Issue**: Users encountered database connection errors and missing tables
**Fix**: Created automated setup script that:
- Starts PostgreSQL with pgvector extension in Docker
- Runs Alembic migrations to create all tables
- Validates database connection

## Files Modified

### Core Communication
- `src/communication/protocol.py` - Message deserialization and datetime serialization
- `src/communication/message_broker.py` - Message key handling
- `src/agents/base_agent.py` - Agent initialization with unique message brokers

### Agent Files
- `src/agents/scraper_agent.py`
- `src/agents/validator_agent.py`
- `src/agents/reporting_agent.py`
- `src/orchestration/orchestrator.py`

### Pipeline
- `autonomous_pipeline.py` - Simplified agent initialization

### Documentation
- `QUICKSTART.md` - Created comprehensive quick start guide
- `scripts/setup_database.sh` - Created database setup automation

## How to Test

### 1. Set up Database
```bash
./scripts/setup_database.sh
```

###2. Start Redis
```bash
docker run -d -p 6379:6379 --name redis-pocgen redis:7-alpine
```

### 3. Run Pipeline
```bash
poetry run python autonomous_pipeline.py CVE-2019-5418
```

## Expected Behavior

1. **Agent Initialization**: All 4 agents (scraper, orchestrator, validator, reporter) start with unique consumer names
2. **Message Passing**: Messages are properly routed between agents
3. **CVE Scraping**: NVD data is successfully fetched and stored
4. **Workflow Progression**: Workflow state machine transitions through phases
5. **No Errors**: No syntax errors, message processing errors, or consumer collisions

## Technical Details

### Consumer Name Strategy

Each agent now has a unique consumer name based on its `agent_id`:
- `scraper-autonomous`
- `orchestrator-autonomous`
- `validator-autonomous`
- `reporter-autonomous`

This ensures that in Redis Streams consumer groups, each agent receives only messages addressed to it.

### Message Flow

1. Orchestrator sends `RequestMessage` to scraper agent
2. Message is serialized with proper datetime handling
3. Redis Streams delivers to correct consumer based on agent_id
4. Scraper deserializes as `RequestMessage` (not base `Message`)
5. Scraper processes and creates `ResponseMessage` using `create_response()`
6. Response is sent back with properly serialized payload

### Agent Status Lifecycle

1. Agent created: `STOPPED`
2. `start()` called: `STARTING`
3. Message broker subscribes: still `STARTING`
4. Status explicitly set to `READY`
5. Heartbeat loop starts: maintains `READY` status

This ordering prevents the race condition where heartbeat overwrites the READY status.

## Verification Commands

```bash
# Check PostgreSQL
docker ps | grep postgres-pocgen

# Check Redis
docker ps | grep redis-pocgen

# Check database tables
docker exec postgres-pocgen psql -U pocgen -d poc_generator -c "\dt"

# Test Redis connection
docker exec redis-pocgen redis-cli ping

# View pipeline logs
tail -f logs/autonomous_pipeline.log
```

## Maintenance

### Future Prevention

1. **Always use unique consumer names** for each agent in Redis Streams consumer groups
2. **Serialize datetime objects** before JSON serialization in message payloads
3. **Type message handlers** with `RequestMessage` instead of base `Message`
4. **Run database migrations** before starting the pipeline
5. **Share Redis client instance** across all agents to avoid connection overhead

### Common Issues

**Issue**: "Timeout reading from Redis"
**Solution**: Check Redis is running: `docker start redis-pocgen`

**Issue**: "relation does not exist"
**Solution**: Run migrations: `poetry run alembic upgrade head`

**Issue**: "Object not JSON serializable"
**Solution**: Ensure all custom objects in message payloads implement proper serialization

**Issue**: "Message object has no attribute create_response"
**Solution**: Ensure handler methods accept `RequestMessage` type, not base `Message`
