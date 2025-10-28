# Phase 2: Communication & Orchestration Layer

## Overview
Phase 2 implements the communication infrastructure and orchestration logic for the multi-agent system. This layer enables agents to communicate through a hub-and-spoke model with the Orchestrator as the central coordinator.

## Architecture

### Communication Model
```
┌─────────────┐
│ Orchestrator│ (Hub)
│   Agent     │
└──────┬──────┘
       │
   ┌───┴────┬─────────┬─────────┐
   │        │         │         │
┌──▼──┐ ┌──▼──┐  ┌──▼──┐   ┌──▼──┐
│Scraper│ │Analyzer│ │Generator│ │Validator│ (Spokes)
│Agent  │ │Agent   │ │Agent    │ │Agent    │
└──────┘ └────────┘ └─────────┘ └─────────┘
```

### Key Components

#### 1. Message Broker (Redis Streams)
- **Purpose**: Reliable message delivery between agents
- **Features**:
  - Message persistence with TTL
  - Consumer groups for load balancing
  - Message acknowledgment
  - Dead letter queue for failed messages
- **Streams**:
  - `agent:requests` - Incoming requests to agents
  - `agent:responses` - Agent responses
  - `agent:events` - System events (started, stopped, error)
  - `orchestrator:commands` - Commands to orchestrator

#### 2. Communication Protocol
- **Message Format**:
```python
{
    "message_id": "uuid",
    "correlation_id": "uuid",  # Links request/response
    "timestamp": "iso8601",
    "sender": "agent_id",
    "recipient": "agent_id",
    "message_type": "request|response|event",
    "action": "scrape|analyze|generate|validate",
    "payload": {...},
    "metadata": {
        "priority": 1-10,
        "ttl": 3600,
        "retry_count": 0
    }
}
```

#### 3. Orchestrator Agent
- **Responsibilities**:
  - Workflow coordination
  - Task distribution
  - State management
  - Error handling and recovery
  - Result aggregation
- **State Machine**:
  - IDLE → SCRAPING → ANALYZING → GENERATING → VALIDATING → REPORTING → COMPLETED
  - Error states: SCRAPING_FAILED, ANALYSIS_FAILED, etc.

#### 4. Agent Base Class
- **Common Functionality**:
  - Message handling
  - State reporting
  - Health checks
  - Graceful shutdown
  - Error reporting

## Implementation Files

### Core Communication
1. `src/communication/message_broker.py` - Redis Streams implementation
2. `src/communication/protocol.py` - Message formats and validation
3. `src/communication/agent_registry.py` - Agent registration and discovery

### Orchestration
4. `src/orchestration/orchestrator.py` - Main orchestrator agent
5. `src/orchestration/workflow.py` - Workflow state machine
6. `src/orchestration/task_queue.py` - Task distribution logic

### Agent Framework
7. `src/agents/base_agent.py` - Base agent class
8. `src/agents/agent_state.py` - Agent state management

### Testing
9. `tests/unit/test_message_broker.py`
10. `tests/unit/test_orchestrator.py`
11. `tests/integration/test_communication.py`

## Success Criteria
- ✅ Messages delivered reliably between agents
- ✅ Orchestrator coordinates complete workflow
- ✅ Agents register and report health status
- ✅ Error handling and recovery mechanisms work
- ✅ State persists across restarts
- ✅ All tests pass with 80%+ coverage

## Timeline
Estimated: 5-7 days

## Next Steps
After Phase 2, we'll implement individual agents (Phase 3):
- Scraper Agent
- Analyzer Agent
- Generator Agent
- Validator Agent
- Reporting Agent
