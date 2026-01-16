# Distributed Architecture Refactoring

## Overview

This document describes the major architectural refactoring that transforms the system from a hybrid model (some internal execution, some message passing) to a **fully distributed hub-and-spoke architecture** where ALL workflow phases use message passing via Redis Streams.

## Problem: Inconsistent Architecture

### Before Refactoring

**Agents using message passing (✅ Correct):**
- `ScraperAgent` - CVE data scraping
- `ValidatorAgent` - Exploit validation
- `ReportingAgent` - Report generation

**Internal execution in orchestrator (❌ Wrong):**
- **Analysis**: `VFFinderAnalyzer` and `ExploitOrchestrator` executed directly in orchestrator
- **Generation**: `ExploitOrchestrator` executed directly in orchestrator

**Unused agents (❌ Wasted):**
- `AnalyzerAgent` - Existed but never initialized or used
- `GeneratorAgent` - Existed but never initialized or used

### Architectural Violations

1. **Inconsistent design**: Some phases used agents, others didn't
2. **Tight coupling**: Orchestrator had direct dependencies on analysis/generation logic
3. **No separation of concerns**: Orchestrator both coordinated AND executed work
4. **Resource waste**: Built agents that were never used
5. **Incomplete feedback loop**: No way to refine exploits based on validation feedback

## Solution: Full Hub-and-Spoke Architecture

### After Refactoring

**ALL phases now use message passing:**
1. **Scraping** → `ScraperAgent` (via `SCRAPE_CVE` action)
2. **Analysis** → `AnalyzerAgent` (via `ANALYZE_VULNERABILITY` action)
3. **Generation** → `GeneratorAgent` (via `GENERATE_EXPLOIT` action)
4. **Refinement** → `GeneratorAgent` (via `REFINE_EXPLOIT` action) **[NEW!]**
5. **Validation** → `ValidatorAgent` (via `VALIDATE_EXPLOIT` action)
6. **Reporting** → `ReportingAgent` (via `GENERATE_REPORT` action)

**Orchestrator role:**
- ✅ Coordinate workflow state transitions
- ✅ Send requests to specialized agents
- ✅ Aggregate responses and manage context
- ✅ Handle errors, retries, and feedback loops
- ❌ Never execute analysis or generation directly

## Changes Made

### 1. Autonomous Pipeline Initialization

**File**: `autonomous_pipeline.py`

**Added agent initialization:**
```python
# Initialize analyzer agent
self.analyzer = AnalyzerAgent(
    agent_id="analyzer-autonomous",
)
await self.analyzer.start()

# Initialize generator agent
self.generator = GeneratorAgent(
    agent_id="generator-autonomous",
)
await self.generator.start()
```

**Added to shutdown and agent-ready checks**

### 2. Orchestrator Refactoring

**File**: `src/orchestration/orchestrator.py`

#### 2.1 Removed Internal Dependencies

**Removed imports:**
- `ExploitOrchestrator`, `OrchestratorConfig`
- `VFFinderAnalyzer`
- `AnalysisContext`

**Removed from `__init__`:**
- VFFinder analyzer initialization
- Exploit orchestrator initialization

#### 2.2 Analysis Phase - Now Uses AnalyzerAgent

**Old (internal execution):**
```python
async def _start_analysis(...):
    # Execute VFFinder or ExploitOrchestrator directly
    if self.vffinder_analyzer:
        result = self.vffinder_analyzer.analyze(...)
    else:
        result = self.exploit_orchestrator.analyze_cve(...)

    # Immediately transition and continue
    state_machine.transition(ANALYZE_SUCCESS, result=result)
    await self._start_generation(state_machine)
```

**New (message passing):**
```python
async def _start_analysis(...):
    # Find analyzer agents
    analyzer_agents = await self.agent_registry.find_agent_by_capability(
        ActionType.ANALYZE_VULNERABILITY.value
    )

    # Prepare CVE data
    cve_data = {
        "cve_id": cve_id,
        "description": scraping_result.get("description"),
        "vulnerability_type": scraping_result.get("vulnerability_type"),
        ...
    }

    # Send request to AnalyzerAgent
    request = create_request(
        sender=self.agent_id,
        recipient=analyzer.agent_id,
        action=ActionType.ANALYZE_VULNERABILITY,
        payload={"workflow_id": workflow_id, "cve_id": cve_id, "cve_data": cve_data},
    )

    await self.message_broker.send_message(request)

    # Response will be handled by _handle_response
    # Don't transition here - wait for analyzer response
```

#### 2.3 Generation Phase - Now Uses GeneratorAgent

**Old (internal execution):**
```python
async def _start_generation(...):
    # Execute ExploitOrchestrator directly
    generation_result = self.exploit_orchestrator.generate_exploit(...)

    # Immediately transition and continue
    state_machine.transition(GENERATE_SUCCESS, result=generation_result)
    await self._start_validation(state_machine)
```

**New (message passing):**
```python
async def _start_generation(...):
    # Find generator agents
    generator_agents = await self.agent_registry.find_agent_by_capability(
        ActionType.GENERATE_EXPLOIT.value
    )

    # Send request to GeneratorAgent
    request = create_request(
        sender=self.agent_id,
        recipient=generator.agent_id,
        action=ActionType.GENERATE_EXPLOIT,
        payload={
            "workflow_id": workflow_id,
            "cve_id": cve_id,
            "analysis": analysis_result,  # From AnalyzerAgent
            "target_url": target_url,
        },
    )

    await self.message_broker.send_message(request)

    # Response will be handled by _handle_response
```

#### 2.4 Feedback Loop - Now Fully Implemented

**New refinement method:**
```python
async def _refine_exploit(state_machine, validation_feedback):
    """Refine exploit based on validation feedback (feedback loop)."""

    # Find generator agents (they support REFINE_EXPLOIT)
    generator_agents = await self.agent_registry.find_agent_by_capability(
        ActionType.REFINE_EXPLOIT.value
    )

    # Send refinement request with feedback
    request = create_request(
        sender=self.agent_id,
        recipient=generator.agent_id,
        action=ActionType.REFINE_EXPLOIT,
        payload={
            "workflow_id": workflow_id,
            "cve_id": cve_id,
            "exploit_code": exploit_data.get("code"),
            "feedback": validation_feedback,  # From failed validation
        },
    )

    await self.message_broker.send_message(request)

    # Increment refinement counter
    state_machine.context.metadata["refinement_attempts"] += 1
```

**Feedback loop in validation failure handler:**
```python
async def _handle_task_failure(...):
    if current_state == WorkflowState.VALIDATING and self.enable_feedback_loop:
        max_refinements = 3
        refinement_attempts = state_machine.context.metadata.get("refinement_attempts", 0)

        if refinement_attempts < max_refinements:
            # Trigger exploit refinement
            await self._refine_exploit(state_machine, validation_feedback)
            return  # Don't fail yet - try refinement first
        else:
            # Max refinements reached - proceed with failure
            ...
```

#### 2.5 Response Handling Updates

**Updated `_handle_task_success` to properly extract agent responses:**

```python
async def _handle_task_success(...):
    # Check if this is a refinement response
    if message.payload.get("exploit") and state_machine.context.metadata.get("awaiting_refinement"):
        # Update generation result with refined exploit
        refined_exploit = message.payload.get("exploit")
        state_machine.context.generation_result["exploit"] = refined_exploit
        state_machine.context.metadata["awaiting_refinement"] = False

        # Re-run validation with refined exploit
        await self._start_validation(state_machine)
        return

    elif current_state == WorkflowState.ANALYZING:
        # AnalyzerAgent returns: {"cve_id": ..., "workflow_id": ..., "analysis": {...}}
        # Extract the "analysis" field for storage
        analysis_data = message.payload.get("analysis", {})
        state_machine.transition(ANALYZE_SUCCESS, result=analysis_data)
        await self._start_generation(state_machine)

    elif current_state == WorkflowState.GENERATING:
        # GeneratorAgent returns: {"cve_id": ..., "workflow_id": ..., "exploit": {...}}
        generation_data = {
            "exploit": message.payload.get("exploit", {}),
            "generation_method": "generator_agent",
            "success": True,
        }
        state_machine.transition(GENERATE_SUCCESS, result=generation_data)
        await self._start_validation(state_machine)
```

## Workflow Flow

### Complete Message-Passing Flow

```
User
  ↓ (start workflow)
Orchestrator
  ↓ (SCRAPE_CVE request)
ScraperAgent
  ↓ (response with CVE data)
Orchestrator
  ↓ (ANALYZE_VULNERABILITY request with cve_data)
AnalyzerAgent
  ↓ (response with analysis)
Orchestrator
  ↓ (GENERATE_EXPLOIT request with analysis)
GeneratorAgent
  ↓ (response with exploit)
Orchestrator
  ↓ (VALIDATE_EXPLOIT request with exploit)
ValidatorAgent
  ↓ (response: success or failure with feedback)
Orchestrator
  ├─ If validation SUCCESS:
  │    ↓ (GENERATE_REPORT request)
  │  ReportingAgent
  │    ↓ (response with report)
  │  Orchestrator → COMPLETED
  │
  └─ If validation FAILURE and feedback loop enabled:
       ↓ (REFINE_EXPLOIT request with feedback)
     GeneratorAgent
       ↓ (response with refined exploit)
     Orchestrator
       ↓ (VALIDATE_EXPLOIT request with refined exploit)
     ValidatorAgent
       ↓ (loop up to 3 times, then proceed to reporting)
```

### Feedback Loop Detail

```
Generation → Validation → FAIL
                ↓
         (feedback loop enabled?)
                ↓ YES
         (refinement attempts < 3?)
                ↓ YES
            Refinement
                ↓
         (refined exploit)
                ↓
           Validation
                ↓
        (retry up to 3x)
                ↓
        SUCCESS or max attempts
                ↓
           Reporting
```

## Agent Capabilities

### AnalyzerAgent

**Actions:**
- `ANALYZE_VULNERABILITY` - Analyzes CVE data using LLMs
- `ANALYZE_SOURCE_CODE` - Performs deep code analysis (optional)
- `IDENTIFY_ATTACK_SURFACE` - Identifies attack vectors (optional)

**Returns:**
```json
{
    "cve_id": "CVE-2019-5418",
    "workflow_id": "...",
    "analysis": {
        "vulnerability_type": "path_traversal",
        "severity_assessment": "High",
        "attack_vectors": [...],
        "exploitable_functions": [...],
        "exploit_strategy": "...",
        "confidence_score": 0.85
    }
}
```

### GeneratorAgent

**Actions:**
- `GENERATE_EXPLOIT` - Generates exploit from analysis
- `REFINE_EXPLOIT` - Refines exploit based on feedback (feedback loop!)

**Exploit Templates:**
- SQL Injection
- XSS
- RCE
- Directory Traversal
- SSRF
- Deserialization
- LLM-generated (for other types)

**Returns:**
```json
{
    "cve_id": "CVE-2019-5418",
    "workflow_id": "...",
    "exploit": {
        "code": "#!/usr/bin/env python3...",
        "language": "python",
        "type": "directory_traversal",
        "usage": "python exploit.py",
        "dependencies": ["requests"],
        "notes": "..."
    }
}
```

## Benefits of Refactoring

### 1. **True Distributed Architecture**
- All agents are independent, isolated processes
- No tight coupling between orchestrator and analysis/generation logic
- Can scale agents independently

### 2. **Proper Separation of Concerns**
- Orchestrator: workflow coordination only
- AnalyzerAgent: vulnerability analysis only
- GeneratorAgent: exploit generation only
- ValidatorAgent: exploit validation only
- ReportingAgent: report generation only

### 3. **Complete Feedback Loop**
- Validation failures now trigger exploit refinement
- GeneratorAgent can refine based on validator feedback
- Up to 3 refinement attempts before failing
- Properly implemented using `REFINE_EXPLOIT` action

### 4. **All System Features Utilized**
- No unused agents
- All capabilities are accessible
- VFFinder can still be used (via AnalyzerAgent configuration)
- Exploit templates utilized (in GeneratorAgent)

### 5. **Consistency**
- All phases follow same pattern: request → process → response
- Uniform error handling
- Consistent logging and monitoring

### 6. **Extensibility**
- Easy to add new agents (just implement capabilities)
- Easy to add new analysis methods (add to AnalyzerAgent)
- Easy to add new exploit templates (add to GeneratorAgent)

## Configuration

The orchestrator still accepts configuration flags for backward compatibility:

```python
orchestrator = Orchestrator(
    agent_id="orchestrator-autonomous",
    enable_vffinder=True,        # Can be passed to AnalyzerAgent
    enable_feedback_loop=True,   # Controls refinement attempts
    llm_provider="anthropic",    # Can be passed to agents
)
```

These flags no longer affect internal execution but can be used to configure the agent initialization.

## Testing

To test the complete distributed architecture:

```bash
# Make sure all agents are initialized
python autonomous_pipeline.py CVE-2019-5418 --verbose

# Expected agent initialization order:
# 1. Redis + MessageBroker + AgentRegistry
# 2. ScraperAgent
# 3. AnalyzerAgent      ← NEW!
# 4. GeneratorAgent     ← NEW!
# 5. Orchestrator
# 6. ValidatorAgent
# 7. ReportingAgent

# Expected workflow:
# Scraping → Analysis → Generation → Validation → (Refinement if fails) → Reporting → Complete
```

Expected log messages:
```
scraper_initialized
analyzer_initialized      ← NEW
generator_initialized     ← NEW
orchestrator_initialized
validator_initialized
reporter_initialized
workflow_started
scraping_started
analysis_request_sent     ← NEW (was "analyzing_cve")
generation_request_sent   ← NEW (was "generating_exploit")
validation_request_sent
reporting_request_sent
workflow_completed
```

## Migration Notes

### Code That Needs Updating

**If you have custom code that:**
1. Directly instantiates `VFFinderAnalyzer` - Change to use `AnalyzerAgent`
2. Directly instantiates `ExploitOrchestrator` - Change to use `GeneratorAgent`
3. Expects analysis results in old format - Update to extract `analysis` field
4. Expects generation results in old format - Update to extract `exploit` field

### Backward Compatibility

The orchestrator initialization parameters remain the same for backward compatibility:
- `enable_vffinder` - kept but not used internally
- `enable_feedback_loop` - still controls refinement behavior
- `llm_provider` - kept but not used internally

## Files Modified

1. **autonomous_pipeline.py**
   - Added `AnalyzerAgent` and `GeneratorAgent` initialization
   - Added to shutdown and agent-ready checks

2. **src/orchestration/orchestrator.py**
   - Removed `VFFinderAnalyzer` and `ExploitOrchestrator` imports and initialization
   - Refactored `_start_analysis()` to use `AnalyzerAgent` via messages
   - Refactored `_start_generation()` to use `GeneratorAgent` via messages
   - Added `_refine_exploit()` method for feedback loop
   - Updated `_handle_task_success()` to properly extract agent responses
   - Updated `_handle_task_failure()` to implement feedback loop for validation failures

## Summary

This refactoring transforms the system from a **hybrid architecture** (some message passing, some internal execution) to a **pure distributed hub-and-spoke architecture** where:

- ✅ **ALL** workflow phases use message passing
- ✅ **ALL** agents are utilized (no wasted code)
- ✅ Orchestrator is a pure coordinator (no execution logic)
- ✅ Feedback loop is fully implemented
- ✅ System is properly decoupled and scalable
- ✅ Consistent design patterns throughout

The system now follows **best practices for distributed systems** with proper separation of concerns, loose coupling, and message-based communication.
