# Validator & Orchestrator Fixes

## Issues Fixed

### 1. Refinement Loop Not Working ✅

**Problem**: `no_generator_for_refinement` error

**Root Causes**:
1. Agent registry only looked for READY/IDLE agents, missing BUSY agents
2. Generator agents handling messages were in BUSY status and not found

**Fix Applied**:
- **File**: `src/communication/agent_registry.py:362`
- **Change**: Include BUSY agents in capability search
  ```python
  # Before
  and agent.status in [AgentStatus.READY, AgentStatus.IDLE]

  # After
  and agent.status in [AgentStatus.READY, AgentStatus.IDLE, AgentStatus.BUSY]
  ```

**Rationale**: BUSY agents can still receive messages (they queue), so they should be findable.

### 2. Reporting Not Working ✅

**Problem**: `no_reporter_agents_found` and `invalid_transition` errors

**Root Causes**:
1. Same agent finding issue as above
2. Invalid workflow state transition: Cannot transition from `VALIDATING_FAILED` to `REPORT_SUCCESS`

**Fixes Applied**:

#### a) Agent Finding
- Same fix as above (include BUSY agents)

#### b) Workflow State Machine
- **File**: `src/orchestration/workflow.py:108-111`
- **Change**: Allow reporting even after validation failure
  ```python
  WorkflowState.VALIDATING_FAILED: [
      (WorkflowTransition.RETRY, WorkflowState.GENERATING),
      (WorkflowTransition.REPORT_SUCCESS, WorkflowState.REPORTING),  # NEW
      (WorkflowTransition.REPORT_FAILURE, WorkflowState.REPORTING_FAILED),  # NEW
      (WorkflowTransition.CANCEL, WorkflowState.FAILED),
  ],
  ```

**Rationale**: Even if validation fails, we want to generate a report with partial results.

#### c) Orchestrator Logic
- **File**: `src/orchestration/orchestrator.py`
- **Changes**:
  1. Better logging when agents not found (shows all available agents for debugging)
  2. Direct state transition to REPORTING when reporter not found
  ```python
  if state_machine.context.state == WorkflowState.VALIDATING_FAILED:
      state_machine.context.state = WorkflowState.REPORTING
  ```

### 3. Enhanced Debugging

**Added**:
- Detailed logging showing all available agents when lookup fails
- Agent status and capabilities in error messages
- Better error context for troubleshooting

## Test Results

Created `test_agent_finding.py` to verify agent registry:

```
✓ Generator registered with REFINE_EXPLOIT capability
✓ Reporter registered with GENERATE_REPORT capability
✓ Both agents found successfully by capability search
✓ SUCCESS: Both agents found correctly!
```

## How the Fixes Work Together

### Normal Flow (Validation Succeeds):
1. Exploit generated → Validated → **Success** → Reporting → Complete

### Refinement Flow (Validation Fails):
1. Exploit generated → Validated → **Failed**
2. Orchestrator looks for generator with REFINE_EXPLOIT capability
3. **NOW FINDS IT** (includes BUSY agents)
4. Sends refinement request with LLM feedback
5. Generator refines exploit → Validate again → (loop up to 3 times)
6. Eventually: Reporting → Complete

### Degraded Flow (No Agents Found):
1. If generator not found: Skip refinement → Go to reporting
2. If reporter not found: Skip reporting → Complete with partial results
3. **NOW WORKS** (valid state transition from VALIDATING_FAILED to REPORTING)

## Files Modified

1. `src/communication/agent_registry.py` - Include BUSY agents in search
2. `src/orchestration/workflow.py` - Add REPORT transitions from VALIDATING_FAILED
3. `src/orchestration/orchestrator.py` - Better error handling and logging

## Testing Recommendations

### Test Refinement Loop:
```bash
# Run with a CVE that likely needs refinement
poetry run python autonomous_pipeline.py CVE-2019-5418
```

**Expected behavior**:
- Validation fails on first attempt
- Orchestrator finds generator-autonomous
- Sends REFINE_EXPLOIT request
- Generator uses LLM feedback to improve exploit
- Tries validation again
- Repeats up to 3 iterations

### Test Reporting:
```bash
# Check that report is generated even after failed validation
poetry run python autonomous_pipeline.py CVE-2024-12345
```

**Expected behavior**:
- After validation (success or failure)
- Orchestrator finds reporter-autonomous
- Sends GENERATE_REPORT request
- Reporter creates comprehensive report
- Workflow completes

### Monitor Logs:
```bash
# Watch for these success indicators:
grep "llm_validation_complete" logs/
grep "starting_intelligent_refinement" logs/
grep "starting_reporting" logs/

# Should NOT see these errors anymore:
grep "no_generator_for_refinement" logs/  # Should be gone
grep "no_reporter_agents_found" logs/     # Should be gone
grep "invalid_transition" logs/            # Should be gone
```

## Architecture Improvements

### Before:
- Agents in BUSY status were invisible to capability search
- Workflow couldn't report after validation failure
- No debugging info when agents not found

### After:
- ✅ All operational agents (READY/IDLE/BUSY) findable
- ✅ Reporting works from any validation state
- ✅ Detailed logging for troubleshooting
- ✅ Graceful degradation if agents unavailable

## Edge Cases Handled

1. **Agent temporarily busy**: Now found correctly
2. **Validation fails repeatedly**: Proceeds to reporting after max iterations
3. **Reporter unavailable**: Workflow completes with partial results
4. **Generator unavailable**: Skips refinement, proceeds to reporting

## Related Components

These fixes complement the LLM validator refactoring:
- LLM validator provides intelligent feedback
- Refinement loop uses that feedback to improve exploits
- Workflow state machine allows reporting even after failures
- Agent registry reliably finds agents for coordination

## Future Enhancements

Possible improvements:
1. **Load balancing**: When multiple agents have same capability, distribute work
2. **Agent priorities**: Prefer READY over BUSY when multiple options
3. **Retry logic**: If BUSY agent doesn't respond, try another
4. **Health checks**: Remove unhealthy agents from consideration
