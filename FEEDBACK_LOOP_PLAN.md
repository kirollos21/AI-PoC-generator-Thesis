# Feedback Loop Implementation Plan

## Overview

Implement an intelligent, dynamic closed-loop system that enables specialized exploit agents to learn from failed attempts and iteratively regenerate improved exploits using execution logs and validation feedback.

---

## Current State Analysis

### What Exists
1. **Exploit Generation**: BaseExploitAgent with LLM-based generation
2. **Execution**: ValidatorAgent captures stdout, stderr, exit_code, success_keywords
3. **Unused Refinement**: `ExploitLLMClient.refine_exploit()` method exists but not integrated
4. **One-shot Generation**: Exploits are generated once with no retry mechanism

### Gap Analysis
- No iterative retry after failure
- No structured failure categorization
- No feedback prompt construction
- No learning from execution patterns
- No history tracking across attempts

---

## Proposed Architecture

### Core Components

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         FEEDBACK LOOP SYSTEM                                 │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ┌──────────────┐     ┌──────────────┐     ┌──────────────┐                │
│   │   Generate   │────▶│   Execute    │────▶│   Validate   │                │
│   │   Exploit    │     │   Exploit    │     │   Result     │                │
│   └──────────────┘     └──────────────┘     └──────────────┘                │
│          ▲                                          │                        │
│          │                                          ▼                        │
│          │                                  ┌──────────────┐                │
│          │                                  │   Success?   │                │
│          │                                  └──────────────┘                │
│          │                                    │         │                    │
│          │                              NO    │         │  YES               │
│          │                                    ▼         ▼                    │
│          │                            ┌──────────┐  ┌──────────┐            │
│          │                            │ Analyze  │  │  DONE    │            │
│          │                            │ Failure  │  │  Return  │            │
│          │                            └──────────┘  └──────────┘            │
│          │                                    │                              │
│          │                                    ▼                              │
│          │                            ┌──────────────┐                      │
│          │                            │ Build        │                      │
│          │                            │ Feedback     │                      │
│          │                            │ Context      │                      │
│          │                            └──────────────┘                      │
│          │                                    │                              │
│          │                                    ▼                              │
│          │                            ┌──────────────┐                      │
│          │                            │ Max Retries? │                      │
│          │                            └──────────────┘                      │
│          │                                    │                              │
│          │                              NO    │                              │
│          └────────────────────────────────────┘                              │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Implementation Details

### 1. ExecutionFeedback Data Structure

**File**: `src/agents/specialized_exploits/feedback_loop.py`

```python
@dataclass
class ExecutionFeedback:
    """Captures detailed execution results for feedback."""

    # Execution results
    exit_code: int
    stdout: str
    stderr: str
    execution_time: float

    # Success analysis
    success: bool
    success_indicators_found: List[str]
    expected_indicators: List[str]

    # Error categorization
    error_type: ErrorType  # syntax, runtime, logic, network, timeout, partial
    error_message: str
    error_location: Optional[str]  # line number or function if identifiable

    # Context
    target_url: str
    http_status: Optional[int]
    response_snippet: Optional[str]

    # Attempt tracking
    attempt_number: int
    previous_attempts: List['AttemptSummary']
```

### 2. Error Categorization System

**ErrorType Enum**:
```python
class ErrorType(Enum):
    SYNTAX_ERROR = "syntax"        # Python/code syntax issues
    IMPORT_ERROR = "import"        # Missing dependencies
    RUNTIME_ERROR = "runtime"      # Exceptions during execution
    NETWORK_ERROR = "network"      # Connection failures
    TIMEOUT_ERROR = "timeout"      # Execution timeout
    AUTH_ERROR = "authentication"  # Target auth issues
    LOGIC_ERROR = "logic"          # Wrong payload/technique
    PARTIAL_SUCCESS = "partial"    # Some indicators found
    UNKNOWN = "unknown"
```

**FailureAnalyzer Class**:
```python
class FailureAnalyzer:
    """Analyzes execution results to categorize failures."""

    def analyze(self, feedback: ExecutionFeedback) -> FailureAnalysis:
        """
        Categorize the failure and provide actionable insights.

        Returns:
            FailureAnalysis with:
            - error_type: Categorized error
            - root_cause: Likely root cause
            - suggestions: List of improvement suggestions
            - retry_recommended: Whether retry is likely to help
            - focus_areas: Specific areas to improve
        """
```

### 3. FeedbackPromptBuilder

**Purpose**: Constructs targeted prompts based on failure type

```python
class FeedbackPromptBuilder:
    """Builds LLM prompts incorporating execution feedback."""

    def build_refinement_prompt(
        self,
        original_code: str,
        feedback: ExecutionFeedback,
        analysis: FailureAnalysis,
        attempt_history: List[AttemptSummary],
    ) -> str:
        """
        Build a prompt that:
        1. Shows original code
        2. Explains what went wrong (error type + message)
        3. Shows execution logs (stdout/stderr)
        4. Highlights what was tried before
        5. Provides specific guidance based on error type
        6. Requests targeted improvements
        """
```

**Error-Specific Prompt Templates**:

- **SYNTAX_ERROR**: Focus on fixing code structure, proper Python syntax
- **IMPORT_ERROR**: Add missing imports, use stdlib alternatives
- **NETWORK_ERROR**: Add retries, timeout handling, verify target reachability
- **LOGIC_ERROR**: Change attack vector, try different payloads, encoding bypass
- **PARTIAL_SUCCESS**: Fine-tune existing approach, adjust payload slightly
- **TIMEOUT**: Optimize code, reduce complexity, add early exit

### 4. IterativeExploitGenerator

**File**: `src/agents/specialized_exploits/iterative_generator.py`

```python
class IterativeExploitGenerator:
    """
    Manages the feedback loop for exploit generation.

    Coordinates between generation, execution, and refinement
    to iteratively improve exploits.
    """

    def __init__(
        self,
        max_iterations: int = 5,
        min_improvement_threshold: float = 0.1,
        llm_provider: str = "anthropic",
    ):
        self.max_iterations = max_iterations
        self.min_improvement_threshold = min_improvement_threshold
        self.failure_analyzer = FailureAnalyzer()
        self.prompt_builder = FeedbackPromptBuilder()
        self.attempt_history: List[AttemptSummary] = []

    async def generate_with_feedback(
        self,
        context: ExploitGenerationContext,
        executor: Callable,  # Function to execute exploit
        validator: Callable,  # Function to validate results
    ) -> FeedbackLoopResult:
        """
        Main entry point for iterative exploit generation.

        Args:
            context: Initial generation context
            executor: Async function that executes the exploit
            validator: Async function that validates execution results

        Returns:
            FeedbackLoopResult with:
            - final_exploit: Best exploit code
            - success: Whether exploitation succeeded
            - iterations: Number of iterations taken
            - attempt_history: Full history of attempts
            - improvement_trajectory: How each attempt improved
        """

        for iteration in range(self.max_iterations):
            # Generate/refine exploit
            if iteration == 0:
                exploit = self._initial_generation(context)
            else:
                exploit = self._refine_exploit(
                    context,
                    current_exploit,
                    feedback,
                    analysis,
                )

            # Execute exploit
            execution_result = await executor(exploit)

            # Validate results
            validation_result = await validator(execution_result)

            # Check success
            if validation_result.success:
                return FeedbackLoopResult(
                    success=True,
                    final_exploit=exploit,
                    iterations=iteration + 1,
                    attempt_history=self.attempt_history,
                )

            # Analyze failure
            feedback = self._build_feedback(execution_result, validation_result)
            analysis = self.failure_analyzer.analyze(feedback)

            # Check if retry is worthwhile
            if not analysis.retry_recommended:
                break

            # Check for improvement plateau
            if self._detect_plateau():
                break

            current_exploit = exploit

        return FeedbackLoopResult(
            success=False,
            final_exploit=self._get_best_attempt(),
            iterations=len(self.attempt_history),
            attempt_history=self.attempt_history,
        )
```

### 5. Integration Points

**A. BaseExploitAgent Enhancement**:

```python
class BaseExploitAgent:
    def generate_exploit_with_feedback(
        self,
        context: ExploitGenerationContext,
        executor: Callable,
        validator: Callable,
        max_iterations: int = 5,
    ) -> Dict[str, Any]:
        """
        Generate exploit with iterative feedback loop.
        """
        generator = IterativeExploitGenerator(
            max_iterations=max_iterations,
            llm_provider=self.llm_provider,
        )

        result = await generator.generate_with_feedback(
            context=context,
            executor=executor,
            validator=validator,
        )

        return {
            "success": result.success,
            "exploit": {"code": result.final_exploit},
            "iterations": result.iterations,
            "feedback_loop_used": True,
            "attempt_history": result.attempt_history,
        }
```

**B. Orchestrator Enhancement**:

```python
class ExploitOrchestrator:
    def generate_exploit_with_validation(
        self,
        cve_id: str,
        description: str,
        target_url: str,
        docker_image: Optional[str] = None,
        max_iterations: int = 5,
    ) -> Dict[str, Any]:
        """
        Generate and validate exploit with feedback loop.

        This method:
        1. Sets up vulnerable Docker environment
        2. Generates initial exploit
        3. Executes against target
        4. Validates results
        5. If failed, refines and retries
        6. Returns best result with full history
        """
```

**C. Demo Pipeline Enhancement**:

Add optional `--feedback-loop` flag to `demo_full_pipeline.py`:

```python
if args.feedback_loop:
    result = orchestrator.generate_exploit_with_validation(
        cve_id=cve_id,
        description=description,
        target_url=target_url,
        max_iterations=args.max_iterations or 5,
    )
else:
    # Original one-shot generation
    result = orchestrator.generate_exploit(...)
```

---

## File Structure

```
src/agents/specialized_exploits/
├── feedback_loop/
│   ├── __init__.py
│   ├── models.py              # ExecutionFeedback, FailureAnalysis, AttemptSummary
│   ├── failure_analyzer.py    # FailureAnalyzer class
│   ├── prompt_builder.py      # FeedbackPromptBuilder class
│   ├── iterative_generator.py # IterativeExploitGenerator class
│   └── utils.py               # Helper functions
```

---

## Implementation Phases

### Phase 1: Core Data Structures
1. Create `feedback_loop/models.py` with all dataclasses
2. Implement `ErrorType` enum with categorization patterns
3. Add `AttemptSummary` for tracking history

### Phase 2: Failure Analysis
1. Implement `FailureAnalyzer` with pattern matching
2. Add error-specific detection (regex patterns for Python errors, etc.)
3. Create suggestion generators for each error type

### Phase 3: Prompt Builder
1. Implement `FeedbackPromptBuilder` base
2. Add error-type-specific templates
3. Include attempt history formatting

### Phase 4: Iterative Generator
1. Implement `IterativeExploitGenerator` main loop
2. Add plateau detection
3. Implement improvement tracking
4. Add best-attempt selection

### Phase 5: Integration
1. Add `generate_exploit_with_feedback` to BaseExploitAgent
2. Update Orchestrator with validation loop
3. Add `--feedback-loop` flag to demo pipeline
4. Update logging for iteration tracking

### Phase 6: Testing & Refinement
1. Test with known CVEs
2. Tune max_iterations and thresholds
3. Add metrics collection
4. Document usage

---

## Configuration Options

```python
@dataclass
class FeedbackLoopConfig:
    """Configuration for the feedback loop system."""

    # Iteration control
    max_iterations: int = 5
    min_improvement_threshold: float = 0.1

    # Timeout settings
    execution_timeout: int = 60  # seconds
    total_timeout: int = 600     # seconds for entire loop

    # Retry logic
    retry_on_network_error: bool = True
    retry_on_timeout: bool = True
    retry_on_partial_success: bool = True
    skip_retry_on_auth_error: bool = True

    # Prompt settings
    include_full_history: bool = False  # Include all previous attempts
    include_last_n_attempts: int = 2    # Or just last N
    max_log_length: int = 2000          # Truncate logs in prompt

    # Learning
    store_attempts_in_db: bool = True
    use_similar_cve_examples: bool = True
```

---

## Success Metrics

1. **Iteration Efficiency**: Average iterations to success
2. **Success Rate Improvement**: % increase vs one-shot
3. **Error Recovery Rate**: % of initially failed exploits that succeed after feedback
4. **Time to Success**: Total time including retries
5. **Plateau Detection Accuracy**: How often we correctly stop vs continue

---

## Example Flow

```
Iteration 1:
  - Generate: LLM creates initial exploit
  - Execute: Run against target
  - Result: ImportError - 'requests' not found
  - Analysis: IMPORT_ERROR, suggest using urllib instead

Iteration 2:
  - Refine: LLM fixes import, uses urllib
  - Execute: Run against target
  - Result: ConnectionError - target not responding
  - Analysis: NETWORK_ERROR, add retry logic

Iteration 3:
  - Refine: LLM adds retries and timeout handling
  - Execute: Run against target
  - Result: 200 OK but no success indicator
  - Analysis: LOGIC_ERROR, payload blocked by WAF

Iteration 4:
  - Refine: LLM adds encoding bypass technique
  - Execute: Run against target
  - Result: Found "root:x:0:0" in response
  - Analysis: SUCCESS!

Total: 4 iterations, exploit working
```

---

## Summary

This implementation creates a closed-loop system that:

1. **Captures Rich Feedback**: Execution logs, errors, partial successes
2. **Analyzes Failures Intelligently**: Categorizes errors and suggests fixes
3. **Builds Targeted Prompts**: Error-specific refinement guidance
4. **Iterates Efficiently**: Stops when appropriate (success, plateau, max retries)
5. **Tracks History**: Maintains attempt history for learning
6. **Integrates Seamlessly**: Works with existing agent architecture
