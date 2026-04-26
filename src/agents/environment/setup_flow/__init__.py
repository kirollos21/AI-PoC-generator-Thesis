"""
Post-boot setup flow executor.

Sits between `compose up` and the readiness probe. Executes a typed
sequence of HTTP + docker-exec actions to drive install wizards, DB
creation, module installs, and admin-user creation so that the CVE's
vulnerable surface actually exists before the probe runs.

Public surface:

- SetupFlowRunner — orchestrates the flow, returns SetupFlowResult
- SetupAction (and subclasses) — typed actions the LLM is allowed to emit
- SetupFlowResult, StepOutcome — execution results for diagnostics
"""

from src.agents.environment.setup_flow.executor import (
    ExecuteArgs,
    ExecutionReport,
    SetupFlowExecutor,
)
from src.agents.environment.setup_flow.generator import (
    GeneratorResult,
    SetupFlowGenerator,
)
from src.agents.environment.setup_flow.models import (
    DockerExec,
    ExtractSpec,
    HttpRequest,
    SetupAction,
    SetupFlowError,
    SetupFlowResult,
    Sleep,
    StepOutcome,
    StepStatus,
    StoreCredential,
    WaitForExec,
    WaitForHttp,
)

__all__ = [
    "DockerExec",
    "ExecuteArgs",
    "ExecutionReport",
    "ExtractSpec",
    "GeneratorResult",
    "HttpRequest",
    "SetupAction",
    "SetupFlowError",
    "SetupFlowExecutor",
    "SetupFlowGenerator",
    "SetupFlowResult",
    "Sleep",
    "StepOutcome",
    "StepStatus",
    "StoreCredential",
    "WaitForExec",
    "WaitForHttp",
]
