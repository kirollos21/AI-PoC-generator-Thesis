"""
LLM-driven environment provisioning subsystem.

Takes a CVE ID and produces a ready EnvironmentHandle via a
closed-loop agent with a strategy portfolio (vulhub, registry images,
LLM synthesis) and a repair loop that diagnoses failures and refines.
"""

from src.agents.environment.models import (
    AttemptOutcome,
    CVEEnvIntel,
    EnvFailureDiagnosis,
    EnvFailureType,
    EnvironmentHandle,
    EnvironmentSpec,
    ProbeResult,
    ProvisionBudget,
    StrategyName,
)

__all__ = [
    "AttemptOutcome",
    "CVEEnvIntel",
    "EnvFailureDiagnosis",
    "EnvFailureType",
    "EnvironmentHandle",
    "EnvironmentSpec",
    "ProbeResult",
    "ProvisionBudget",
    "StrategyName",
]
