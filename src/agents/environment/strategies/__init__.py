"""
Provisioning strategies.

Each strategy produces an EnvironmentSpec from a CVEEnvIntel. The
provisioner tries strategies in configured order and escalates when
refinement plateaus.
"""

from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.strategies.llm_synth import LLMSynthStrategy
from src.agents.environment.strategies.override import OverrideStrategy
from src.agents.environment.strategies.poc_import import PoCImportStrategy
from src.agents.environment.strategies.registry_image import RegistryImageStrategy
from src.agents.environment.strategies.source_build import SourceBuildStrategy
from src.agents.environment.strategies.vulhub import VulhubStrategy

__all__ = [
    "LLMSynthStrategy",
    "OverrideStrategy",
    "PoCImportStrategy",
    "RegistryImageStrategy",
    "SourceBuildStrategy",
    "Strategy",
    "StrategyContext",
    "VulhubStrategy",
]
