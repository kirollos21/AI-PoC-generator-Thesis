"""
Configuration management for POC Generator.

This module uses Pydantic Settings for type-safe configuration
with environment variable support.
"""

from typing import Optional
from pathlib import Path

from pydantic import Field, PostgresDsn, RedisDsn, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    """Database configuration."""

    model_config = SettingsConfigDict(
        env_prefix="POSTGRES_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    user: str = Field(default="pocgen", description="PostgreSQL username")
    password: str = Field(default="pocgen_dev_password", description="PostgreSQL password")
    host: str = Field(default="localhost", description="PostgreSQL host")
    port: int = Field(default=5432, description="PostgreSQL port")
    db: str = Field(default="poc_generator", description="Database name")

    @property
    def url(self) -> str:
        """Get database URL."""
        return f"postgresql://{self.user}:{self.password}@{self.host}:{self.port}/{self.db}"

    @property
    def async_url(self) -> str:
        """Get async database URL."""
        return f"postgresql+asyncpg://{self.user}:{self.password}@{self.host}:{self.port}/{self.db}"


class RedisSettings(BaseSettings):
    """Redis configuration."""

    model_config = SettingsConfigDict(
        env_prefix="REDIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = Field(default="localhost", description="Redis host")
    port: int = Field(default=6379, description="Redis port")
    password: Optional[str] = Field(default=None, description="Redis password")
    db: int = Field(default=0, description="Redis database number")

    @property
    def url(self) -> str:
        """Get Redis URL."""
        if self.password:
            return f"redis://:{self.password}@{self.host}:{self.port}/{self.db}"
        return f"redis://{self.host}:{self.port}/{self.db}"


class LLMSettings(BaseSettings):
    """LLM provider configuration."""

    model_config = SettingsConfigDict(
        env_prefix="LLM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # OpenAI
    openai_api_key: Optional[str] = Field(default=None, description="OpenAI API key")
    openai_model: str = Field(default="gpt-4-turbo-preview", description="OpenAI model name")
    openai_temperature: float = Field(default=0.1, description="OpenAI temperature")
    openai_max_tokens: int = Field(default=4096, description="OpenAI max tokens")

    # Anthropic
    anthropic_api_key: Optional[str] = Field(default=None, description="Anthropic API key")
    anthropic_model: str = Field(default="claude-3-5-sonnet-20241022", description="Anthropic model")
    anthropic_temperature: float = Field(default=0.1, description="Anthropic temperature")
    anthropic_max_tokens: int = Field(default=4096, description="Anthropic max tokens")

    # Provider selection
    primary_provider: str = Field(default="anthropic", description="Primary LLM provider")
    fallback_provider: str = Field(default="anthropic", description="Fallback LLM provider")

    # Rate limiting
    requests_per_second: int = Field(default=10, description="Max requests per second")
    max_retries: int = Field(default=5, description="Max retry attempts")
    retry_delay: float = Field(default=1.0, description="Initial retry delay in seconds")

    @field_validator("primary_provider", "fallback_provider")
    @classmethod
    def validate_provider(cls, v: str) -> str:
        """Validate provider name."""
        valid_providers = ["openai", "anthropic", "ollama"]
        if v not in valid_providers:
            raise ValueError(f"Provider must be one of {valid_providers}")
        return v


class DockerSettings(BaseSettings):
    """Docker configuration."""

    model_config = SettingsConfigDict(
        env_prefix="DOCKER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Connection
    base_url: str = Field(default="unix://var/run/docker.sock", description="Docker daemon URL")

    # Resource limits
    max_concurrent_containers: int = Field(default=10, description="Max concurrent containers")
    cpu_limit: float = Field(default=1.0, description="CPU limit per container (cores)")
    memory_limit: str = Field(default="512m", description="Memory limit per container")
    timeout: int = Field(default=300, description="Container timeout in seconds")
    disk_limit: str = Field(default="1g", description="Disk limit per container")

    # Network
    network_name: str = Field(default="poc-sandbox", description="Docker network name")
    network_driver: str = Field(default="bridge", description="Network driver")

    # Cleanup
    auto_cleanup: bool = Field(default=True, description="Auto cleanup containers")
    cleanup_delay: int = Field(default=10, description="Delay before cleanup in seconds")


class ValidationSettings(BaseSettings):
    """Validation configuration."""

    model_config = SettingsConfigDict(
        env_prefix="VALIDATION_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Mandatory validation
    mandatory_validation: bool = Field(default=True, description="Make validation mandatory (fail if unavailable)")
    fail_on_validation_error: bool = Field(default=False, description="Fail workflow if validation execution fails")

    # Network configuration
    network_mode: str = Field(default="bridge", description="Docker network mode (none, bridge, host)")
    allow_external_network: bool = Field(default=False, description="Allow external network access")
    target_network_name: str = Field(default="poc-validation-network", description="Validation network name")

    # Target configuration
    default_target_url: str = Field(default="http://dvwa:80", description="Default target URL")

    # Execution settings
    execution_timeout: int = Field(default=300, description="Exploit execution timeout in seconds")
    pre_validation_checks: bool = Field(default=True, description="Run pre-validation checks")
    post_validation_analysis: bool = Field(default=True, description="Run post-validation analysis")

    # Enhanced monitoring
    enable_enhanced_monitoring: bool = Field(default=True, description="Enable enhanced monitoring")
    monitor_network: bool = Field(default=True, description="Monitor network traffic")
    monitor_filesystem: bool = Field(default=True, description="Monitor filesystem changes")
    monitor_processes: bool = Field(default=True, description="Monitor process activity")

    # Success criteria
    min_success_score: float = Field(default=0.5, description="Minimum success score (0.0-1.0)")

    # Refinement loop
    enable_auto_refinement: bool = Field(default=True, description="Auto-refine on validation failure")
    max_refinement_iterations: int = Field(default=3, description="Max refinement attempts")

    # Feedback loop configuration
    feedback_loop_enabled: bool = Field(
        default=True,
        description="Enable sophisticated feedback loop with failure analysis"
    )
    feedback_max_iterations: int = Field(
        default=5,
        description="Maximum refinement iterations with feedback loop"
    )
    feedback_min_improvement: float = Field(
        default=0.1,
        description="Minimum score improvement to continue refinement (plateau detection)"
    )

    # Vulnerable target images
    target_images: dict = Field(
        default_factory=lambda: {
            "sqli": "vulnerables/web-dvwa:latest",
            "xss": "vulnerables/web-dvwa:latest",
            "rce": "ubuntu:20.04",
            "path_traversal": "nginx:alpine",
            "ssrf": "ubuntu:20.04",
            "default": "ubuntu:20.04"
        },
        description="Docker images for different vulnerability types"
    )


class ScraperSettings(BaseSettings):
    """Web scraper configuration."""

    model_config = SettingsConfigDict(
        env_prefix="SCRAPER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # API keys
    nvd_api_key: Optional[str] = Field(default=None, description="NVD API key")
    github_token: Optional[str] = Field(default=None, description="GitHub personal access token")

    # Rate limiting
    nvd_requests_per_second: int = Field(default=5, description="NVD API rate limit")
    github_requests_per_hour: int = Field(default=5000, description="GitHub API rate limit")

    # Timeouts
    http_timeout: int = Field(default=30, description="HTTP request timeout in seconds")
    page_load_timeout: int = Field(default=60, description="Page load timeout in seconds")

    # Retries
    max_retries: int = Field(default=3, description="Max retry attempts")
    retry_delay: float = Field(default=2.0, description="Retry delay in seconds")

    # User agent
    user_agent: str = Field(
        default="POC-Generator/0.1.0 (Security Research)",
        description="User agent string",
    )


class AnalyzerSettings(BaseSettings):
    """Analyzer configuration."""

    model_config = SettingsConfigDict(
        env_prefix="ANALYZER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # VFFinder integration (ASE'24 research paper approach)
    enable_vffinder: bool = Field(
        default=True,
        description="Enable VFFinder for advanced vulnerability analysis (25% accuracy improvement)"
    )
    vffinder_use_examples: bool = Field(
        default=True,
        description="Use few-shot learning with CVE examples (14.2% accuracy improvement)"
    )
    vffinder_use_callgraph: bool = Field(
        default=True,
        description="Enable call graph analysis with entity propagation (10.8% accuracy improvement)"
    )
    enable_taint_analysis: bool = Field(
        default=True,
        description="Enable lightweight source-to-sink taint analysis for precise data flow tracking"
    )
    vffinder_multi_file: bool = Field(
        default=True,
        description="Enable multi-file analysis for complex vulnerabilities"
    )
    vffinder_max_description_chars: int = Field(
        default=3000,
        description="Maximum CVE description length for VFFinder"
    )
    vffinder_max_source_code_chars: int = Field(
        default=8000,
        description="Maximum source code length for VFFinder"
    )

    # General analyzer settings
    timeout: int = Field(default=300, description="Analysis timeout in seconds")
    require_source_code: bool = Field(
        default=False,
        description="Require source code for analysis (fail if unavailable)"
    )


class AgentSettings(BaseSettings):
    """Agent configuration."""

    model_config = SettingsConfigDict(
        env_prefix="AGENT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Refinement
    max_refinement_iterations: int = Field(default=3, description="Max exploit refinement iterations")

    # Timeouts
    agent_timeout: int = Field(default=600, description="Agent timeout in seconds")

    # Agentic exploit generation (two-tier architecture)
    enable_agentic_generation: bool = Field(
        default=True,
        description="Use multi-turn agentic LLM loop for exploit generation",
    )
    agentic_max_steps: int = Field(
        default=15,
        description="Max LLM turns per inner agentic loop session",
    )
    agentic_total_timeout: int = Field(
        default=600,
        description="Total timeout (seconds) for one agentic session",
    )

    # Observability
    enable_langsmith: bool = Field(default=False, description="Enable LangSmith tracing")
    langsmith_api_key: Optional[str] = Field(default=None, description="LangSmith API key")
    langsmith_project: str = Field(default="poc-generator", description="LangSmith project name")


class LoggingSettings(BaseSettings):
    """Logging configuration."""

    model_config = SettingsConfigDict(
        env_prefix="LOG_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    level: str = Field(default="INFO", description="Log level")
    format: str = Field(default="json", description="Log format (json or console)")
    output: str = Field(default="stdout", description="Log output (stdout or file)")
    file_path: Optional[Path] = Field(default=None, description="Log file path")

    @field_validator("level")
    @classmethod
    def validate_level(cls, v: str) -> str:
        """Validate log level."""
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"Log level must be one of {valid_levels}")
        return v_upper


class Settings(BaseSettings):
    """Main application settings."""

    model_config = SettingsConfigDict(
        env_file=str(Path(__file__).parent.parent.parent / ".env"),  # Absolute path to .env
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = Field(default="POC Generator", description="Application name")
    app_version: str = Field(default="0.1.0", description="Application version")
    debug: bool = Field(default=False, description="Debug mode")
    environment: str = Field(default="development", description="Environment (development/production)")

    # Paths
    base_dir: Path = Field(default_factory=lambda: Path(__file__).parent.parent.parent)
    output_dir: Path = Field(default_factory=lambda: Path("outputs"), description="Output directory")
    reports_dir: Path = Field(default_factory=lambda: Path("reports"), description="Reports directory")
    cache_dir: Path = Field(default_factory=lambda: Path(".cache"), description="Cache directory")

    # Component settings
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    docker: DockerSettings = Field(default_factory=DockerSettings)
    validation: ValidationSettings = Field(default_factory=ValidationSettings)
    scraper: ScraperSettings = Field(default_factory=ScraperSettings)
    analyzer: AnalyzerSettings = Field(default_factory=AnalyzerSettings)
    agent: AgentSettings = Field(default_factory=AgentSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)

    def __init__(self, **kwargs):
        """Initialize settings and create directories."""
        super().__init__(**kwargs)
        self._create_directories()

    def _create_directories(self) -> None:
        """Create necessary directories if they don't exist."""
        for dir_path in [self.output_dir, self.reports_dir, self.cache_dir]:
            dir_path.mkdir(parents=True, exist_ok=True)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        """Validate environment name."""
        valid_envs = ["development", "staging", "production"]
        if v not in valid_envs:
            raise ValueError(f"Environment must be one of {valid_envs}")
        return v


# Global settings instance
settings = Settings()
