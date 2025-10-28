"""
Prometheus metrics for the POC Generator system.

This module exports detailed metrics in Prometheus format for monitoring
system performance, workflow progress, and business metrics.
"""

import time
from typing import Optional
from prometheus_client import (
    Counter,
    Gauge,
    Histogram,
    Summary,
    CollectorRegistry,
    generate_latest,
    CONTENT_TYPE_LATEST,
)
from prometheus_client.multiprocess import MultiProcessCollector
import psutil
import asyncio
from ..config.settings import get_settings
from ..utils.logging import get_logger

logger = get_logger(__name__)

# Create registry
registry = CollectorRegistry()

# =======================
# Request Metrics
# =======================

request_count = Counter(
    "poc_generator_requests_total",
    "Total number of HTTP requests",
    ["method", "endpoint", "status_code"],
    registry=registry,
)

request_duration = Histogram(
    "poc_generator_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "endpoint"],
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=registry,
)

# =======================
# Workflow Metrics
# =======================

workflow_count = Counter(
    "poc_generator_workflows_total",
    "Total number of workflows",
    ["status"],  # success, failed, cancelled
    registry=registry,
)

workflow_duration = Histogram(
    "poc_generator_workflow_duration_seconds",
    "Workflow duration in seconds",
    ["status"],
    buckets=(10, 30, 60, 120, 300, 600, 1800, 3600),
    registry=registry,
)

active_workflows = Gauge(
    "poc_generator_active_workflows",
    "Number of currently active workflows",
    registry=registry,
)

workflow_queue_size = Gauge(
    "poc_generator_workflow_queue_size",
    "Number of workflows in queue",
    ["priority"],
    registry=registry,
)

# =======================
# Exploit Generation Metrics
# =======================

exploits_generated = Counter(
    "poc_generator_exploits_generated_total",
    "Total number of exploits generated",
    ["vulnerability_type"],
    registry=registry,
)

exploit_generation_strategy = Counter(
    "poc_generator_exploit_strategy_total",
    "Exploit generation strategy used",
    ["strategy"],  # template, pattern, llm
    registry=registry,
)

# =======================
# Validation Metrics
# =======================

validations_total = Counter(
    "poc_generator_validations_total",
    "Total number of exploit validations",
    ["result"],  # success, failure
    registry=registry,
)

validation_duration = Histogram(
    "poc_generator_validation_duration_seconds",
    "Validation duration in seconds",
    buckets=(1, 5, 10, 30, 60, 120, 300),
    registry=registry,
)

# =======================
# Agent Health Metrics
# =======================

agent_health = Gauge(
    "poc_generator_agent_health",
    "Agent health status (1=healthy, 0=unhealthy)",
    ["agent"],  # scraper, analyzer, generator, validator, reporter
    registry=registry,
)

agent_message_queue_depth = Gauge(
    "poc_generator_agent_message_queue_depth",
    "Number of messages in agent queue",
    ["agent"],
    registry=registry,
)

agent_processing_time = Histogram(
    "poc_generator_agent_processing_seconds",
    "Agent message processing time",
    ["agent"],
    buckets=(0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0),
    registry=registry,
)

# =======================
# Environment & Cache Metrics
# =======================

cached_environments = Gauge(
    "poc_generator_cached_environments",
    "Number of cached Docker environments",
    ["template"],
    registry=registry,
)

cache_hit_rate = Summary(
    "poc_generator_cache_hit_rate",
    "Cache hit rate percentage",
    registry=registry,
)

environment_creation_time = Histogram(
    "poc_generator_environment_creation_seconds",
    "Environment creation time",
    ["cached"],  # true, false
    buckets=(0.1, 1.0, 5.0, 10.0, 30.0, 60.0, 120.0),
    registry=registry,
)

# =======================
# Database Metrics
# =======================

database_connections = Gauge(
    "poc_generator_database_connections",
    "Number of database connections",
    ["state"],  # active, idle
    registry=registry,
)

database_query_duration = Histogram(
    "poc_generator_database_query_duration_seconds",
    "Database query duration",
    ["operation"],  # select, insert, update, delete
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0),
    registry=registry,
)

# =======================
# Redis Metrics
# =======================

redis_commands = Counter(
    "poc_generator_redis_commands_total",
    "Total Redis commands",
    ["command"],
    registry=registry,
)

redis_command_duration = Histogram(
    "poc_generator_redis_command_duration_seconds",
    "Redis command duration",
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1),
    registry=registry,
)

# =======================
# LLM API Metrics
# =======================

llm_api_calls = Counter(
    "poc_generator_llm_api_calls_total",
    "Total LLM API calls",
    ["provider", "model"],  # openai/anthropic, gpt-4/claude-3
    registry=registry,
)

llm_api_duration = Histogram(
    "poc_generator_llm_api_duration_seconds",
    "LLM API call duration",
    ["provider"],
    buckets=(1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0),
    registry=registry,
)

llm_tokens_used = Counter(
    "poc_generator_llm_tokens_total",
    "Total LLM tokens used",
    ["provider", "token_type"],  # prompt, completion
    registry=registry,
)

llm_cost = Counter(
    "poc_generator_llm_cost_usd",
    "Total LLM API cost in USD",
    ["provider"],
    registry=registry,
)

# =======================
# Resource Metrics
# =======================

cpu_usage = Gauge(
    "poc_generator_cpu_usage_percent",
    "CPU usage percentage",
    registry=registry,
)

memory_usage = Gauge(
    "poc_generator_memory_usage_bytes",
    "Memory usage in bytes",
    registry=registry,
)

disk_usage = Gauge(
    "poc_generator_disk_usage_bytes",
    "Disk usage in bytes",
    ["path"],
    registry=registry,
)

docker_containers = Gauge(
    "poc_generator_docker_containers",
    "Number of Docker containers",
    ["state"],  # running, stopped
    registry=registry,
)

# =======================
# Business Metrics
# =======================

cves_processed = Counter(
    "poc_generator_cves_processed_total",
    "Total CVEs processed",
    ["severity"],  # critical, high, medium, low
    registry=registry,
)

exploit_success_rate = Summary(
    "poc_generator_exploit_success_rate",
    "Exploit generation success rate percentage",
    registry=registry,
)

pattern_reuse_rate = Summary(
    "poc_generator_pattern_reuse_rate",
    "Pattern reuse rate percentage",
    registry=registry,
)

vulnerability_types_processed = Counter(
    "poc_generator_vulnerability_types_total",
    "Vulnerability types processed",
    ["vuln_type"],  # SQLi, XSS, RCE, etc.
    registry=registry,
)


class PrometheusMetrics:
    """
    Prometheus metrics manager.

    Provides methods to update metrics and expose them for Prometheus scraping.
    """

    def __init__(self):
        self.registry = registry
        self._resource_update_task: Optional[asyncio.Task] = None

    async def start(self):
        """Start background tasks for metrics collection."""
        logger.info("Starting Prometheus metrics collection")
        self._resource_update_task = asyncio.create_task(
            self._update_resource_metrics()
        )

    async def stop(self):
        """Stop background tasks."""
        if self._resource_update_task:
            self._resource_update_task.cancel()
            try:
                await self._resource_update_task
            except asyncio.CancelledError:
                pass
        logger.info("Stopped Prometheus metrics collection")

    async def _update_resource_metrics(self):
        """Continuously update system resource metrics."""
        while True:
            try:
                # CPU usage
                cpu_percent = psutil.cpu_percent(interval=1)
                cpu_usage.set(cpu_percent)

                # Memory usage
                memory = psutil.virtual_memory()
                memory_usage.set(memory.used)

                # Disk usage
                disk = psutil.disk_usage("/")
                disk_usage.labels(path="/").set(disk.used)

                # Sleep for 30 seconds before next update
                await asyncio.sleep(30)

            except Exception as e:
                logger.error(f"Error updating resource metrics: {e}")
                await asyncio.sleep(30)

    # =======================
    # Request Metrics Methods
    # =======================

    def record_request(
        self,
        method: str,
        endpoint: str,
        status_code: int,
        duration: float,
    ):
        """Record an HTTP request."""
        request_count.labels(
            method=method,
            endpoint=endpoint,
            status_code=status_code,
        ).inc()

        request_duration.labels(
            method=method,
            endpoint=endpoint,
        ).observe(duration)

    # =======================
    # Workflow Metrics Methods
    # =======================

    def record_workflow_start(self):
        """Record workflow start."""
        active_workflows.inc()

    def record_workflow_complete(self, status: str, duration: float):
        """Record workflow completion."""
        workflow_count.labels(status=status).inc()
        workflow_duration.labels(status=status).observe(duration)
        active_workflows.dec()

    def update_queue_size(self, priority: str, size: int):
        """Update workflow queue size."""
        workflow_queue_size.labels(priority=priority).set(size)

    # =======================
    # Exploit Generation Methods
    # =======================

    def record_exploit_generated(
        self,
        vulnerability_type: str,
        strategy: str,
    ):
        """Record exploit generation."""
        exploits_generated.labels(
            vulnerability_type=vulnerability_type
        ).inc()
        exploit_generation_strategy.labels(strategy=strategy).inc()

    # =======================
    # Validation Methods
    # =======================

    def record_validation(self, result: str, duration: float):
        """Record exploit validation."""
        validations_total.labels(result=result).inc()
        validation_duration.observe(duration)

    # =======================
    # Agent Health Methods
    # =======================

    def update_agent_health(self, agent: str, healthy: bool):
        """Update agent health status."""
        agent_health.labels(agent=agent).set(1 if healthy else 0)

    def update_agent_queue_depth(self, agent: str, depth: int):
        """Update agent message queue depth."""
        agent_message_queue_depth.labels(agent=agent).set(depth)

    def record_agent_processing(self, agent: str, duration: float):
        """Record agent processing time."""
        agent_processing_time.labels(agent=agent).observe(duration)

    # =======================
    # Cache Methods
    # =======================

    def update_cached_environments(self, template: str, count: int):
        """Update cached environment count."""
        cached_environments.labels(template=template).set(count)

    def record_cache_hit_rate(self, rate: float):
        """Record cache hit rate (0-100)."""
        cache_hit_rate.observe(rate)

    def record_environment_creation(self, cached: bool, duration: float):
        """Record environment creation time."""
        environment_creation_time.labels(
            cached="true" if cached else "false"
        ).observe(duration)

    # =======================
    # Database Methods
    # =======================

    def update_database_connections(self, active: int, idle: int):
        """Update database connection counts."""
        database_connections.labels(state="active").set(active)
        database_connections.labels(state="idle").set(idle)

    def record_database_query(self, operation: str, duration: float):
        """Record database query."""
        database_query_duration.labels(operation=operation).observe(duration)

    # =======================
    # Redis Methods
    # =======================

    def record_redis_command(self, command: str, duration: float):
        """Record Redis command."""
        redis_commands.labels(command=command).inc()
        redis_command_duration.observe(duration)

    # =======================
    # LLM API Methods
    # =======================

    def record_llm_call(
        self,
        provider: str,
        model: str,
        duration: float,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
    ):
        """Record LLM API call."""
        llm_api_calls.labels(provider=provider, model=model).inc()
        llm_api_duration.labels(provider=provider).observe(duration)
        llm_tokens_used.labels(
            provider=provider,
            token_type="prompt"
        ).inc(prompt_tokens)
        llm_tokens_used.labels(
            provider=provider,
            token_type="completion"
        ).inc(completion_tokens)
        llm_cost.labels(provider=provider).inc(cost_usd)

    # =======================
    # Business Metrics Methods
    # =======================

    def record_cve_processed(self, severity: str, vuln_type: str):
        """Record CVE processing."""
        cves_processed.labels(severity=severity.lower()).inc()
        vulnerability_types_processed.labels(vuln_type=vuln_type).inc()

    def record_success_rate(self, rate: float):
        """Record exploit success rate (0-100)."""
        exploit_success_rate.observe(rate)

    def record_pattern_reuse_rate(self, rate: float):
        """Record pattern reuse rate (0-100)."""
        pattern_reuse_rate.observe(rate)

    # =======================
    # Metrics Export
    # =======================

    def generate_metrics(self) -> bytes:
        """Generate metrics in Prometheus format."""
        return generate_latest(self.registry)

    def get_content_type(self) -> str:
        """Get Prometheus content type."""
        return CONTENT_TYPE_LATEST


# Global metrics instance
_metrics: Optional[PrometheusMetrics] = None


def get_metrics() -> PrometheusMetrics:
    """Get or create global metrics instance."""
    global _metrics
    if _metrics is None:
        _metrics = PrometheusMetrics()
    return _metrics


async def start_metrics():
    """Start metrics collection."""
    metrics = get_metrics()
    await metrics.start()


async def stop_metrics():
    """Stop metrics collection."""
    metrics = get_metrics()
    await metrics.stop()
