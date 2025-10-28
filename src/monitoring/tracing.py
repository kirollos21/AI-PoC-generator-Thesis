"""
OpenTelemetry distributed tracing for the POC Generator system.

Provides automatic instrumentation and custom span creation for
tracing requests across agents and services.
"""

from typing import Optional, Callable, Any
from contextlib import contextmanager
import asyncio
from functools import wraps

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
)
from opentelemetry.sdk.resources import Resource, SERVICE_NAME, SERVICE_VERSION
from opentelemetry.exporter.jaeger.thrift import JaegerExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
from opentelemetry.instrumentation.redis import RedisInstrumentor
from opentelemetry.trace import Status, StatusCode, Span
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from ..config.settings import get_settings
from ..utils.logging import get_logger

logger = get_logger(__name__)

# Global tracer
_tracer: Optional[trace.Tracer] = None
_tracer_provider: Optional[TracerProvider] = None


class TracingConfig:
    """Tracing configuration."""

    def __init__(self):
        settings = get_settings()
        self.enabled = getattr(settings, "TRACING_ENABLED", True)
        self.service_name = "poc-generator"
        self.service_version = "1.0.0"
        self.jaeger_endpoint = getattr(
            settings,
            "JAEGER_ENDPOINT",
            "http://localhost:14268/api/traces"
        )
        self.console_export = getattr(settings, "TRACING_CONSOLE", False)


def setup_tracing(app=None) -> None:
    """
    Set up OpenTelemetry tracing.

    Args:
        app: FastAPI application instance (for automatic instrumentation)
    """
    global _tracer, _tracer_provider

    config = TracingConfig()

    if not config.enabled:
        logger.info("Tracing is disabled")
        return

    logger.info(
        "Setting up OpenTelemetry tracing",
        service_name=config.service_name,
        jaeger_endpoint=config.jaeger_endpoint,
    )

    # Create resource with service information
    resource = Resource.create({
        SERVICE_NAME: config.service_name,
        SERVICE_VERSION: config.service_version,
    })

    # Create tracer provider
    _tracer_provider = TracerProvider(resource=resource)

    # Add Jaeger exporter
    try:
        jaeger_exporter = JaegerExporter(
            collector_endpoint=config.jaeger_endpoint,
        )
        _tracer_provider.add_span_processor(
            BatchSpanProcessor(jaeger_exporter)
        )
        logger.info("Jaeger exporter configured")
    except Exception as e:
        logger.warning(f"Failed to configure Jaeger exporter: {e}")

    # Optionally add console exporter for debugging
    if config.console_export:
        console_exporter = ConsoleSpanExporter()
        _tracer_provider.add_span_processor(
            BatchSpanProcessor(console_exporter)
        )
        logger.info("Console exporter configured")

    # Set as global tracer provider
    trace.set_tracer_provider(_tracer_provider)

    # Get tracer
    _tracer = trace.get_tracer(__name__)

    # Instrument FastAPI if provided
    if app:
        FastAPIInstrumentor.instrument_app(app)
        logger.info("FastAPI instrumentation enabled")

    # Instrument SQLAlchemy
    try:
        SQLAlchemyInstrumentor().instrument()
        logger.info("SQLAlchemy instrumentation enabled")
    except Exception as e:
        logger.warning(f"Failed to instrument SQLAlchemy: {e}")

    # Instrument Redis
    try:
        RedisInstrumentor().instrument()
        logger.info("Redis instrumentation enabled")
    except Exception as e:
        logger.warning(f"Failed to instrument Redis: {e}")

    logger.info("OpenTelemetry tracing setup complete")


def shutdown_tracing() -> None:
    """Shutdown tracing and flush remaining spans."""
    global _tracer_provider

    if _tracer_provider:
        logger.info("Shutting down tracing")
        _tracer_provider.shutdown()
        _tracer_provider = None


def get_tracer() -> trace.Tracer:
    """Get the global tracer instance."""
    global _tracer
    if _tracer is None:
        # Return a no-op tracer if tracing isn't set up
        return trace.get_tracer(__name__)
    return _tracer


@contextmanager
def trace_span(
    name: str,
    attributes: Optional[dict[str, Any]] = None,
    set_status_on_exception: bool = True,
):
    """
    Create a traced span context manager.

    Args:
        name: Span name
        attributes: Optional attributes to add to the span
        set_status_on_exception: Whether to set error status on exception

    Usage:
        with trace_span("process_cve", {"cve_id": "CVE-2023-1234"}):
            # Do work
            pass
    """
    tracer = get_tracer()

    with tracer.start_as_current_span(name) as span:
        # Add attributes if provided
        if attributes:
            for key, value in attributes.items():
                if value is not None:
                    span.set_attribute(key, str(value))

        try:
            yield span
        except Exception as e:
            if set_status_on_exception:
                span.set_status(
                    Status(StatusCode.ERROR, description=str(e))
                )
                span.record_exception(e)
            raise


def trace_async(
    span_name: Optional[str] = None,
    attributes: Optional[dict[str, Any]] = None,
):
    """
    Decorator for tracing async functions.

    Args:
        span_name: Optional custom span name (defaults to function name)
        attributes: Optional static attributes

    Usage:
        @trace_async("process_workflow")
        async def process_workflow(cve_id: str):
            # Function body
            pass
    """
    def decorator(func: Callable) -> Callable:
        name = span_name or func.__name__

        @wraps(func)
        async def wrapper(*args, **kwargs):
            tracer = get_tracer()

            with tracer.start_as_current_span(name) as span:
                # Add static attributes
                if attributes:
                    for key, value in attributes.items():
                        span.set_attribute(key, str(value))

                # Add function arguments as attributes
                if args:
                    span.set_attribute("args", str(args))
                if kwargs:
                    for key, value in kwargs.items():
                        if not key.startswith("_"):
                            span.set_attribute(
                                f"arg.{key}",
                                str(value)
                            )

                try:
                    result = await func(*args, **kwargs)
                    span.set_status(Status(StatusCode.OK))
                    return result
                except Exception as e:
                    span.set_status(
                        Status(StatusCode.ERROR, description=str(e))
                    )
                    span.record_exception(e)
                    raise

        return wrapper
    return decorator


def trace_sync(
    span_name: Optional[str] = None,
    attributes: Optional[dict[str, Any]] = None,
):
    """
    Decorator for tracing synchronous functions.

    Args:
        span_name: Optional custom span name (defaults to function name)
        attributes: Optional static attributes

    Usage:
        @trace_sync("validate_input")
        def validate_input(data: dict):
            # Function body
            pass
    """
    def decorator(func: Callable) -> Callable:
        name = span_name or func.__name__

        @wraps(func)
        def wrapper(*args, **kwargs):
            tracer = get_tracer()

            with tracer.start_as_current_span(name) as span:
                # Add static attributes
                if attributes:
                    for key, value in attributes.items():
                        span.set_attribute(key, str(value))

                # Add function arguments as attributes
                if args:
                    span.set_attribute("args", str(args))
                if kwargs:
                    for key, value in kwargs.items():
                        if not key.startswith("_"):
                            span.set_attribute(
                                f"arg.{key}",
                                str(value)
                            )

                try:
                    result = func(*args, **kwargs)
                    span.set_status(Status(StatusCode.OK))
                    return result
                except Exception as e:
                    span.set_status(
                        Status(StatusCode.ERROR, description=str(e))
                    )
                    span.record_exception(e)
                    raise

        return wrapper
    return decorator


class WorkflowTracer:
    """
    Helper class for tracing entire workflows.

    Provides methods for creating spans for different workflow stages.
    """

    def __init__(self, cve_id: str):
        self.cve_id = cve_id
        self.tracer = get_tracer()
        self.workflow_span: Optional[Span] = None

    def start_workflow(self):
        """Start tracing a workflow."""
        self.workflow_span = self.tracer.start_span(
            f"workflow.{self.cve_id}"
        )
        self.workflow_span.set_attribute("cve_id", self.cve_id)
        return self.workflow_span

    def end_workflow(self, status: str):
        """End workflow tracing."""
        if self.workflow_span:
            self.workflow_span.set_attribute("status", status)
            if status == "success":
                self.workflow_span.set_status(Status(StatusCode.OK))
            else:
                self.workflow_span.set_status(
                    Status(StatusCode.ERROR, description=f"Workflow {status}")
                )
            self.workflow_span.end()

    @contextmanager
    def trace_stage(
        self,
        stage: str,
        agent: Optional[str] = None,
        attributes: Optional[dict] = None,
    ):
        """
        Trace a workflow stage.

        Args:
            stage: Stage name (scraping, analyzing, generating, etc.)
            agent: Agent name
            attributes: Additional attributes
        """
        span_name = f"{stage}"
        if agent:
            span_name = f"{agent}.{stage}"

        with self.tracer.start_as_current_span(span_name) as span:
            span.set_attribute("stage", stage)
            span.set_attribute("cve_id", self.cve_id)

            if agent:
                span.set_attribute("agent", agent)

            if attributes:
                for key, value in attributes.items():
                    if value is not None:
                        span.set_attribute(key, str(value))

            try:
                yield span
            except Exception as e:
                span.set_status(
                    Status(StatusCode.ERROR, description=str(e))
                )
                span.record_exception(e)
                raise


def extract_trace_context(headers: dict) -> dict:
    """
    Extract trace context from HTTP headers.

    Args:
        headers: HTTP headers dictionary

    Returns:
        Trace context dictionary
    """
    propagator = TraceContextTextMapPropagator()
    return propagator.extract(headers)


def inject_trace_context(headers: dict) -> dict:
    """
    Inject current trace context into HTTP headers.

    Args:
        headers: HTTP headers dictionary to modify

    Returns:
        Modified headers with trace context
    """
    propagator = TraceContextTextMapPropagator()
    propagator.inject(headers)
    return headers


# Convenience functions for common operations

@contextmanager
def trace_database_operation(operation: str, table: str):
    """Trace a database operation."""
    with trace_span(
        f"db.{operation}",
        attributes={"db.operation": operation, "db.table": table},
    ) as span:
        yield span


@contextmanager
def trace_cache_operation(operation: str, key: str):
    """Trace a cache operation."""
    with trace_span(
        f"cache.{operation}",
        attributes={"cache.operation": operation, "cache.key": key},
    ) as span:
        yield span


@contextmanager
def trace_llm_call(provider: str, model: str, prompt_tokens: Optional[int] = None):
    """Trace an LLM API call."""
    attrs = {
        "llm.provider": provider,
        "llm.model": model,
    }
    if prompt_tokens:
        attrs["llm.prompt_tokens"] = prompt_tokens

    with trace_span("llm.api_call", attributes=attrs) as span:
        yield span


@contextmanager
def trace_docker_operation(operation: str, container_id: Optional[str] = None):
    """Trace a Docker operation."""
    attrs = {"docker.operation": operation}
    if container_id:
        attrs["docker.container_id"] = container_id

    with trace_span(f"docker.{operation}", attributes=attrs) as span:
        yield span
