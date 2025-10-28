"""
FastAPI server for POC Generator.

REST API for exploit generation system operations.
"""

import structlog
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager

from src.api.models import HealthResponse, ErrorResponse
from src.orchestration.orchestrator import Orchestrator
from src.orchestration.parallel_executor import ParallelExecutor
from src.monitoring.metrics import MetricsCollector
from src.monitoring.prometheus_metrics import get_metrics, start_metrics, stop_metrics
from src.monitoring.tracing import setup_tracing, shutdown_tracing
from src.learning.learning_engine import LearningEngine
from src.agents.environment_builder.cache import EnvironmentCache

logger = structlog.get_logger(__name__)


# Global instances (initialized on startup)
orchestrator: Orchestrator = None
parallel_executor: ParallelExecutor = None
metrics_collector: MetricsCollector = None
learning_engine: LearningEngine = None
env_cache: EnvironmentCache = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager for startup and shutdown.

    Handles initialization and cleanup of system components.
    """
    global orchestrator, parallel_executor, metrics_collector
    global learning_engine, env_cache

    logger.info("api_server_starting")

    # Initialize components
    orchestrator = Orchestrator()
    parallel_executor = ParallelExecutor(
        orchestrator=orchestrator,
        max_workers=5,
        max_queue_size=100,
    )
    metrics_collector = MetricsCollector()
    learning_engine = LearningEngine()
    env_cache = EnvironmentCache(max_pool_size=10)

    # Start parallel executor
    await parallel_executor.start()

    # Start Prometheus metrics
    await start_metrics()

    # Setup distributed tracing (after app is created)
    # Will be called after app initialization with setup_tracing(app)

    logger.info("api_server_started")

    yield

    # Shutdown
    logger.info("api_server_stopping")

    await parallel_executor.stop()
    await stop_metrics()
    shutdown_tracing()

    logger.info("api_server_stopped")


# Create FastAPI application
app = FastAPI(
    title="POC Generator API",
    version="1.0.0",
    description="Automated Proof-of-Concept exploit generation system",
    lifespan=lifespan,
)


# Setup distributed tracing
setup_tracing(app)


# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request logging middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Log all requests."""
    start_time = datetime.utcnow()

    logger.info(
        "api_request",
        method=request.method,
        path=request.url.path,
    )

    response = await call_next(request)

    duration = (datetime.utcnow() - start_time).total_seconds()

    logger.info(
        "api_response",
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        duration=duration,
    )

    return response


# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Handle all unhandled exceptions."""
    logger.error(
        "api_error",
        error=str(exc),
        path=request.url.path,
        exc_info=True,
    )

    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "message": str(exc),
        }
    )


# Health check endpoint
@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["health"],
    summary="Health check",
)
async def health_check():
    """
    Health check endpoint.

    Returns system status and component health.
    """
    components = {
        "orchestrator": "healthy" if orchestrator else "unavailable",
        "parallel_executor": "healthy" if parallel_executor and parallel_executor.running else "unavailable",
        "metrics_collector": "healthy" if metrics_collector else "unavailable",
        "learning_engine": "healthy" if learning_engine else "unavailable",
        "env_cache": "healthy" if env_cache else "unavailable",
    }

    status = "healthy" if all(v == "healthy" for v in components.values()) else "degraded"

    return HealthResponse(
        status=status,
        version="1.0.0",
        timestamp=datetime.utcnow(),
        components=components,
    )


# Prometheus metrics endpoint
@app.get(
    "/metrics",
    tags=["monitoring"],
    summary="Prometheus metrics",
    include_in_schema=False,
)
async def prometheus_metrics():
    """
    Prometheus metrics endpoint.

    Returns system metrics in Prometheus format for scraping.
    """
    prometheus = get_metrics()
    metrics_output = prometheus.generate_metrics()
    return Response(
        content=metrics_output,
        media_type=prometheus.get_content_type(),
    )


# Serve dashboard
@app.get("/dashboard", tags=["ui"], include_in_schema=False)
async def serve_dashboard():
    """Serve the web dashboard."""
    return FileResponse("src/ui/web/index.html")


# API info endpoint
@app.get("/", tags=["root"])
async def root():
    """
    Root endpoint.

    Returns API information.
    """
    return {
        "name": "POC Generator API",
        "version": "1.0.0",
        "description": "Automated exploit generation system",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/dashboard",
    }


# Import and include routers
from src.api.routes import workflows, metrics, patterns, cache

app.include_router(
    workflows.router,
    prefix="/api/v1/workflows",
    tags=["workflows"],
)

app.include_router(
    metrics.router,
    prefix="/api/v1/metrics",
    tags=["metrics"],
)

app.include_router(
    patterns.router,
    prefix="/api/v1/patterns",
    tags=["patterns"],
)

app.include_router(
    cache.router,
    prefix="/api/v1/cache",
    tags=["cache"],
)


# Mount static files
app.mount("/static", StaticFiles(directory="src/ui/web/static"), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "src.api.server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
