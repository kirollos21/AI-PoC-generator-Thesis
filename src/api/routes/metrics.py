"""
Metrics API endpoints.

Endpoints for retrieving performance metrics and statistics.
"""

import structlog
from fastapi import APIRouter, HTTPException
from datetime import datetime, timedelta

from src.api.models import (
    MetricsCurrentResponse,
    MetricsDailyResponse,
    MetricsPeriodRequest,
    MetricsPeriodResponse,
    CostBreakdownResponse,
)

logger = structlog.get_logger(__name__)

router = APIRouter()


@router.get(
    "/current",
    response_model=MetricsCurrentResponse,
    summary="Get current metrics",
    description="Get current session metrics",
)
async def get_current_metrics():
    """
    Get current session metrics.

    Returns:
        Current metrics

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import metrics_collector, parallel_executor

    try:
        # Get from metrics collector
        stats = await metrics_collector.get_current_stats()

        # Also get from parallel executor
        executor_stats = parallel_executor.get_statistics()

        return MetricsCurrentResponse(
            active_workflows=stats["active_workflows"],
            total_workflows=stats["total_workflows"],
            successful_workflows=stats["successful_workflows"],
            failed_workflows=stats["failed_workflows"],
            success_rate=stats["success_rate"],
        )

    except Exception as e:
        logger.error("failed_to_get_current_metrics", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get current metrics: {str(e)}")


@router.get(
    "/daily",
    response_model=MetricsDailyResponse,
    summary="Get daily metrics",
    description="Get metrics for a specific day (default: today)",
)
async def get_daily_metrics(date: str = None):
    """
    Get daily metrics.

    Args:
        date: Date in YYYY-MM-DD format (default: today)

    Returns:
        Daily metrics

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import metrics_collector

    try:
        # Parse date if provided
        if date:
            date_obj = datetime.strptime(date, "%Y-%m-%d")
        else:
            date_obj = None

        # Get daily metrics
        metrics = await metrics_collector.get_daily_metrics(date_obj)

        return MetricsDailyResponse(
            date=metrics["date"],
            total_workflows=metrics["total_workflows"],
            successful_workflows=metrics.get("successful_workflows", 0),
            failed_workflows=metrics.get("failed_workflows", 0),
            success_rate=metrics.get("success_rate", 0.0),
            avg_time=metrics.get("avg_time", 0.0),
            total_cost=metrics.get("total_cost", 0.0),
            avg_cost=metrics.get("avg_cost", 0.0),
            cache_hit_rate=metrics.get("cache_hit_rate", 0.0),
        )

    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid date format: {str(e)}")
    except Exception as e:
        logger.error("failed_to_get_daily_metrics", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get daily metrics: {str(e)}")


@router.post(
    "/period",
    response_model=MetricsPeriodResponse,
    summary="Get period metrics",
    description="Get aggregated metrics for a date range",
)
async def get_period_metrics(request: MetricsPeriodRequest):
    """
    Get period metrics.

    Args:
        request: Period request with start and end dates

    Returns:
        Period metrics

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import metrics_collector

    try:
        # Get period metrics
        metrics = await metrics_collector.get_period_metrics(
            start_date=request.start_date,
            end_date=request.end_date,
        )

        # Convert daily breakdown to response models
        daily_breakdown = [
            MetricsDailyResponse(
                date=daily["date"],
                total_workflows=daily["total_workflows"],
                successful_workflows=daily.get("successful_workflows", 0),
                failed_workflows=daily.get("failed_workflows", 0),
                success_rate=daily.get("success_rate", 0.0),
                avg_time=daily.get("avg_time", 0.0),
                total_cost=daily.get("total_cost", 0.0),
                avg_cost=daily.get("avg_cost", 0.0),
                cache_hit_rate=daily.get("cache_hit_rate", 0.0),
            )
            for daily in metrics.get("daily_breakdown", [])
        ]

        return MetricsPeriodResponse(
            start_date=metrics["start_date"],
            end_date=metrics["end_date"],
            total_workflows=metrics["total_workflows"],
            successful_workflows=metrics.get("successful_workflows", 0),
            failed_workflows=metrics.get("failed_workflows", 0),
            success_rate=metrics.get("success_rate", 0.0),
            total_time=metrics.get("total_time", 0.0),
            avg_time=metrics.get("avg_time", 0.0),
            total_cost=metrics.get("total_cost", 0.0),
            cache_hit_rate=metrics.get("cache_hit_rate", 0.0),
            daily_breakdown=daily_breakdown,
        )

    except Exception as e:
        logger.error("failed_to_get_period_metrics", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get period metrics: {str(e)}")


@router.get(
    "/costs",
    response_model=CostBreakdownResponse,
    summary="Get cost breakdown",
    description="Get cost breakdown for a day (default: today)",
)
async def get_cost_breakdown(date: str = None):
    """
    Get cost breakdown.

    Args:
        date: Date in YYYY-MM-DD format (default: today)

    Returns:
        Cost breakdown

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import metrics_collector

    try:
        # Parse date if provided
        if date:
            date_obj = datetime.strptime(date, "%Y-%m-%d")
        else:
            date_obj = None

        # Get cost breakdown
        breakdown = await metrics_collector.get_cost_breakdown(date_obj)

        return CostBreakdownResponse(
            date=breakdown["date"],
            total_cost=breakdown.get("total_cost", 0.0),
            total_tokens=breakdown.get("total_tokens", 0),
            avg_cost_per_workflow=breakdown.get("avg_cost_per_workflow", 0.0),
            total_workflows=breakdown.get("total_workflows", 0),
        )

    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid date format: {str(e)}")
    except Exception as e:
        logger.error("failed_to_get_cost_breakdown", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get cost breakdown: {str(e)}")


@router.get(
    "/workflows/{workflow_id}",
    summary="Get workflow metrics",
    description="Get detailed metrics for a specific workflow",
)
async def get_workflow_metrics(workflow_id: str):
    """
    Get workflow metrics.

    Args:
        workflow_id: Workflow identifier

    Returns:
        Workflow metrics

    Raises:
        HTTPException: If workflow not found
    """
    from src.api.server import metrics_collector

    try:
        metrics = await metrics_collector.get_workflow_metrics(workflow_id)

        if not metrics:
            raise HTTPException(status_code=404, detail=f"Workflow metrics not found: {workflow_id}")

        return metrics

    except HTTPException:
        raise
    except Exception as e:
        logger.error("failed_to_get_workflow_metrics", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get workflow metrics: {str(e)}")
