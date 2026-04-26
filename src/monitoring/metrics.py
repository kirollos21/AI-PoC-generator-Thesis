"""
Performance metrics tracking system.

Tracks workflow execution times, success rates, cache hit rates,
resource utilization, and cost metrics.
"""

import time
import structlog
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Optional
from collections import defaultdict

from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)


@dataclass
class WorkflowMetrics:
    """Metrics for a single workflow execution."""

    workflow_id: str
    cve_id: str
    started_at: float
    completed_at: Optional[float] = None

    # Phase timings
    scraping_time: float = 0.0
    analysis_time: float = 0.0
    generation_time: float = 0.0
    validation_time: float = 0.0
    reporting_time: float = 0.0

    # Success/failure
    success: bool = False
    failure_reason: Optional[str] = None

    # Attempt tracking
    attempt_count: int = 1

    # Resource usage
    llm_tokens_used: int = 0
    llm_api_calls: int = 0
    cache_hits: int = 0
    cache_misses: int = 0

    # Costs
    estimated_cost: float = 0.0

    @property
    def total_time(self) -> float:
        """Get total workflow execution time."""
        if self.completed_at:
            return self.completed_at - self.started_at
        return time.time() - self.started_at

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "workflow_id": self.workflow_id,
            "cve_id": self.cve_id,
            "started_at": datetime.fromtimestamp(self.started_at).isoformat(),
            "completed_at": (
                datetime.fromtimestamp(self.completed_at).isoformat()
                if self.completed_at
                else None
            ),
            "total_time": self.total_time,
            "scraping_time": self.scraping_time,
            "analysis_time": self.analysis_time,
            "generation_time": self.generation_time,
            "validation_time": self.validation_time,
            "reporting_time": self.reporting_time,
            "success": self.success,
            "failure_reason": self.failure_reason,
            "attempt_count": self.attempt_count,
            "llm_tokens_used": self.llm_tokens_used,
            "llm_api_calls": self.llm_api_calls,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "estimated_cost": self.estimated_cost,
        }


class MetricsCollector:
    """
    Metrics collector for tracking system performance.

    Features:
    - Workflow execution tracking
    - Success/failure rates
    - Performance timing
    - Resource utilization
    - Cost tracking
    """

    def __init__(
        self,
        redis_client: Optional[RedisClient] = None,
        retention_days: int = 30,
    ):
        """
        Initialize metrics collector.

        Args:
            redis_client: Redis client for storing metrics
            retention_days: Days to retain metrics
        """
        self.redis_client = redis_client or RedisClient()
        self.retention_days = retention_days

        # In-memory metrics (for current session)
        self.active_workflows: dict[str, WorkflowMetrics] = {}

        # Aggregated metrics
        self.total_workflows = 0
        self.successful_workflows = 0
        self.failed_workflows = 0

        self.logger = logger.bind(component="metrics_collector")

    async def start_workflow(
        self, workflow_id: str, cve_id: str
    ) -> WorkflowMetrics:
        """
        Start tracking a workflow.

        Args:
            workflow_id: Workflow identifier
            cve_id: CVE identifier

        Returns:
            Workflow metrics instance
        """
        metrics = WorkflowMetrics(
            workflow_id=workflow_id,
            cve_id=cve_id,
            started_at=time.time(),
        )

        self.active_workflows[workflow_id] = metrics

        self.logger.debug(
            "workflow_started",
            workflow_id=workflow_id,
            cve_id=cve_id,
        )

        return metrics

    async def record_phase_time(
        self,
        workflow_id: str,
        phase: str,
        duration: float,
    ) -> None:
        """
        Record time for a workflow phase.

        Args:
            workflow_id: Workflow identifier
            phase: Phase name (scraping, analysis, generation, etc.)
            duration: Duration in seconds
        """
        if workflow_id not in self.active_workflows:
            self.logger.warning(
                "workflow_not_found",
                workflow_id=workflow_id,
                phase=phase,
            )
            return

        metrics = self.active_workflows[workflow_id]

        if phase == "scraping":
            metrics.scraping_time = duration
        elif phase == "analysis":
            metrics.analysis_time = duration
        elif phase == "generation":
            metrics.generation_time = duration
        elif phase == "validation":
            metrics.validation_time = duration
        elif phase == "reporting":
            metrics.reporting_time = duration

        self.logger.debug(
            "phase_time_recorded",
            workflow_id=workflow_id,
            phase=phase,
            duration=duration,
        )

    async def record_llm_usage(
        self,
        workflow_id: str,
        tokens_used: int,
        api_calls: int = 1,
        cost: float = 0.0,
    ) -> None:
        """
        Record LLM API usage.

        Args:
            workflow_id: Workflow identifier
            tokens_used: Number of tokens used
            api_calls: Number of API calls
            cost: Estimated cost
        """
        if workflow_id not in self.active_workflows:
            return

        metrics = self.active_workflows[workflow_id]
        metrics.llm_tokens_used += tokens_used
        metrics.llm_api_calls += api_calls
        metrics.estimated_cost += cost

        self.logger.debug(
            "llm_usage_recorded",
            workflow_id=workflow_id,
            tokens=tokens_used,
            calls=api_calls,
            cost=cost,
        )

    async def record_cache_hit(self, workflow_id: str) -> None:
        """
        Record cache hit.

        Args:
            workflow_id: Workflow identifier
        """
        if workflow_id in self.active_workflows:
            self.active_workflows[workflow_id].cache_hits += 1

    async def record_cache_miss(self, workflow_id: str) -> None:
        """
        Record cache miss.

        Args:
            workflow_id: Workflow identifier
        """
        if workflow_id in self.active_workflows:
            self.active_workflows[workflow_id].cache_misses += 1

    async def complete_workflow(
        self,
        workflow_id: str,
        success: bool,
        failure_reason: Optional[str] = None,
    ) -> None:
        """
        Complete workflow tracking.

        Args:
            workflow_id: Workflow identifier
            success: Whether workflow succeeded
            failure_reason: Reason for failure (if applicable)
        """
        if workflow_id not in self.active_workflows:
            return

        metrics = self.active_workflows[workflow_id]
        metrics.completed_at = time.time()
        metrics.success = success
        metrics.failure_reason = failure_reason

        # Update aggregated metrics
        self.total_workflows += 1
        if success:
            self.successful_workflows += 1
        else:
            self.failed_workflows += 1

        # Store metrics
        await self._store_metrics(metrics)

        # Remove from active
        del self.active_workflows[workflow_id]

        self.logger.info(
            "workflow_completed",
            workflow_id=workflow_id,
            cve_id=metrics.cve_id,
            success=success,
            total_time=metrics.total_time,
            cost=metrics.estimated_cost,
        )

    async def _store_metrics(self, metrics: WorkflowMetrics) -> None:
        """
        Store metrics in Redis.

        Args:
            metrics: Workflow metrics
        """
        # Store individual workflow metrics
        key = f"metrics:workflow:{metrics.workflow_id}"
        await self.redis_client.set_async(
            key,
            metrics.to_dict(),
            ttl=86400 * self.retention_days,
        )

        # Add to daily metrics set
        date_key = datetime.fromtimestamp(metrics.started_at).strftime("%Y-%m-%d")
        daily_key = f"metrics:daily:{date_key}"

        await self.redis_client._async_client.sadd(daily_key, metrics.workflow_id)
        await self.redis_client._async_client.expire(
            daily_key, 86400 * self.retention_days
        )

        # Update aggregated metrics
        await self._update_aggregated_metrics(metrics)

    async def _update_aggregated_metrics(self, metrics: WorkflowMetrics) -> None:
        """
        Update aggregated metrics.

        Args:
            metrics: Workflow metrics
        """
        # Daily aggregated metrics
        date_key = datetime.fromtimestamp(metrics.started_at).strftime("%Y-%m-%d")
        agg_key = f"metrics:aggregated:{date_key}"

        # Get or initialize aggregated metrics
        agg_data = await self.redis_client.get_async(agg_key) or {
            "date": date_key,
            "total_workflows": 0,
            "successful_workflows": 0,
            "failed_workflows": 0,
            "total_time": 0.0,
            "total_tokens": 0,
            "total_cost": 0.0,
            "cache_hits": 0,
            "cache_misses": 0,
        }

        # Update aggregates
        agg_data["total_workflows"] += 1
        if metrics.success:
            agg_data["successful_workflows"] += 1
        else:
            agg_data["failed_workflows"] += 1

        agg_data["total_time"] += metrics.total_time
        agg_data["total_tokens"] += metrics.llm_tokens_used
        agg_data["total_cost"] += metrics.estimated_cost
        agg_data["cache_hits"] += metrics.cache_hits
        agg_data["cache_misses"] += metrics.cache_misses

        # Store updated aggregates
        await self.redis_client.set_async(
            agg_key,
            agg_data,
            ttl=86400 * self.retention_days,
        )

    async def get_workflow_metrics(
        self, workflow_id: str
    ) -> Optional[dict[str, Any]]:
        """
        Get metrics for a specific workflow.

        Args:
            workflow_id: Workflow identifier

        Returns:
            Workflow metrics or None if not found
        """
        # Check active workflows first
        if workflow_id in self.active_workflows:
            return self.active_workflows[workflow_id].to_dict()

        # Check stored metrics
        key = f"metrics:workflow:{workflow_id}"
        return await self.redis_client.get_async(key)

    async def get_daily_metrics(
        self, date: Optional[datetime] = None
    ) -> dict[str, Any]:
        """
        Get aggregated metrics for a day.

        Args:
            date: Date to get metrics for (default: today)

        Returns:
            Daily metrics
        """
        if date is None:
            date = datetime.now()

        date_key = date.strftime("%Y-%m-%d")
        agg_key = f"metrics:aggregated:{date_key}"

        metrics = await self.redis_client.get_async(agg_key)

        if not metrics:
            return {
                "date": date_key,
                "total_workflows": 0,
                "successful_workflows": 0,
                "failed_workflows": 0,
                "success_rate": 0.0,
            }

        # Calculate derived metrics
        total = metrics.get("total_workflows", 0)
        success = metrics.get("successful_workflows", 0)

        metrics["success_rate"] = success / total if total > 0 else 0.0
        metrics["avg_time"] = (
            metrics.get("total_time", 0.0) / total if total > 0 else 0.0
        )
        metrics["avg_cost"] = (
            metrics.get("total_cost", 0.0) / total if total > 0 else 0.0
        )

        # Calculate cache hit rate
        cache_hits = metrics.get("cache_hits", 0)
        cache_misses = metrics.get("cache_misses", 0)
        total_cache = cache_hits + cache_misses
        metrics["cache_hit_rate"] = (
            cache_hits / total_cache if total_cache > 0 else 0.0
        )

        return metrics

    async def get_period_metrics(
        self, start_date: datetime, end_date: datetime
    ) -> dict[str, Any]:
        """
        Get aggregated metrics for a period.

        Args:
            start_date: Start date
            end_date: End date

        Returns:
            Period metrics
        """
        period_metrics = {
            "start_date": start_date.strftime("%Y-%m-%d"),
            "end_date": end_date.strftime("%Y-%m-%d"),
            "total_workflows": 0,
            "successful_workflows": 0,
            "failed_workflows": 0,
            "total_time": 0.0,
            "total_tokens": 0,
            "total_cost": 0.0,
            "cache_hits": 0,
            "cache_misses": 0,
            "daily_breakdown": [],
        }

        # Iterate through each day
        current_date = start_date
        while current_date <= end_date:
            daily = await self.get_daily_metrics(current_date)

            # Add to totals
            period_metrics["total_workflows"] += daily.get("total_workflows", 0)
            period_metrics["successful_workflows"] += daily.get(
                "successful_workflows", 0
            )
            period_metrics["failed_workflows"] += daily.get("failed_workflows", 0)
            period_metrics["total_time"] += daily.get("total_time", 0.0)
            period_metrics["total_tokens"] += daily.get("total_tokens", 0)
            period_metrics["total_cost"] += daily.get("total_cost", 0.0)
            period_metrics["cache_hits"] += daily.get("cache_hits", 0)
            period_metrics["cache_misses"] += daily.get("cache_misses", 0)

            # Add daily breakdown
            period_metrics["daily_breakdown"].append(daily)

            current_date += timedelta(days=1)

        # Calculate averages
        total = period_metrics["total_workflows"]
        if total > 0:
            period_metrics["success_rate"] = (
                period_metrics["successful_workflows"] / total
            )
            period_metrics["avg_time"] = period_metrics["total_time"] / total
            period_metrics["avg_cost"] = period_metrics["total_cost"] / total

        # Cache hit rate
        total_cache = period_metrics["cache_hits"] + period_metrics["cache_misses"]
        if total_cache > 0:
            period_metrics["cache_hit_rate"] = (
                period_metrics["cache_hits"] / total_cache
            )

        return period_metrics

    async def get_current_stats(self) -> dict[str, Any]:
        """
        Get current session statistics.

        Returns:
            Current statistics
        """
        return {
            "active_workflows": len(self.active_workflows),
            "total_workflows": self.total_workflows,
            "successful_workflows": self.successful_workflows,
            "failed_workflows": self.failed_workflows,
            "success_rate": (
                self.successful_workflows / self.total_workflows
                if self.total_workflows > 0
                else 0.0
            ),
        }

    async def get_top_slowest_workflows(
        self, limit: int = 10
    ) -> list[dict[str, Any]]:
        """
        Get slowest workflows by execution time.

        Args:
            limit: Number of results to return

        Returns:
            List of slowest workflows
        """
        # This would require scanning stored metrics
        # For now, return empty list (can be enhanced)
        return []

    async def get_cost_breakdown(
        self, date: Optional[datetime] = None
    ) -> dict[str, Any]:
        """
        Get cost breakdown for a day.

        Args:
            date: Date to analyze (default: today)

        Returns:
            Cost breakdown
        """
        daily = await self.get_daily_metrics(date)

        return {
            "date": daily["date"],
            "total_cost": daily.get("total_cost", 0.0),
            "total_tokens": daily.get("total_tokens", 0),
            "avg_cost_per_workflow": daily.get("avg_cost", 0.0),
            "total_workflows": daily.get("total_workflows", 0),
        }
