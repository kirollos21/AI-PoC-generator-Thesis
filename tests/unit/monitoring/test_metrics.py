"""
Unit tests for metrics collector.

Tests workflow tracking, aggregation, and reporting.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock
from datetime import datetime, timedelta

from src.monitoring.metrics import MetricsCollector, WorkflowMetrics


class TestWorkflowMetrics:
    """Test workflow metrics data structure."""

    def test_metrics_creation(self):
        """Test creating workflow metrics."""
        import time

        metrics = WorkflowMetrics(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
            started_at=time.time(),
        )

        assert metrics.workflow_id == "wf-123"
        assert metrics.cve_id == "CVE-2023-0001"
        assert metrics.success is False
        assert metrics.attempt_count == 1

    def test_total_time_calculation(self):
        """Test total time calculation."""
        import time

        started = time.time()
        metrics = WorkflowMetrics(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
            started_at=started,
        )

        time.sleep(0.1)
        metrics.completed_at = time.time()

        assert metrics.total_time > 0.05

    def test_metrics_to_dict(self):
        """Test metrics serialization."""
        import time

        metrics = WorkflowMetrics(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
            started_at=time.time(),
            success=True,
        )

        data = metrics.to_dict()

        assert data["workflow_id"] == "wf-123"
        assert data["cve_id"] == "CVE-2023-0001"
        assert data["success"] is True


class TestMetricsCollector:
    """Test metrics collector functionality."""

    @pytest.fixture
    def mock_redis_client(self):
        """Create mock Redis client."""
        client = AsyncMock()
        client.set_async = AsyncMock()
        client.get_async = AsyncMock()
        client._async_client = AsyncMock()
        client._async_client.sadd = AsyncMock()
        client._async_client.expire = AsyncMock()
        return client

    @pytest.fixture
    def collector(self, mock_redis_client):
        """Create metrics collector instance."""
        return MetricsCollector(
            redis_client=mock_redis_client,
            retention_days=30,
        )

    @pytest.mark.asyncio
    async def test_start_workflow(self, collector):
        """Test starting workflow tracking."""
        metrics = await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        assert metrics.workflow_id == "wf-123"
        assert metrics.cve_id == "CVE-2023-0001"
        assert "wf-123" in collector.active_workflows

    @pytest.mark.asyncio
    async def test_record_phase_time(self, collector):
        """Test recording phase time."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.record_phase_time(
            workflow_id="wf-123",
            phase="scraping",
            duration=2.5,
        )

        metrics = collector.active_workflows["wf-123"]
        assert metrics.scraping_time == 2.5

    @pytest.mark.asyncio
    async def test_record_all_phases(self, collector):
        """Test recording all workflow phases."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.record_phase_time("wf-123", "scraping", 1.0)
        await collector.record_phase_time("wf-123", "analysis", 2.0)
        await collector.record_phase_time("wf-123", "generation", 3.0)
        await collector.record_phase_time("wf-123", "validation", 4.0)
        await collector.record_phase_time("wf-123", "reporting", 1.0)

        metrics = collector.active_workflows["wf-123"]

        assert metrics.scraping_time == 1.0
        assert metrics.analysis_time == 2.0
        assert metrics.generation_time == 3.0
        assert metrics.validation_time == 4.0
        assert metrics.reporting_time == 1.0

    @pytest.mark.asyncio
    async def test_record_llm_usage(self, collector):
        """Test recording LLM usage."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.record_llm_usage(
            workflow_id="wf-123",
            tokens_used=1000,
            api_calls=2,
            cost=0.05,
        )

        metrics = collector.active_workflows["wf-123"]

        assert metrics.llm_tokens_used == 1000
        assert metrics.llm_api_calls == 2
        assert metrics.estimated_cost == 0.05

    @pytest.mark.asyncio
    async def test_record_cache_hits_misses(self, collector):
        """Test recording cache hits and misses."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.record_cache_hit("wf-123")
        await collector.record_cache_hit("wf-123")
        await collector.record_cache_miss("wf-123")

        metrics = collector.active_workflows["wf-123"]

        assert metrics.cache_hits == 2
        assert metrics.cache_misses == 1

    @pytest.mark.asyncio
    async def test_complete_successful_workflow(
        self, collector, mock_redis_client
    ):
        """Test completing successful workflow."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.complete_workflow(
            workflow_id="wf-123",
            success=True,
        )

        # Should be removed from active
        assert "wf-123" not in collector.active_workflows

        # Should update aggregates
        assert collector.total_workflows == 1
        assert collector.successful_workflows == 1
        assert collector.failed_workflows == 0

        # Should store in Redis
        mock_redis_client.set_async.assert_called()

    @pytest.mark.asyncio
    async def test_complete_failed_workflow(
        self, collector, mock_redis_client
    ):
        """Test completing failed workflow."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        await collector.complete_workflow(
            workflow_id="wf-123",
            success=False,
            failure_reason="Validation failed",
        )

        assert collector.total_workflows == 1
        assert collector.successful_workflows == 0
        assert collector.failed_workflows == 1

    @pytest.mark.asyncio
    async def test_get_workflow_metrics_active(self, collector):
        """Test getting metrics for active workflow."""
        await collector.start_workflow(
            workflow_id="wf-123",
            cve_id="CVE-2023-0001",
        )

        metrics = await collector.get_workflow_metrics("wf-123")

        assert metrics is not None
        assert metrics["workflow_id"] == "wf-123"
        assert metrics["cve_id"] == "CVE-2023-0001"

    @pytest.mark.asyncio
    async def test_get_workflow_metrics_stored(
        self, collector, mock_redis_client
    ):
        """Test getting metrics for completed workflow."""
        stored_metrics = {
            "workflow_id": "wf-123",
            "cve_id": "CVE-2023-0001",
            "success": True,
        }

        mock_redis_client.get_async.return_value = stored_metrics

        metrics = await collector.get_workflow_metrics("wf-123")

        assert metrics == stored_metrics

    @pytest.mark.asyncio
    async def test_get_daily_metrics(self, collector, mock_redis_client):
        """Test getting daily metrics."""
        daily_data = {
            "date": "2023-10-28",
            "total_workflows": 100,
            "successful_workflows": 80,
            "failed_workflows": 20,
            "total_time": 500.0,
            "total_tokens": 100000,
            "total_cost": 5.0,
            "cache_hits": 60,
            "cache_misses": 40,
        }

        mock_redis_client.get_async.return_value = daily_data

        metrics = await collector.get_daily_metrics()

        assert metrics["total_workflows"] == 100
        assert metrics["success_rate"] == 0.8
        assert metrics["avg_time"] == 5.0
        assert metrics["cache_hit_rate"] == 0.6

    @pytest.mark.asyncio
    async def test_get_daily_metrics_no_data(
        self, collector, mock_redis_client
    ):
        """Test getting daily metrics with no data."""
        mock_redis_client.get_async.return_value = None

        metrics = await collector.get_daily_metrics()

        assert metrics["total_workflows"] == 0
        assert metrics["success_rate"] == 0.0

    @pytest.mark.asyncio
    async def test_get_current_stats(self, collector):
        """Test getting current stats."""
        # Start some workflows
        await collector.start_workflow("wf-1", "CVE-1")
        await collector.start_workflow("wf-2", "CVE-2")

        # Complete one successfully
        await collector.complete_workflow("wf-1", success=True)

        stats = await collector.get_current_stats()

        assert stats["active_workflows"] == 1
        assert stats["total_workflows"] == 1
        assert stats["successful_workflows"] == 1
        assert stats["success_rate"] == 1.0

    @pytest.mark.asyncio
    async def test_get_cost_breakdown(self, collector, mock_redis_client):
        """Test getting cost breakdown."""
        daily_data = {
            "date": "2023-10-28",
            "total_workflows": 100,
            "total_tokens": 100000,
            "total_cost": 5.0,
            "avg_cost": 0.05,
        }

        mock_redis_client.get_async.return_value = daily_data

        breakdown = await collector.get_cost_breakdown()

        assert breakdown["total_cost"] == 5.0
        assert breakdown["total_tokens"] == 100000
        assert breakdown["avg_cost_per_workflow"] == 0.05
        assert breakdown["total_workflows"] == 100

    @pytest.mark.asyncio
    async def test_multiple_workflows(self, collector):
        """Test tracking multiple workflows concurrently."""
        # Start multiple workflows
        await collector.start_workflow("wf-1", "CVE-1")
        await collector.start_workflow("wf-2", "CVE-2")
        await collector.start_workflow("wf-3", "CVE-3")

        assert len(collector.active_workflows) == 3

        # Complete them
        await collector.complete_workflow("wf-1", success=True)
        await collector.complete_workflow("wf-2", success=False)
        await collector.complete_workflow("wf-3", success=True)

        assert len(collector.active_workflows) == 0
        assert collector.total_workflows == 3
        assert collector.successful_workflows == 2
        assert collector.failed_workflows == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
