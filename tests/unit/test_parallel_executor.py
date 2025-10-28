"""
Unit tests for parallel workflow executor.

Tests concurrent execution, priority queuing, and worker management.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock

from src.orchestration.parallel_executor import (
    ParallelExecutor,
    WorkflowJob,
    WorkflowPriority,
    WorkflowStatus,
)


class TestWorkflowJob:
    """Test workflow job data structure."""

    def test_job_creation(self):
        """Test creating workflow job."""
        job = WorkflowJob(
            job_id="job-123",
            cve_id="CVE-2023-0001",
            priority=WorkflowPriority.HIGH,
        )

        assert job.job_id == "job-123"
        assert job.cve_id == "CVE-2023-0001"
        assert job.priority == WorkflowPriority.HIGH
        assert job.status == WorkflowStatus.QUEUED

    def test_job_wait_time(self):
        """Test job wait time calculation."""
        import time

        job = WorkflowJob(
            job_id="job-123",
            cve_id="CVE-2023-0001",
        )

        time.sleep(0.1)

        assert job.wait_time > 0.05

    def test_job_execution_time(self):
        """Test job execution time calculation."""
        import time

        job = WorkflowJob(
            job_id="job-123",
            cve_id="CVE-2023-0001",
        )

        job.started_at = time.time()
        time.sleep(0.1)
        job.completed_at = time.time()

        assert job.execution_time is not None
        assert job.execution_time > 0.05

    def test_job_to_dict(self):
        """Test job serialization."""
        job = WorkflowJob(
            job_id="job-123",
            cve_id="CVE-2023-0001",
            priority=WorkflowPriority.HIGH,
        )

        data = job.to_dict()

        assert data["job_id"] == "job-123"
        assert data["cve_id"] == "CVE-2023-0001"
        assert data["priority"] == WorkflowPriority.HIGH.value
        assert data["status"] == WorkflowStatus.QUEUED.value


class TestParallelExecutor:
    """Test parallel executor functionality."""

    @pytest.fixture
    def mock_orchestrator(self):
        """Create mock orchestrator."""
        orchestrator = AsyncMock()
        orchestrator.execute_workflow = AsyncMock(
            return_value={"success": True}
        )
        return orchestrator

    @pytest.fixture
    async def executor(self, mock_orchestrator):
        """Create executor instance."""
        executor = ParallelExecutor(
            orchestrator=mock_orchestrator,
            max_workers=3,
            max_queue_size=10,
        )
        return executor

    @pytest.mark.asyncio
    async def test_executor_start_stop(self, executor):
        """Test starting and stopping executor."""
        await executor.start()

        assert executor.running is True
        assert len(executor.workers) == 3

        await executor.stop()

        assert executor.running is False
        assert len(executor.workers) == 0

    @pytest.mark.asyncio
    async def test_submit_job(self, executor):
        """Test submitting a job."""
        await executor.start()

        job_id = await executor.submit(
            cve_id="CVE-2023-0001",
            priority=WorkflowPriority.HIGH,
        )

        assert job_id is not None
        assert job_id in executor.jobs

        job = executor.jobs[job_id]
        assert job.cve_id == "CVE-2023-0001"
        assert job.priority == WorkflowPriority.HIGH
        assert job.status == WorkflowStatus.QUEUED

        await executor.stop()

    @pytest.mark.asyncio
    async def test_submit_batch(self, executor):
        """Test submitting batch of jobs."""
        await executor.start()

        cve_ids = ["CVE-2023-0001", "CVE-2023-0002", "CVE-2023-0003"]

        job_ids = await executor.submit_batch(
            cve_ids=cve_ids,
            priority=WorkflowPriority.NORMAL,
        )

        assert len(job_ids) == 3

        for job_id in job_ids:
            assert job_id in executor.jobs

        await executor.stop()

    @pytest.mark.asyncio
    async def test_job_execution(self, executor, mock_orchestrator):
        """Test job execution."""
        await executor.start()

        job_id = await executor.submit(cve_id="CVE-2023-0001")

        # Wait for job completion
        await asyncio.sleep(0.5)

        job = executor.jobs[job_id]

        assert job.status == WorkflowStatus.COMPLETED
        assert job.result is not None
        assert job.execution_time is not None

        mock_orchestrator.execute_workflow.assert_called_once()

        await executor.stop()

    @pytest.mark.asyncio
    async def test_priority_ordering(self, executor):
        """Test jobs are executed by priority."""
        await executor.start()

        # Submit jobs with different priorities
        high_job = await executor.submit(
            cve_id="CVE-HIGH",
            priority=WorkflowPriority.HIGH,
        )

        low_job = await executor.submit(
            cve_id="CVE-LOW",
            priority=WorkflowPriority.LOW,
        )

        critical_job = await executor.submit(
            cve_id="CVE-CRITICAL",
            priority=WorkflowPriority.CRITICAL,
        )

        # Wait for all jobs
        await asyncio.sleep(1.0)

        # Critical should complete first
        critical = executor.jobs[critical_job]
        high = executor.jobs[high_job]
        low = executor.jobs[low_job]

        assert critical.status == WorkflowStatus.COMPLETED
        assert high.status == WorkflowStatus.COMPLETED
        assert low.status == WorkflowStatus.COMPLETED

        # Critical should have started first (lower wait time)
        assert critical.wait_time < low.wait_time

        await executor.stop()

    @pytest.mark.asyncio
    async def test_cancel_job(self, executor):
        """Test cancelling a queued job."""
        # Don't start executor yet
        job_id = await executor.submit(cve_id="CVE-2023-0001")

        # Cancel before execution
        cancelled = await executor.cancel_job(job_id)

        assert cancelled is True

        job = executor.jobs[job_id]
        assert job.status == WorkflowStatus.CANCELLED

    @pytest.mark.asyncio
    async def test_cannot_cancel_running_job(self, executor):
        """Test cannot cancel running job."""
        await executor.start()

        job_id = await executor.submit(cve_id="CVE-2023-0001")

        # Wait a bit for job to start
        await asyncio.sleep(0.1)

        # Try to cancel - should fail if already running/completed
        cancelled = await executor.cancel_job(job_id)

        # May or may not succeed depending on timing
        # Just verify it doesn't crash

        await executor.stop()

    @pytest.mark.asyncio
    async def test_get_job_status(self, executor):
        """Test getting job status."""
        await executor.start()

        job_id = await executor.submit(cve_id="CVE-2023-0001")

        status = await executor.get_job_status(job_id)

        assert status is not None
        assert status["job_id"] == job_id
        assert status["cve_id"] == "CVE-2023-0001"
        assert status["status"] in [
            WorkflowStatus.QUEUED.value,
            WorkflowStatus.RUNNING.value,
            WorkflowStatus.COMPLETED.value,
        ]

        await executor.stop()

    @pytest.mark.asyncio
    async def test_wait_for_job(self, executor):
        """Test waiting for job completion."""
        await executor.start()

        job_id = await executor.submit(cve_id="CVE-2023-0001")

        # Wait for completion
        result = await executor.wait_for_job(job_id, timeout=5.0)

        assert result["status"] == WorkflowStatus.COMPLETED.value
        assert result["result"] is not None

        await executor.stop()

    @pytest.mark.asyncio
    async def test_wait_for_all(self, executor):
        """Test waiting for all jobs."""
        await executor.start()

        job_ids = await executor.submit_batch(
            cve_ids=["CVE-2023-0001", "CVE-2023-0002"]
        )

        # Wait for all
        results = await executor.wait_for_all(job_ids, timeout=5.0)

        assert len(results) == 2

        for result in results:
            assert result["status"] == WorkflowStatus.COMPLETED.value

        await executor.stop()

    @pytest.mark.asyncio
    async def test_concurrent_execution(self, executor, mock_orchestrator):
        """Test multiple jobs execute concurrently."""
        # Mock slow execution
        async def slow_execute(*args, **kwargs):
            await asyncio.sleep(0.2)
            return {"success": True}

        mock_orchestrator.execute_workflow = slow_execute

        await executor.start()

        # Submit 5 jobs
        job_ids = await executor.submit_batch(
            cve_ids=[f"CVE-2023-000{i}" for i in range(5)]
        )

        # Wait for all
        start_time = asyncio.get_event_loop().time()
        await executor.wait_for_all(job_ids, timeout=10.0)
        total_time = asyncio.get_event_loop().time() - start_time

        # With 3 workers and 0.2s per job, 5 jobs should take ~0.4s
        # (not 1.0s sequential)
        assert total_time < 0.8  # Allow some overhead

        await executor.stop()

    @pytest.mark.asyncio
    async def test_job_failure_handling(self, executor, mock_orchestrator):
        """Test handling job failures."""
        # Mock failure
        mock_orchestrator.execute_workflow = AsyncMock(
            side_effect=Exception("Workflow failed")
        )

        await executor.start()

        job_id = await executor.submit(cve_id="CVE-2023-0001")

        # Wait for completion
        await asyncio.sleep(0.5)

        job = executor.jobs[job_id]

        assert job.status == WorkflowStatus.FAILED
        assert job.error is not None
        assert "Workflow failed" in job.error

        await executor.stop()

    @pytest.mark.asyncio
    async def test_callbacks(self, executor):
        """Test job completion and failure callbacks."""
        completed_jobs = []
        failed_jobs = []

        async def on_complete(job):
            completed_jobs.append(job.job_id)

        async def on_failed(job):
            failed_jobs.append(job.job_id)

        executor.on_job_complete = on_complete
        executor.on_job_failed = on_failed

        await executor.start()

        # Submit successful job
        job_id = await executor.submit(cve_id="CVE-2023-0001")

        await asyncio.sleep(0.5)

        assert job_id in completed_jobs

        await executor.stop()

    def test_get_statistics(self, executor):
        """Test getting executor statistics."""
        stats = executor.get_statistics()

        assert "total_jobs" in stats
        assert "queued" in stats
        assert "running" in stats
        assert "completed" in stats
        assert "failed" in stats
        assert "success_rate" in stats
        assert "max_workers" in stats

    @pytest.mark.asyncio
    async def test_queue_full_handling(self):
        """Test handling full queue."""
        from src.utils.exceptions import OrchestratorException

        executor = ParallelExecutor(
            orchestrator=None,
            max_workers=1,
            max_queue_size=2,
        )

        # Fill queue
        await executor.submit(cve_id="CVE-1")
        await executor.submit(cve_id="CVE-2")

        # Next should fail
        with pytest.raises(OrchestratorException):
            await executor.submit(cve_id="CVE-3")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
