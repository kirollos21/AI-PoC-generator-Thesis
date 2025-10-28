"""
Parallel workflow executor for concurrent CVE processing.

Executes multiple workflows concurrently with resource management,
priority queuing, and progress tracking.
"""

import asyncio
import uuid
import time
import structlog
from datetime import datetime
from enum import Enum
from dataclasses import dataclass, field
from typing import Any, Optional, Callable

from src.orchestration.orchestrator import Orchestrator
from src.utils.exceptions import OrchestratorException

logger = structlog.get_logger(__name__)


class WorkflowPriority(int, Enum):
    """Workflow priority levels."""

    CRITICAL = 1
    HIGH = 3
    NORMAL = 5
    LOW = 7
    BACKGROUND = 9


class WorkflowStatus(str, Enum):
    """Workflow execution status."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class WorkflowJob:
    """
    Workflow job for execution.

    Represents a queued workflow with metadata and tracking.
    """

    job_id: str
    cve_id: str
    priority: WorkflowPriority = WorkflowPriority.NORMAL
    status: WorkflowStatus = WorkflowStatus.QUEUED

    # Timestamps
    submitted_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None

    # Results
    result: Optional[dict[str, Any]] = None
    error: Optional[str] = None

    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def wait_time(self) -> float:
        """Time spent waiting in queue."""
        if self.started_at:
            return self.started_at - self.submitted_at
        return time.time() - self.submitted_at

    @property
    def execution_time(self) -> Optional[float]:
        """Time spent executing."""
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        elif self.started_at:
            return time.time() - self.started_at
        return None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "job_id": self.job_id,
            "cve_id": self.cve_id,
            "priority": self.priority.value,
            "status": self.status.value,
            "submitted_at": datetime.fromtimestamp(self.submitted_at).isoformat(),
            "started_at": (
                datetime.fromtimestamp(self.started_at).isoformat()
                if self.started_at
                else None
            ),
            "completed_at": (
                datetime.fromtimestamp(self.completed_at).isoformat()
                if self.completed_at
                else None
            ),
            "wait_time": self.wait_time,
            "execution_time": self.execution_time,
            "result": self.result,
            "error": self.error,
            "metadata": self.metadata,
        }


class ParallelExecutor:
    """
    Execute multiple workflows in parallel.

    Features:
    - Concurrent workflow execution
    - Priority queue management
    - Resource-aware scheduling
    - Progress tracking
    - Worker pool management
    """

    def __init__(
        self,
        orchestrator: Optional[Orchestrator] = None,
        max_workers: int = 5,
        max_queue_size: int = 100,
    ):
        """
        Initialize parallel executor.

        Args:
            orchestrator: Orchestrator instance for executing workflows
            max_workers: Maximum number of concurrent workers
            max_queue_size: Maximum queue size
        """
        self.orchestrator = orchestrator
        self.max_workers = max_workers
        self.max_queue_size = max_queue_size

        # Priority queue (asyncio.PriorityQueue)
        self.queue: asyncio.PriorityQueue = asyncio.PriorityQueue(
            maxsize=max_queue_size
        )

        # Job tracking
        self.jobs: dict[str, WorkflowJob] = {}
        self.active_jobs: dict[str, WorkflowJob] = {}

        # Worker management
        self.workers: list[asyncio.Task] = []
        self.running = False

        # Callbacks
        self.on_job_complete: Optional[Callable] = None
        self.on_job_failed: Optional[Callable] = None

        self.logger = logger.bind(component="parallel_executor")

    async def start(self) -> None:
        """Start worker tasks."""
        if self.running:
            self.logger.warning("executor_already_running")
            return

        self.running = True

        # Start workers
        self.workers = [
            asyncio.create_task(self._worker(i))
            for i in range(self.max_workers)
        ]

        self.logger.info(
            "executor_started",
            max_workers=self.max_workers,
            max_queue_size=self.max_queue_size,
        )

    async def stop(self, timeout: float = 30.0) -> None:
        """
        Stop executor and wait for workers to finish.

        Args:
            timeout: Maximum time to wait for workers (seconds)
        """
        if not self.running:
            return

        self.running = False

        # Cancel all workers
        for worker in self.workers:
            worker.cancel()

        # Wait for workers to finish
        try:
            await asyncio.wait_for(
                asyncio.gather(*self.workers, return_exceptions=True),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            self.logger.warning(
                "executor_stop_timeout",
                timeout=timeout,
            )

        self.workers.clear()

        self.logger.info("executor_stopped")

    async def submit(
        self,
        cve_id: str,
        priority: WorkflowPriority = WorkflowPriority.NORMAL,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        """
        Submit workflow for execution.

        Args:
            cve_id: CVE identifier
            priority: Workflow priority
            metadata: Additional metadata

        Returns:
            Job ID

        Raises:
            OrchestratorException: If queue is full
        """
        if self.queue.full():
            raise OrchestratorException(
                "Workflow queue is full",
                details={"max_queue_size": self.max_queue_size},
            )

        # Create job
        job_id = str(uuid.uuid4())
        job = WorkflowJob(
            job_id=job_id,
            cve_id=cve_id,
            priority=priority,
            metadata=metadata or {},
        )

        # Add to tracking
        self.jobs[job_id] = job

        # Add to queue (priority queue uses tuple: (priority, job))
        await self.queue.put((priority.value, job))

        self.logger.info(
            "workflow_submitted",
            job_id=job_id,
            cve_id=cve_id,
            priority=priority.name,
            queue_size=self.queue.qsize(),
        )

        return job_id

    async def submit_batch(
        self,
        cve_ids: list[str],
        priority: WorkflowPriority = WorkflowPriority.NORMAL,
    ) -> list[str]:
        """
        Submit multiple workflows as a batch.

        Args:
            cve_ids: List of CVE identifiers
            priority: Workflow priority for all jobs

        Returns:
            List of job IDs
        """
        job_ids = []

        for cve_id in cve_ids:
            job_id = await self.submit(cve_id=cve_id, priority=priority)
            job_ids.append(job_id)

        self.logger.info(
            "batch_submitted",
            batch_size=len(cve_ids),
            priority=priority.name,
        )

        return job_ids

    async def get_job_status(self, job_id: str) -> Optional[dict[str, Any]]:
        """
        Get status of a job.

        Args:
            job_id: Job identifier

        Returns:
            Job status dictionary or None if not found
        """
        job = self.jobs.get(job_id)

        if not job:
            return None

        return job.to_dict()

    async def cancel_job(self, job_id: str) -> bool:
        """
        Cancel a queued job.

        Args:
            job_id: Job identifier

        Returns:
            True if cancelled, False if not found or already running
        """
        job = self.jobs.get(job_id)

        if not job:
            return False

        if job.status != WorkflowStatus.QUEUED:
            return False

        job.status = WorkflowStatus.CANCELLED
        job.completed_at = time.time()

        self.logger.info(
            "job_cancelled",
            job_id=job_id,
            cve_id=job.cve_id,
        )

        return True

    async def wait_for_job(
        self, job_id: str, timeout: Optional[float] = None
    ) -> dict[str, Any]:
        """
        Wait for a job to complete.

        Args:
            job_id: Job identifier
            timeout: Maximum time to wait (seconds)

        Returns:
            Job result

        Raises:
            OrchestratorException: If job not found or timeout
        """
        job = self.jobs.get(job_id)

        if not job:
            raise OrchestratorException(
                f"Job not found: {job_id}"
            )

        start_time = time.time()

        while job.status in [WorkflowStatus.QUEUED, WorkflowStatus.RUNNING]:
            if timeout and (time.time() - start_time) > timeout:
                raise OrchestratorException(
                    f"Job wait timeout: {job_id}",
                    details={"timeout": timeout},
                )

            await asyncio.sleep(0.5)

        if job.status == WorkflowStatus.FAILED:
            raise OrchestratorException(
                f"Job failed: {job.error}",
                details={"job_id": job_id, "error": job.error},
            )

        return job.to_dict()

    async def wait_for_all(
        self, job_ids: list[str], timeout: Optional[float] = None
    ) -> list[dict[str, Any]]:
        """
        Wait for all jobs to complete.

        Args:
            job_ids: List of job identifiers
            timeout: Maximum time to wait (seconds)

        Returns:
            List of job results
        """
        results = []

        for job_id in job_ids:
            try:
                result = await self.wait_for_job(job_id, timeout=timeout)
                results.append(result)
            except OrchestratorException as e:
                self.logger.error(
                    "job_wait_failed",
                    job_id=job_id,
                    error=str(e),
                )
                results.append({"job_id": job_id, "error": str(e)})

        return results

    def get_statistics(self) -> dict[str, Any]:
        """
        Get executor statistics.

        Returns:
            Statistics dictionary
        """
        total_jobs = len(self.jobs)
        queued = sum(1 for j in self.jobs.values() if j.status == WorkflowStatus.QUEUED)
        running = len(self.active_jobs)
        completed = sum(
            1 for j in self.jobs.values() if j.status == WorkflowStatus.COMPLETED
        )
        failed = sum(1 for j in self.jobs.values() if j.status == WorkflowStatus.FAILED)

        # Calculate average times
        completed_jobs = [
            j for j in self.jobs.values() if j.status == WorkflowStatus.COMPLETED
        ]

        avg_wait_time = 0.0
        avg_execution_time = 0.0

        if completed_jobs:
            avg_wait_time = sum(j.wait_time for j in completed_jobs) / len(
                completed_jobs
            )
            avg_execution_time = sum(
                j.execution_time for j in completed_jobs if j.execution_time
            ) / len(completed_jobs)

        return {
            "total_jobs": total_jobs,
            "queued": queued,
            "running": running,
            "completed": completed,
            "failed": failed,
            "success_rate": completed / total_jobs if total_jobs > 0 else 0.0,
            "queue_size": self.queue.qsize(),
            "max_workers": self.max_workers,
            "active_workers": running,
            "avg_wait_time": avg_wait_time,
            "avg_execution_time": avg_execution_time,
        }

    async def _worker(self, worker_id: int) -> None:
        """
        Worker task for processing workflows.

        Args:
            worker_id: Worker identifier
        """
        self.logger.info("worker_started", worker_id=worker_id)

        while self.running:
            try:
                # Get next job from queue (with timeout to check running flag)
                try:
                    priority, job = await asyncio.wait_for(
                        self.queue.get(),
                        timeout=1.0,
                    )
                except asyncio.TimeoutError:
                    continue

                # Skip if cancelled
                if job.status == WorkflowStatus.CANCELLED:
                    continue

                # Execute job
                await self._execute_job(job, worker_id)

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(
                    "worker_error",
                    worker_id=worker_id,
                    error=str(e),
                    exc_info=True,
                )

        self.logger.info("worker_stopped", worker_id=worker_id)

    async def _execute_job(self, job: WorkflowJob, worker_id: int) -> None:
        """
        Execute a single job.

        Args:
            job: Workflow job to execute
            worker_id: Worker identifier
        """
        job.status = WorkflowStatus.RUNNING
        job.started_at = time.time()
        self.active_jobs[job.job_id] = job

        self.logger.info(
            "job_started",
            job_id=job.job_id,
            cve_id=job.cve_id,
            worker_id=worker_id,
            wait_time=job.wait_time,
        )

        try:
            # Execute workflow through orchestrator
            if self.orchestrator:
                result = await self.orchestrator.execute_workflow(
                    cve_id=job.cve_id
                )
            else:
                # Mock execution for testing
                await asyncio.sleep(0.1)
                result = {"success": True, "cve_id": job.cve_id}

            # Job succeeded
            job.status = WorkflowStatus.COMPLETED
            job.result = result
            job.completed_at = time.time()

            self.logger.info(
                "job_completed",
                job_id=job.job_id,
                cve_id=job.cve_id,
                execution_time=job.execution_time,
            )

            # Call completion callback
            if self.on_job_complete:
                try:
                    await self.on_job_complete(job)
                except Exception as e:
                    self.logger.error(
                        "callback_error",
                        callback="on_job_complete",
                        error=str(e),
                    )

        except Exception as e:
            # Job failed
            job.status = WorkflowStatus.FAILED
            job.error = str(e)
            job.completed_at = time.time()

            self.logger.error(
                "job_failed",
                job_id=job.job_id,
                cve_id=job.cve_id,
                error=str(e),
                exc_info=True,
            )

            # Call failure callback
            if self.on_job_failed:
                try:
                    await self.on_job_failed(job)
                except Exception as e:
                    self.logger.error(
                        "callback_error",
                        callback="on_job_failed",
                        error=str(e),
                    )

        finally:
            # Remove from active jobs
            self.active_jobs.pop(job.job_id, None)
