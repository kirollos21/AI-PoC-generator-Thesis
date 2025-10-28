"""
Workflow API endpoints.

Endpoints for submitting, monitoring, and managing workflows.
"""

import structlog
from fastapi import APIRouter, HTTPException, Query
from typing import Optional

from src.api.models import (
    WorkflowSubmitRequest,
    WorkflowBatchRequest,
    WorkflowResponse,
    WorkflowStatusResponse,
    WorkflowListResponse,
)
from src.orchestration.parallel_executor import WorkflowPriority

logger = structlog.get_logger(__name__)

router = APIRouter()


@router.post(
    "",
    response_model=WorkflowResponse,
    summary="Submit workflow",
    description="Submit a new exploit generation workflow for a CVE",
)
async def submit_workflow(request: WorkflowSubmitRequest):
    """
    Submit a new workflow.

    Args:
        request: Workflow submission request

    Returns:
        Workflow information

    Raises:
        HTTPException: If submission fails
    """
    from src.api.server import parallel_executor

    try:
        # Convert priority string to enum
        priority = WorkflowPriority[request.priority.upper()]

        # Submit workflow
        job_id = await parallel_executor.submit(
            cve_id=request.cve_id,
            priority=priority,
            metadata=request.options or {},
        )

        # Get job status
        job_status = await parallel_executor.get_job_status(job_id)

        if not job_status:
            raise HTTPException(status_code=500, detail="Failed to retrieve job status")

        logger.info(
            "workflow_submitted",
            workflow_id=job_id,
            cve_id=request.cve_id,
        )

        return WorkflowResponse(
            workflow_id=job_status["job_id"],
            cve_id=job_status["cve_id"],
            status=job_status["status"],
            priority=request.priority,
            submitted_at=job_status["submitted_at"],
            started_at=job_status.get("started_at"),
            completed_at=job_status.get("completed_at"),
            wait_time=job_status.get("wait_time"),
            execution_time=job_status.get("execution_time"),
            result=job_status.get("result"),
            error=job_status.get("error"),
        )

    except Exception as e:
        logger.error("workflow_submission_failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Workflow submission failed: {str(e)}")


@router.post(
    "/batch",
    response_model=list[WorkflowResponse],
    summary="Submit batch workflows",
    description="Submit multiple workflows as a batch",
)
async def submit_batch_workflows(request: WorkflowBatchRequest):
    """
    Submit multiple workflows as a batch.

    Args:
        request: Batch workflow request

    Returns:
        List of workflow information

    Raises:
        HTTPException: If batch submission fails
    """
    from src.api.server import parallel_executor

    try:
        priority = WorkflowPriority[request.priority.upper()]

        job_ids = await parallel_executor.submit_batch(
            cve_ids=request.cve_ids,
            priority=priority,
        )

        workflows = []
        for job_id in job_ids:
            job_status = await parallel_executor.get_job_status(job_id)
            if job_status:
                workflows.append(
                    WorkflowResponse(
                        workflow_id=job_status["job_id"],
                        cve_id=job_status["cve_id"],
                        status=job_status["status"],
                        priority=request.priority,
                        submitted_at=job_status["submitted_at"],
                    )
                )

        logger.info(
            "batch_workflows_submitted",
            count=len(workflows),
        )

        return workflows

    except Exception as e:
        logger.error("batch_submission_failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Batch submission failed: {str(e)}")


@router.get(
    "/{workflow_id}",
    response_model=WorkflowResponse,
    summary="Get workflow",
    description="Get detailed information about a workflow",
)
async def get_workflow(workflow_id: str):
    """
    Get workflow details.

    Args:
        workflow_id: Workflow identifier

    Returns:
        Workflow information

    Raises:
        HTTPException: If workflow not found
    """
    from src.api.server import parallel_executor

    job_status = await parallel_executor.get_job_status(workflow_id)

    if not job_status:
        raise HTTPException(status_code=404, detail=f"Workflow not found: {workflow_id}")

    return WorkflowResponse(
        workflow_id=job_status["job_id"],
        cve_id=job_status["cve_id"],
        status=job_status["status"],
        priority=job_status.get("priority", "normal"),
        submitted_at=job_status["submitted_at"],
        started_at=job_status.get("started_at"),
        completed_at=job_status.get("completed_at"),
        wait_time=job_status.get("wait_time"),
        execution_time=job_status.get("execution_time"),
        result=job_status.get("result"),
        error=job_status.get("error"),
    )


@router.get(
    "/{workflow_id}/status",
    response_model=WorkflowStatusResponse,
    summary="Get workflow status",
    description="Get current status of a workflow",
)
async def get_workflow_status(workflow_id: str):
    """
    Get workflow status.

    Args:
        workflow_id: Workflow identifier

    Returns:
        Workflow status

    Raises:
        HTTPException: If workflow not found
    """
    from src.api.server import parallel_executor

    job_status = await parallel_executor.get_job_status(workflow_id)

    if not job_status:
        raise HTTPException(status_code=404, detail=f"Workflow not found: {workflow_id}")

    return WorkflowStatusResponse(
        workflow_id=workflow_id,
        status=job_status["status"],
        progress=None,  # TODO: Add progress tracking
        current_phase=None,  # TODO: Add phase tracking
    )


@router.delete(
    "/{workflow_id}",
    summary="Cancel workflow",
    description="Cancel a queued workflow",
)
async def cancel_workflow(workflow_id: str):
    """
    Cancel a workflow.

    Args:
        workflow_id: Workflow identifier

    Returns:
        Cancellation result

    Raises:
        HTTPException: If cancellation fails
    """
    from src.api.server import parallel_executor

    cancelled = await parallel_executor.cancel_job(workflow_id)

    if not cancelled:
        raise HTTPException(
            status_code=400,
            detail="Workflow cannot be cancelled (not found or already running/completed)"
        )

    logger.info("workflow_cancelled", workflow_id=workflow_id)

    return {"workflow_id": workflow_id, "cancelled": True}


@router.get(
    "",
    response_model=WorkflowListResponse,
    summary="List workflows",
    description="List all workflows with pagination",
)
async def list_workflows(
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=200, description="Page size"),
    status: Optional[str] = Query(None, description="Filter by status"),
):
    """
    List workflows.

    Args:
        page: Page number
        page_size: Results per page
        status: Optional status filter

    Returns:
        List of workflows
    """
    from src.api.server import parallel_executor

    # Get all jobs
    all_jobs = list(parallel_executor.jobs.values())

    # Filter by status if provided
    if status:
        all_jobs = [j for j in all_jobs if j.status.value == status]

    # Sort by submitted time (newest first)
    all_jobs.sort(key=lambda j: j.submitted_at, reverse=True)

    # Pagination
    total = len(all_jobs)
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    page_jobs = all_jobs[start_idx:end_idx]

    # Convert to response models
    workflows = [
        WorkflowResponse(
            workflow_id=job.job_id,
            cve_id=job.cve_id,
            status=job.status.value,
            priority=job.priority.name.lower(),
            submitted_at=job.submitted_at,
            started_at=job.started_at if job.started_at else None,
            completed_at=job.completed_at if job.completed_at else None,
            wait_time=job.wait_time,
            execution_time=job.execution_time,
            result=job.result,
            error=job.error,
        )
        for job in page_jobs
    ]

    return WorkflowListResponse(
        workflows=workflows,
        total=total,
        page=page,
        page_size=page_size,
    )
