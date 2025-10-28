"""
API tests for workflow endpoints.

Tests workflow submission, retrieval, and management via API.
"""

import pytest
from fastapi.testclient import TestClient
from unittest.mock import AsyncMock, MagicMock, patch

from src.api.server import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def mock_executor():
    """Mock parallel executor."""
    with patch("src.api.routes.workflows.parallel_executor") as mock:
        mock.submit = AsyncMock(return_value="test-workflow-id")
        mock.submit_batch = AsyncMock(return_value=["wf-1", "wf-2"])
        mock.get_job_status = AsyncMock(return_value={
            "job_id": "test-workflow-id",
            "cve_id": "CVE-2023-0001",
            "status": "queued",
            "priority": "normal",
            "submitted_at": "2023-10-28T12:00:00",
        })
        mock.cancel_job = AsyncMock(return_value=True)
        mock.jobs = {}
        yield mock


class TestWorkflowsAPI:
    """Test workflow API endpoints."""

    def test_submit_workflow(self, client, mock_executor):
        """Test submitting a workflow."""
        response = client.post(
            "/api/v1/workflows",
            json={
                "cve_id": "CVE-2023-0001",
                "priority": "high"
            }
        )

        assert response.status_code == 200
        data = response.json()
        assert data["workflow_id"] == "test-workflow-id"
        assert data["cve_id"] == "CVE-2023-0001"
        assert data["status"] == "queued"

    def test_submit_workflow_invalid_cve(self, client):
        """Test submitting workflow with invalid CVE ID."""
        response = client.post(
            "/api/v1/workflows",
            json={
                "cve_id": "INVALID",
                "priority": "normal"
            }
        )

        assert response.status_code == 422  # Validation error

    def test_submit_workflow_invalid_priority(self, client):
        """Test submitting workflow with invalid priority."""
        response = client.post(
            "/api/v1/workflows",
            json={
                "cve_id": "CVE-2023-0001",
                "priority": "invalid"
            }
        )

        assert response.status_code == 422  # Validation error

    def test_submit_batch_workflows(self, client, mock_executor):
        """Test submitting batch workflows."""
        response = client.post(
            "/api/v1/workflows/batch",
            json={
                "cve_ids": ["CVE-2023-0001", "CVE-2023-0002"],
                "priority": "normal"
            }
        )

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 2

    def test_get_workflow(self, client, mock_executor):
        """Test getting workflow details."""
        response = client.get("/api/v1/workflows/test-workflow-id")

        assert response.status_code == 200
        data = response.json()
        assert data["workflow_id"] == "test-workflow-id"
        assert data["cve_id"] == "CVE-2023-0001"

    def test_get_workflow_not_found(self, client, mock_executor):
        """Test getting non-existent workflow."""
        mock_executor.get_job_status.return_value = None

        response = client.get("/api/v1/workflows/nonexistent")

        assert response.status_code == 404

    def test_get_workflow_status(self, client, mock_executor):
        """Test getting workflow status."""
        response = client.get("/api/v1/workflows/test-workflow-id/status")

        assert response.status_code == 200
        data = response.json()
        assert data["workflow_id"] == "test-workflow-id"
        assert data["status"] == "queued"

    def test_cancel_workflow(self, client, mock_executor):
        """Test cancelling a workflow."""
        response = client.delete("/api/v1/workflows/test-workflow-id")

        assert response.status_code == 200
        data = response.json()
        assert data["cancelled"] is True

    def test_cancel_workflow_failed(self, client, mock_executor):
        """Test cancelling workflow that cannot be cancelled."""
        mock_executor.cancel_job.return_value = False

        response = client.delete("/api/v1/workflows/test-workflow-id")

        assert response.status_code == 400

    def test_list_workflows(self, client, mock_executor):
        """Test listing workflows."""
        from src.orchestration.parallel_executor import WorkflowJob, WorkflowStatus, WorkflowPriority
        import time

        # Mock jobs
        mock_executor.jobs = {
            "wf-1": WorkflowJob(
                job_id="wf-1",
                cve_id="CVE-2023-0001",
                priority=WorkflowPriority.HIGH,
                status=WorkflowStatus.COMPLETED,
                submitted_at=time.time(),
            )
        }

        response = client.get("/api/v1/workflows?page=1&page_size=10")

        assert response.status_code == 200
        data = response.json()
        assert "workflows" in data
        assert "total" in data
        assert data["page"] == 1
        assert data["page_size"] == 10

    def test_health_check(self, client):
        """Test health check endpoint."""
        response = client.get("/health")

        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "components" in data

    def test_root_endpoint(self, client):
        """Test root endpoint."""
        response = client.get("/")

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "POC Generator API"
        assert "version" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
