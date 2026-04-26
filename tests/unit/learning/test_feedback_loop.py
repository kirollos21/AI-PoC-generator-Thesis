"""
Unit tests for feedback loop system.

Tests feedback processing, failure analysis, and refinement generation.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

from src.learning.feedback_loop import FeedbackLoop
from src.learning.models import (
    FeedbackData,
    FailureReason,
    RefinementType,
)


class TestFeedbackModels:
    """Test feedback data models."""

    def test_feedback_data_creation(self):
        """Test creating feedback data."""
        feedback = FeedbackData(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            success=False,
            attempt_number=1,
        )

        assert feedback.cve_id == "CVE-2023-0001"
        assert feedback.exploit_id == "exploit-123"
        assert not feedback.success
        assert feedback.attempt_number == 1
        assert isinstance(feedback.timestamp, datetime)

    def test_feedback_data_to_dict(self):
        """Test feedback serialization."""
        feedback = FeedbackData(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            success=True,
            attempt_number=2,
        )

        data = feedback.to_dict()

        assert data["cve_id"] == "CVE-2023-0001"
        assert data["success"] is True
        assert data["attempt_number"] == 2

    def test_feedback_data_from_dict(self):
        """Test feedback deserialization."""
        data = {
            "cve_id": "CVE-2023-0001",
            "exploit_id": "exploit-123",
            "success": False,
            "attempt_number": 1,
            "timestamp": datetime.utcnow().isoformat(),
            "failure_reasons": ["timeout"],
            "error_messages": ["Connection timeout"],
            "suggestions": ["Increase timeout"],
            "refinements": [],
        }

        feedback = FeedbackData.from_dict(data)

        assert feedback.cve_id == "CVE-2023-0001"
        assert feedback.failure_reasons[0] == FailureReason.TIMEOUT


class TestFeedbackLoop:
    """Test feedback loop functionality."""

    @pytest.fixture
    def mock_redis_client(self):
        """Create mock Redis client."""
        client = AsyncMock()
        client.set_async = AsyncMock()
        client.get_async = AsyncMock()
        client._async_client = AsyncMock()
        client._async_client.lpush = AsyncMock()
        client._async_client.ltrim = AsyncMock()
        client._async_client.expire = AsyncMock()
        client._async_client.lrange = AsyncMock(return_value=[])
        client._async_client.scan_iter = MagicMock()
        return client

    @pytest.fixture
    def feedback_loop(self, mock_redis_client):
        """Create feedback loop instance."""
        return FeedbackLoop(redis_client=mock_redis_client)

    @pytest.mark.asyncio
    async def test_process_successful_validation(
        self, feedback_loop, mock_redis_client
    ):
        """Test processing successful validation."""
        validation_result = {
            "success": True,
            "execution_time": 5.2,
            "exit_code": 0,
            "stdout": "Exploit successful!",
            "stderr": "",
        }

        feedback = await feedback_loop.process_validation_result(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            exploit_code="print('pwned')",
            validation_result=validation_result,
            attempt_number=1,
        )

        assert feedback.success is True
        assert feedback.cve_id == "CVE-2023-0001"
        assert feedback.execution_time == 5.2
        assert feedback.exit_code == 0

        # Should store success pattern
        mock_redis_client.set_async.assert_called()

    @pytest.mark.asyncio
    async def test_process_failed_validation_timeout(
        self, feedback_loop, mock_redis_client
    ):
        """Test processing failed validation with timeout."""
        validation_result = {
            "success": False,
            "timeout": True,
            "exit_code": -1,
            "stdout": "",
            "stderr": "Command timed out",
        }

        feedback = await feedback_loop.process_validation_result(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            exploit_code="while True: pass",
            validation_result=validation_result,
            attempt_number=1,
        )

        assert not feedback.success
        assert FailureReason.TIMEOUT in feedback.failure_reasons
        assert len(feedback.suggestions) > 0
        assert len(feedback.refinements) > 0

        # Check for timeout-specific suggestions
        assert any("timeout" in s.lower() for s in feedback.suggestions)

    @pytest.mark.asyncio
    async def test_process_failed_validation_syntax_error(
        self, feedback_loop, mock_redis_client
    ):
        """Test processing failed validation with syntax error."""
        validation_result = {
            "success": False,
            "exit_code": 1,
            "stdout": "",
            "stderr": "SyntaxError: invalid syntax on line 5",
        }

        feedback = await feedback_loop.process_validation_result(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            exploit_code="print('test'",
            validation_result=validation_result,
            attempt_number=1,
        )

        assert not feedback.success
        assert FailureReason.SYNTAX_ERROR in feedback.failure_reasons
        assert any("syntax" in s.lower() for s in feedback.suggestions)

    @pytest.mark.asyncio
    async def test_process_failed_validation_connection_refused(
        self, feedback_loop, mock_redis_client
    ):
        """Test processing failed validation with connection error."""
        validation_result = {
            "success": False,
            "exit_code": 1,
            "stdout": "",
            "stderr": "Connection refused to target",
            "logs": "Cannot connect to http://target:8080",
        }

        feedback = await feedback_loop.process_validation_result(
            cve_id="CVE-2023-0001",
            exploit_id="exploit-123",
            exploit_code="requests.get('http://target:8080')",
            validation_result=validation_result,
            attempt_number=1,
        )

        assert not feedback.success
        assert FailureReason.CONNECTION_REFUSED in feedback.failure_reasons
        assert any("connection" in s.lower() for s in feedback.suggestions)

        # Should have refinement for retry logic
        retry_refinement = next(
            (
                r
                for r in feedback.refinements
                if r.refinement_type == RefinementType.UPDATE_TARGET_URL
            ),
            None,
        )
        assert retry_refinement is not None
        assert "retry" in retry_refinement.code_changes.lower()

    def test_identify_failure_reasons_multiple(self, feedback_loop):
        """Test identifying multiple failure reasons."""
        validation_result = {
            "timeout": True,
            "stdout": "Connection refused",
            "stderr": "SyntaxError: invalid",
            "logs": "",
        }

        reasons = feedback_loop._identify_failure_reasons(validation_result)

        assert FailureReason.TIMEOUT in reasons
        assert FailureReason.CONNECTION_REFUSED in reasons
        assert FailureReason.SYNTAX_ERROR in reasons

    def test_identify_failure_reasons_unknown(self, feedback_loop):
        """Test unknown failure reason."""
        validation_result = {
            "timeout": False,
            "stdout": "Something went wrong",
            "stderr": "",
            "logs": "",
        }

        reasons = feedback_loop._identify_failure_reasons(validation_result)

        assert FailureReason.UNKNOWN in reasons

    def test_extract_error_messages(self, feedback_loop):
        """Test extracting error messages."""
        validation_result = {
            "stderr": """
Error: Connection failed
Exception: Invalid response
[ERROR] Database unavailable
""",
            "stdout": "Failed to connect",
        }

        errors = feedback_loop._extract_error_messages(validation_result)

        assert len(errors) > 0
        assert any("Error:" in e for e in errors)
        assert any("Exception:" in e for e in errors)

    def test_generate_refinements_timeout(self, feedback_loop):
        """Test generating refinements for timeout."""
        refinements = feedback_loop._generate_refinements(
            exploit_code="import time; time.sleep(1000)",
            validation_result={"timeout": True},
            failure_reasons=[FailureReason.TIMEOUT],
        )

        timeout_refinement = next(
            (
                r
                for r in refinements
                if r.refinement_type == RefinementType.INCREASE_TIMEOUT
            ),
            None,
        )
        assert timeout_refinement is not None
        assert timeout_refinement.priority >= 7

    def test_generate_refinements_authentication(self, feedback_loop):
        """Test generating refinements for auth failure."""
        refinements = feedback_loop._generate_refinements(
            exploit_code="requests.get(url)",
            validation_result={"stderr": "Unauthorized"},
            failure_reasons=[FailureReason.AUTHENTICATION_FAILED],
        )

        auth_refinement = next(
            (
                r
                for r in refinements
                if r.refinement_type == RefinementType.ADD_AUTHENTICATION
            ),
            None,
        )
        assert auth_refinement is not None
        assert "Authorization" in auth_refinement.code_changes

    def test_generate_refinements_payload_blocked(self, feedback_loop):
        """Test generating refinements for blocked payload."""
        refinements = feedback_loop._generate_refinements(
            exploit_code="payload = \"<script>alert(1)</script>\"",
            validation_result={"stdout": "Request blocked by WAF"},
            failure_reasons=[FailureReason.PAYLOAD_BLOCKED],
        )

        payload_refinement = next(
            (
                r
                for r in refinements
                if r.refinement_type == RefinementType.ADJUST_PAYLOAD
            ),
            None,
        )
        assert payload_refinement is not None
        assert "encode" in payload_refinement.code_changes.lower()

    @pytest.mark.asyncio
    async def test_get_feedback_history(self, feedback_loop, mock_redis_client):
        """Test getting feedback history."""
        # Mock history retrieval
        mock_redis_client._async_client.lrange.return_value = [
            b"exploit-123",
            b"exploit-456",
        ]

        feedback_data = {
            "cve_id": "CVE-2023-0001",
            "exploit_id": "exploit-123",
            "success": False,
            "attempt_number": 1,
            "timestamp": datetime.utcnow().isoformat(),
            "failure_reasons": [],
            "error_messages": [],
            "suggestions": [],
            "refinements": [],
        }

        mock_redis_client.get_async.return_value = feedback_data

        history = await feedback_loop.get_feedback_history("CVE-2023-0001", limit=10)

        assert len(history) == 2
        mock_redis_client._async_client.lrange.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_success_patterns(self, feedback_loop, mock_redis_client):
        """Test getting success patterns."""

        async def mock_scan_iter(match):
            keys = [
                b"feedback:success:CVE-2023-0001:exploit-1",
                b"feedback:success:CVE-2023-0001:exploit-2",
            ]
            for key in keys:
                yield key

        mock_redis_client._async_client.scan_iter.return_value = mock_scan_iter(
            "feedback:success:CVE-2023-0001:*"
        )

        pattern_data = {
            "cve_id": "CVE-2023-0001",
            "exploit_id": "exploit-1",
            "exploit_code": "print('pwned')",
            "validation_result": {"success": True},
        }

        mock_redis_client.get_async.return_value = pattern_data

        patterns = await feedback_loop.get_success_patterns("CVE-2023-0001")

        assert len(patterns) == 2
        assert all("exploit_code" in p for p in patterns)

    def test_generate_suggestions_comprehensive(self, feedback_loop):
        """Test generating comprehensive suggestions."""
        validation_result = {
            "timeout": True,
            "stdout": "404 Not Found",
            "stderr": "Connection refused\nUnauthorized access",
        }

        suggestions = feedback_loop._generate_suggestions(
            "exploit_code", validation_result
        )

        # Should have suggestions for all identified issues
        assert any("timeout" in s.lower() for s in suggestions)
        assert any("url" in s.lower() or "endpoint" in s.lower() for s in suggestions)
        assert any(
            "connection" in s.lower() or "network" in s.lower() for s in suggestions
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
