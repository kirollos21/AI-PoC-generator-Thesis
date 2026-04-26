"""
Feedback loop for learning from exploit validation results.

Processes validation results, identifies failure patterns, and generates
refinement suggestions to improve future exploit attempts.
"""

import re
import structlog
from datetime import datetime
from typing import Any, Optional

from src.learning.models import (
    FeedbackData,
    FailureReason,
    RefinementSuggestion,
    RefinementType,
)
from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)


class FeedbackLoop:
    """
    Feedback loop for learning from validation results.

    Analyzes exploit validation outcomes and generates actionable feedback
    for improving future attempts.
    """

    def __init__(
        self,
        redis_client: Optional[RedisClient] = None,
        max_feedback_history: int = 1000,
    ):
        """
        Initialize feedback loop.

        Args:
            redis_client: Redis client for storing feedback
            max_feedback_history: Maximum feedback entries to keep per CVE
        """
        self.redis_client = redis_client or RedisClient()
        self.max_feedback_history = max_feedback_history
        self.logger = logger.bind(component="feedback_loop")

    async def process_validation_result(
        self,
        cve_id: str,
        exploit_id: str,
        exploit_code: str,
        validation_result: dict[str, Any],
        attempt_number: int,
    ) -> FeedbackData:
        """
        Process validation result and generate feedback.

        Args:
            cve_id: CVE identifier
            exploit_id: Exploit attempt identifier
            exploit_code: The exploit code that was validated
            validation_result: Validation result from ValidatorAgent
            attempt_number: Attempt number for this exploit

        Returns:
            Feedback data with analysis and suggestions
        """
        self.logger.info(
            "processing_validation_result",
            cve_id=cve_id,
            exploit_id=exploit_id,
            success=validation_result.get("success", False),
            attempt=attempt_number,
        )

        # Create base feedback
        feedback = FeedbackData(
            cve_id=cve_id,
            exploit_id=exploit_id,
            success=validation_result.get("success", False),
            attempt_number=attempt_number,
            execution_time=validation_result.get("execution_time"),
            exit_code=validation_result.get("exit_code"),
            stdout=validation_result.get("stdout", ""),
            stderr=validation_result.get("stderr", ""),
        )

        if feedback.success:
            # Store successful pattern
            await self._store_success_pattern(
                cve_id=cve_id,
                exploit_id=exploit_id,
                exploit_code=exploit_code,
                validation_result=validation_result,
            )
        else:
            # Analyze failure and generate refinements
            feedback.failure_reasons = self._identify_failure_reasons(
                validation_result
            )
            feedback.error_messages = self._extract_error_messages(
                validation_result
            )
            feedback.suggestions = self._generate_suggestions(
                exploit_code, validation_result
            )
            feedback.refinements = self._generate_refinements(
                exploit_code, validation_result, feedback.failure_reasons
            )

        # Store feedback
        await self._store_feedback(feedback)

        self.logger.info(
            "feedback_generated",
            cve_id=cve_id,
            success=feedback.success,
            failure_reasons=len(feedback.failure_reasons),
            suggestions=len(feedback.suggestions),
            refinements=len(feedback.refinements),
        )

        return feedback

    def _identify_failure_reasons(
        self, validation_result: dict[str, Any]
    ) -> list[FailureReason]:
        """
        Identify reasons for validation failure.

        Args:
            validation_result: Validation result data

        Returns:
            List of identified failure reasons
        """
        reasons = []
        stdout = validation_result.get("stdout", "").lower()
        stderr = validation_result.get("stderr", "").lower()
        logs = validation_result.get("logs", "").lower()
        combined = f"{stdout} {stderr} {logs}"

        # Check for timeout
        if validation_result.get("timeout", False):
            reasons.append(FailureReason.TIMEOUT)

        # Check for syntax errors
        syntax_patterns = [
            r"syntaxerror",
            r"unexpected token",
            r"invalid syntax",
            r"parse error",
        ]
        if any(re.search(pattern, combined) for pattern in syntax_patterns):
            reasons.append(FailureReason.SYNTAX_ERROR)

        # Check for connection issues
        connection_patterns = [
            r"connection refused",
            r"connection reset",
            r"connection timeout",
            r"cannot connect",
            r"network unreachable",
        ]
        if any(re.search(pattern, combined) for pattern in connection_patterns):
            reasons.append(FailureReason.CONNECTION_REFUSED)

        # Check for authentication failures
        auth_patterns = [
            r"authentication failed",
            r"unauthorized",
            r"access denied",
            r"permission denied",
            r"invalid credentials",
        ]
        if any(re.search(pattern, combined) for pattern in auth_patterns):
            reasons.append(FailureReason.AUTHENTICATION_FAILED)

        # Check for wrong target
        if re.search(r"404 not found|page not found|invalid url", combined):
            reasons.append(FailureReason.WRONG_TARGET)

        # Check for payload blocking
        blocked_patterns = [
            r"blocked",
            r"filtered",
            r"waf",
            r"firewall",
            r"rate limit",
        ]
        if any(re.search(pattern, combined) for pattern in blocked_patterns):
            reasons.append(FailureReason.PAYLOAD_BLOCKED)

        # Check for environment errors
        env_patterns = [
            r"docker.*error",
            r"container.*failed",
            r"service unavailable",
        ]
        if any(re.search(pattern, combined) for pattern in env_patterns):
            reasons.append(FailureReason.ENVIRONMENT_ERROR)

        # Default to unknown if no specific reason found
        if not reasons:
            reasons.append(FailureReason.UNKNOWN)

        return reasons

    def _extract_error_messages(
        self, validation_result: dict[str, Any]
    ) -> list[str]:
        """
        Extract relevant error messages from validation output.

        Args:
            validation_result: Validation result data

        Returns:
            List of error messages
        """
        error_messages = []
        stderr = validation_result.get("stderr", "")
        stdout = validation_result.get("stdout", "")

        # Extract from stderr
        if stderr:
            # Look for common error patterns
            error_patterns = [
                r"Error:.*",
                r"Exception:.*",
                r"Traceback.*",
                r"\[ERROR\].*",
                r"FAILED.*",
            ]
            for pattern in error_patterns:
                matches = re.findall(pattern, stderr, re.MULTILINE)
                error_messages.extend(matches[:5])  # Limit to 5 per pattern

        # Also check stdout for errors
        if "error" in stdout.lower() or "failed" in stdout.lower():
            lines = stdout.split("\n")
            error_lines = [
                line
                for line in lines
                if "error" in line.lower() or "failed" in line.lower()
            ]
            error_messages.extend(error_lines[:5])

        return list(set(error_messages))  # Remove duplicates

    def _generate_suggestions(
        self, exploit_code: str, validation_result: dict[str, Any]
    ) -> list[str]:
        """
        Generate human-readable suggestions for improvement.

        Args:
            exploit_code: The exploit code that failed
            validation_result: Validation result data

        Returns:
            List of suggestion strings
        """
        suggestions = []
        stdout = validation_result.get("stdout", "").lower()
        stderr = validation_result.get("stderr", "").lower()
        combined = f"{stdout} {stderr}"

        # Timeout suggestions
        if validation_result.get("timeout", False):
            suggestions.append("Increase timeout value for slower operations")
            suggestions.append("Check for infinite loops in exploit code")
            suggestions.append("Add progress indicators to track execution")

        # Syntax error suggestions
        if "syntaxerror" in combined or "invalid syntax" in combined:
            suggestions.append("Review code syntax for errors")
            suggestions.append("Check for missing quotes, brackets, or parentheses")
            suggestions.append("Validate Python/language syntax")

        # Connection suggestions
        if "connection refused" in combined or "cannot connect" in combined:
            suggestions.append("Verify target URL is correct")
            suggestions.append("Check if service is running in environment")
            suggestions.append("Check connection: ensure network connectivity to target")
            suggestions.append("Add retry logic with exponential backoff")

        # Authentication suggestions
        if "unauthorized" in combined or "authentication" in combined:
            suggestions.append("Add authentication credentials if required")
            suggestions.append("Check if target requires login")
            suggestions.append("Verify authentication method (Basic, OAuth, etc.)")

        # 404 suggestions
        if "404" in combined or "not found" in combined:
            suggestions.append("Update target URL to correct endpoint")
            suggestions.append("Check if path or route has changed")
            suggestions.append("Enumerate available endpoints")

        # Payload blocking suggestions
        if any(
            word in combined for word in ["blocked", "filtered", "waf", "firewall"]
        ):
            suggestions.append("Try payload encoding or obfuscation")
            suggestions.append("Use alternate attack vectors")
            suggestions.append("Adjust request headers to avoid detection")

        # Generic suggestion if nothing specific
        if not suggestions:
            suggestions.append("Review validation logs for error details")
            suggestions.append("Test exploit components individually")
            suggestions.append("Verify environment configuration")

        return suggestions

    def _generate_refinements(
        self,
        exploit_code: str,
        validation_result: dict[str, Any],
        failure_reasons: list[FailureReason],
    ) -> list[RefinementSuggestion]:
        """
        Generate specific refinement suggestions with code changes.

        Args:
            exploit_code: The exploit code that failed
            validation_result: Validation result data
            failure_reasons: Identified failure reasons

        Returns:
            List of refinement suggestions
        """
        refinements = []

        # Timeout refinements
        if FailureReason.TIMEOUT in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.INCREASE_TIMEOUT,
                    description="Increase timeout from 30s to 60s",
                    priority=7,
                    parameters={"timeout": 60},
                )
            )

        # Syntax error refinements
        if FailureReason.SYNTAX_ERROR in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.FIX_SYNTAX,
                    description="Fix syntax errors detected in validation",
                    priority=10,
                    code_changes="Review and fix syntax errors in exploit code",
                )
            )

        # Connection refinements
        if FailureReason.CONNECTION_REFUSED in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.UPDATE_TARGET_URL,
                    description="Update target URL and add retry logic",
                    priority=8,
                    code_changes="""
# Add retry logic
import time
max_retries = 3
for attempt in range(max_retries):
    try:
        response = requests.get(TARGET_URL)
        break
    except requests.ConnectionError:
        if attempt < max_retries - 1:
            time.sleep(2 ** attempt)  # Exponential backoff
        else:
            raise
""",
                )
            )

        # Authentication refinements
        if FailureReason.AUTHENTICATION_FAILED in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.ADD_AUTHENTICATION,
                    description="Add authentication to requests",
                    priority=9,
                    code_changes="""
# Add authentication
headers = {
    'Authorization': 'Bearer <token>',
    # or Basic Auth:
    # 'Authorization': 'Basic ' + base64.b64encode(b'user:pass').decode()
}
response = requests.get(TARGET_URL, headers=headers)
""",
                )
            )

        # Wrong target refinements
        if FailureReason.WRONG_TARGET in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.UPDATE_TARGET_URL,
                    description="Correct target URL path",
                    priority=9,
                )
            )

        # Payload blocking refinements
        if FailureReason.PAYLOAD_BLOCKED in failure_reasons:
            refinements.append(
                RefinementSuggestion(
                    refinement_type=RefinementType.ADJUST_PAYLOAD,
                    description="Encode or obfuscate payload to avoid detection",
                    priority=8,
                    code_changes="""
# URL encode payload
import urllib.parse
payload_encoded = urllib.parse.quote(payload)

# Or use alternate encoding
import base64
payload_b64 = base64.b64encode(payload.encode()).decode()
""",
                )
            )

        # Improve error handling for all failures
        refinements.append(
            RefinementSuggestion(
                refinement_type=RefinementType.IMPROVE_ERROR_HANDLING,
                description="Add better error handling and logging",
                priority=5,
                code_changes="""
import logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

try:
    # Exploit code here
    pass
except Exception as e:
    logger.error(f"Exploit failed: {e}", exc_info=True)
    raise
""",
            )
        )

        return refinements

    async def _store_success_pattern(
        self,
        cve_id: str,
        exploit_id: str,
        exploit_code: str,
        validation_result: dict[str, Any],
    ) -> None:
        """
        Store successful exploit pattern for future use.

        Args:
            cve_id: CVE identifier
            exploit_id: Exploit identifier
            exploit_code: Successful exploit code
            validation_result: Validation result
        """
        key = f"feedback:success:{cve_id}:{exploit_id}"
        pattern_data = {
            "cve_id": cve_id,
            "exploit_id": exploit_id,
            "exploit_code": exploit_code,
            "validation_result": validation_result,
            "timestamp": datetime.utcnow().isoformat(),
        }

        await self.redis_client.set_async(
            key, pattern_data, ttl=86400 * 30  # Keep for 30 days
        )

        self.logger.info(
            "success_pattern_stored", cve_id=cve_id, exploit_id=exploit_id
        )

    async def _store_feedback(self, feedback: FeedbackData) -> None:
        """
        Store feedback data in Redis.

        Args:
            feedback: Feedback data to store
        """
        # Store individual feedback
        key = f"feedback:{feedback.cve_id}:{feedback.exploit_id}"
        await self.redis_client.set_async(
            key, feedback.to_dict(), ttl=86400 * 7  # Keep for 7 days
        )

        # Add to CVE feedback history (using Redis list)
        history_key = f"feedback:history:{feedback.cve_id}"
        await self.redis_client._async_client.lpush(
            history_key, feedback.exploit_id
        )

        # Trim history to max size
        await self.redis_client._async_client.ltrim(
            history_key, 0, self.max_feedback_history - 1
        )

        # Set expiry on history
        await self.redis_client._async_client.expire(
            history_key, 86400 * 30  # Keep for 30 days
        )

    async def get_feedback_history(
        self, cve_id: str, limit: int = 10
    ) -> list[FeedbackData]:
        """
        Get feedback history for a CVE.

        Args:
            cve_id: CVE identifier
            limit: Maximum number of feedback entries to return

        Returns:
            List of feedback data, most recent first
        """
        history_key = f"feedback:history:{cve_id}"

        # Get exploit IDs from history
        exploit_ids = await self.redis_client._async_client.lrange(
            history_key, 0, limit - 1
        )

        # Fetch feedback for each exploit
        feedback_list = []
        for exploit_id in exploit_ids:
            exploit_id_str = (
                exploit_id.decode() if isinstance(exploit_id, bytes) else exploit_id
            )
            key = f"feedback:{cve_id}:{exploit_id_str}"
            feedback_data = await self.redis_client.get_async(key)

            if feedback_data:
                feedback_list.append(FeedbackData.from_dict(feedback_data))

        return feedback_list

    async def get_success_patterns(self, cve_id: str) -> list[dict[str, Any]]:
        """
        Get successful patterns for a CVE.

        Args:
            cve_id: CVE identifier

        Returns:
            List of successful pattern data
        """
        # Scan for success patterns
        pattern = f"feedback:success:{cve_id}:*"
        keys = []

        async for key in self.redis_client._async_client.scan_iter(match=pattern):
            key_str = key.decode() if isinstance(key, bytes) else key
            keys.append(key_str)

        # Fetch all patterns
        patterns = []
        for key in keys:
            pattern_data = await self.redis_client.get_async(key)
            if pattern_data:
                patterns.append(pattern_data)

        return patterns
