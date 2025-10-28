"""
Exploit pattern library for storing and reusing successful patterns.

Provides storage, retrieval, and matching of exploit patterns
to enable pattern-based exploit generation.
"""

import uuid
import structlog
from datetime import datetime
from typing import Any, Optional

from src.learning.models import ExploitPattern
from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)


class PatternLibrary:
    """
    Library for storing and managing exploit patterns.

    Features:
    - Pattern storage and retrieval
    - Pattern matching by vulnerability type
    - Success rate tracking
    - Usage statistics
    """

    def __init__(self, redis_client: Optional[RedisClient] = None):
        """
        Initialize pattern library.

        Args:
            redis_client: Redis client for storage
        """
        self.redis_client = redis_client or RedisClient()
        self.logger = logger.bind(component="pattern_library")

    async def add_or_update_pattern(
        self,
        vulnerability_type: str,
        cwe_id: Optional[str],
        exploit_code: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> ExploitPattern:
        """
        Add new pattern or update existing one.

        Args:
            vulnerability_type: Type of vulnerability (sqli, xss, etc.)
            cwe_id: CWE identifier
            exploit_code: Exploit code template
            metadata: Additional metadata

        Returns:
            Created or updated exploit pattern
        """
        metadata = metadata or {}

        # Check if similar pattern exists
        existing = await self._find_matching_pattern(
            vulnerability_type, cwe_id, exploit_code
        )

        if existing:
            # Update existing pattern
            existing.usage_count += 1
            existing.updated_at = datetime.utcnow()

            # Update success rate (weighted average)
            # Assuming new usage is successful
            total = existing.usage_count
            existing.success_rate = (
                existing.success_rate * (total - 1) + 1.0
            ) / total

            # Update metadata
            existing.metadata.update(metadata)

            await self.store_pattern(existing)

            self.logger.info(
                "pattern_updated",
                pattern_id=existing.pattern_id,
                usage_count=existing.usage_count,
                success_rate=existing.success_rate,
            )

            return existing

        else:
            # Create new pattern
            pattern_id = str(uuid.uuid4())[:8]

            pattern = ExploitPattern(
                pattern_id=pattern_id,
                vulnerability_type=vulnerability_type,
                cwe_id=cwe_id,
                attack_vector=metadata.get("attack_vector", ""),
                exploit_template=exploit_code,
                success_rate=1.0,  # First success
                usage_count=1,
                parameters=metadata.get("parameters", {}),
                environment_requirements=metadata.get(
                    "environment_requirements", []
                ),
                metadata=metadata,
            )

            await self.store_pattern(pattern)

            self.logger.info(
                "pattern_created",
                pattern_id=pattern_id,
                vuln_type=vulnerability_type,
            )

            return pattern

    async def store_pattern(self, pattern: ExploitPattern) -> None:
        """
        Store pattern in Redis.

        Args:
            pattern: Exploit pattern to store
        """
        # Store pattern
        key = f"pattern:{pattern.pattern_id}"
        await self.redis_client.set_async(
            key,
            pattern.to_dict(),
            ttl=86400 * 90,  # Keep for 90 days
        )

        # Add to type index
        type_key = f"patterns:by_type:{pattern.vulnerability_type}"
        await self.redis_client._async_client.sadd(type_key, pattern.pattern_id)
        await self.redis_client._async_client.expire(
            type_key, 86400 * 90
        )

        # Add to CWE index if available
        if pattern.cwe_id:
            cwe_key = f"patterns:by_cwe:{pattern.cwe_id}"
            await self.redis_client._async_client.sadd(cwe_key, pattern.pattern_id)
            await self.redis_client._async_client.expire(
                cwe_key, 86400 * 90
            )

    async def get_pattern(self, pattern_id: str) -> Optional[ExploitPattern]:
        """
        Get pattern by ID.

        Args:
            pattern_id: Pattern identifier

        Returns:
            Exploit pattern or None if not found
        """
        key = f"pattern:{pattern_id}"
        data = await self.redis_client.get_async(key)

        if not data:
            return None

        return ExploitPattern.from_dict(data)

    async def find_patterns_by_type(
        self, vulnerability_type: str
    ) -> list[ExploitPattern]:
        """
        Find all patterns for a vulnerability type.

        Args:
            vulnerability_type: Vulnerability type

        Returns:
            List of matching patterns
        """
        type_key = f"patterns:by_type:{vulnerability_type}"

        # Get pattern IDs
        pattern_ids = await self.redis_client._async_client.smembers(type_key)

        if not pattern_ids:
            return []

        # Fetch all patterns
        patterns = []
        for pattern_id_bytes in pattern_ids:
            pattern_id = (
                pattern_id_bytes.decode()
                if isinstance(pattern_id_bytes, bytes)
                else pattern_id_bytes
            )

            pattern = await self.get_pattern(pattern_id)
            if pattern:
                patterns.append(pattern)

        # Sort by success rate and usage
        patterns.sort(
            key=lambda p: (p.success_rate, p.usage_count),
            reverse=True,
        )

        return patterns

    async def find_patterns_by_cwe(self, cwe_id: str) -> list[ExploitPattern]:
        """
        Find all patterns for a CWE.

        Args:
            cwe_id: CWE identifier

        Returns:
            List of matching patterns
        """
        cwe_key = f"patterns:by_cwe:{cwe_id}"

        # Get pattern IDs
        pattern_ids = await self.redis_client._async_client.smembers(cwe_key)

        if not pattern_ids:
            return []

        # Fetch all patterns
        patterns = []
        for pattern_id_bytes in pattern_ids:
            pattern_id = (
                pattern_id_bytes.decode()
                if isinstance(pattern_id_bytes, bytes)
                else pattern_id_bytes
            )

            pattern = await self.get_pattern(pattern_id)
            if pattern:
                patterns.append(pattern)

        # Sort by success rate and usage
        patterns.sort(
            key=lambda p: (p.success_rate, p.usage_count),
            reverse=True,
        )

        return patterns

    async def find_matching_pattern(
        self,
        vulnerability_type: str,
        cwe_id: Optional[str] = None,
        min_success_rate: float = 0.7,
    ) -> Optional[ExploitPattern]:
        """
        Find best matching pattern for a vulnerability.

        Args:
            vulnerability_type: Vulnerability type
            cwe_id: Optional CWE identifier for better matching
            min_success_rate: Minimum success rate threshold

        Returns:
            Best matching pattern or None
        """
        # Try CWE-specific patterns first if available
        if cwe_id:
            patterns = await self.find_patterns_by_cwe(cwe_id)
        else:
            patterns = await self.find_patterns_by_type(vulnerability_type)

        if not patterns:
            return None

        # Filter by success rate
        patterns = [p for p in patterns if p.success_rate >= min_success_rate]

        if not patterns:
            return None

        # Return pattern with highest success rate and usage
        return patterns[0]

    async def _find_matching_pattern(
        self,
        vulnerability_type: str,
        cwe_id: Optional[str],
        exploit_code: str,
    ) -> Optional[ExploitPattern]:
        """
        Find existing pattern that matches the given parameters.

        Uses similarity matching to find patterns with similar code.

        Args:
            vulnerability_type: Vulnerability type
            cwe_id: CWE identifier
            exploit_code: Exploit code

        Returns:
            Matching pattern or None
        """
        # Get patterns for this type
        patterns = await self.find_patterns_by_type(vulnerability_type)

        if not patterns:
            return None

        # Simple similarity check (can be enhanced with more sophisticated matching)
        for pattern in patterns:
            # Check CWE match
            if cwe_id and pattern.cwe_id == cwe_id:
                # Check code similarity (simple string similarity)
                similarity = self._calculate_code_similarity(
                    exploit_code, pattern.exploit_template
                )

                if similarity > 0.8:  # 80% similarity threshold
                    return pattern

        return None

    def _calculate_code_similarity(self, code1: str, code2: str) -> float:
        """
        Calculate similarity between two code snippets.

        Simple implementation using string similarity.
        Could be enhanced with AST-based similarity.

        Args:
            code1: First code snippet
            code2: Second code snippet

        Returns:
            Similarity score (0.0 to 1.0)
        """
        # Normalize code
        code1_normalized = self._normalize_code(code1)
        code2_normalized = self._normalize_code(code2)

        if not code1_normalized or not code2_normalized:
            return 0.0

        # Simple character-based similarity
        common = sum(
            1 for c1, c2 in zip(code1_normalized, code2_normalized) if c1 == c2
        )
        max_len = max(len(code1_normalized), len(code2_normalized))

        return common / max_len if max_len > 0 else 0.0

    def _normalize_code(self, code: str) -> str:
        """
        Normalize code for comparison.

        Args:
            code: Code to normalize

        Returns:
            Normalized code
        """
        # Remove whitespace and comments
        lines = code.split("\n")
        normalized_lines = []

        for line in lines:
            # Remove leading/trailing whitespace
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith("#"):
                continue

            normalized_lines.append(line)

        return "\n".join(normalized_lines)

    async def get_top_patterns(
        self, limit: int = 10
    ) -> list[ExploitPattern]:
        """
        Get top patterns by success rate and usage.

        Args:
            limit: Maximum number of patterns to return

        Returns:
            List of top patterns
        """
        # Get all vulnerability types
        all_patterns = []

        for vuln_type in ["sqli", "xss", "rce", "csrf", "ssrf", "other"]:
            patterns = await self.find_patterns_by_type(vuln_type)
            all_patterns.extend(patterns)

        # Sort by success rate and usage
        all_patterns.sort(
            key=lambda p: (p.success_rate, p.usage_count),
            reverse=True,
        )

        return all_patterns[:limit]

    async def deprecate_pattern(self, pattern_id: str) -> None:
        """
        Deprecate a pattern (mark as no longer recommended).

        Args:
            pattern_id: Pattern identifier
        """
        pattern = await self.get_pattern(pattern_id)

        if not pattern:
            return

        # Mark as deprecated in metadata
        pattern.metadata["deprecated"] = True
        pattern.metadata["deprecated_at"] = datetime.utcnow().isoformat()

        # Lower success rate to prevent future use
        pattern.success_rate = 0.0

        await self.store_pattern(pattern)

        self.logger.info(
            "pattern_deprecated",
            pattern_id=pattern_id,
        )

    async def get_statistics(self) -> dict[str, Any]:
        """
        Get pattern library statistics.

        Returns:
            Statistics dictionary
        """
        stats = {
            "total_patterns": 0,
            "patterns_by_type": {},
            "avg_success_rate": 0.0,
            "total_usage": 0,
        }

        all_patterns = await self.get_top_patterns(limit=1000)

        stats["total_patterns"] = len(all_patterns)

        if all_patterns:
            # Success rate
            stats["avg_success_rate"] = sum(
                p.success_rate for p in all_patterns
            ) / len(all_patterns)

            # Total usage
            stats["total_usage"] = sum(p.usage_count for p in all_patterns)

            # By type
            by_type = {}
            for pattern in all_patterns:
                vuln_type = pattern.vulnerability_type
                if vuln_type not in by_type:
                    by_type[vuln_type] = {
                        "count": 0,
                        "avg_success_rate": 0.0,
                        "total_usage": 0,
                    }

                by_type[vuln_type]["count"] += 1
                by_type[vuln_type]["total_usage"] += pattern.usage_count
                by_type[vuln_type]["avg_success_rate"] += pattern.success_rate

            # Calculate averages
            for vuln_type, data in by_type.items():
                data["avg_success_rate"] /= data["count"]

            stats["patterns_by_type"] = by_type

        return stats
