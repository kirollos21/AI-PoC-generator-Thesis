"""
Learning engine for building knowledge from exploit validation results.

Uses pattern recognition, similarity matching, and strategy optimization
to improve exploit generation over time.
"""

import json
import uuid
import structlog
from datetime import datetime
from typing import Any, Optional

from src.learning.models import ExploitPattern, LearningMetrics
from src.learning.pattern_library import PatternLibrary
from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)


class LearningEngine:
    """
    Learning engine for building knowledge from exploits.

    Features:
    - Pattern recognition from successful exploits
    - CVE similarity matching
    - Strategy optimization
    - Parameter tuning
    """

    def __init__(
        self,
        pattern_library: Optional[PatternLibrary] = None,
        redis_client: Optional[RedisClient] = None,
    ):
        """
        Initialize learning engine.

        Args:
            pattern_library: Pattern library for storing patterns
            redis_client: Redis client for caching
        """
        self.pattern_library = pattern_library or PatternLibrary()
        self.redis_client = redis_client or RedisClient()
        self.logger = logger.bind(component="learning_engine")

        # Learning metrics
        self.metrics = LearningMetrics()

    async def learn_from_exploit(
        self,
        cve_id: str,
        cve_data: dict[str, Any],
        exploit: dict[str, Any],
        validation_result: dict[str, Any],
    ) -> Optional[ExploitPattern]:
        """
        Learn from a successful exploit.

        Args:
            cve_id: CVE identifier
            cve_data: CVE metadata (type, CWE, description, etc.)
            exploit: Exploit data (code, strategy, etc.)
            validation_result: Validation result

        Returns:
            Created or updated exploit pattern, None if failed
        """
        self.logger.info(
            "learning_from_exploit",
            cve_id=cve_id,
            success=validation_result.get("success", False),
        )

        # Only learn from successful exploits
        if not validation_result.get("success", False):
            self.logger.debug(
                "skipping_failed_exploit",
                cve_id=cve_id,
            )
            return None

        # Extract features from CVE and exploit
        features = self._extract_features(cve_data, exploit)

        # Find similar CVEs
        similar_cves = await self._find_similar_cves(features)

        # Create or update pattern
        pattern = await self.pattern_library.add_or_update_pattern(
            vulnerability_type=cve_data.get("vulnerability_type", "unknown"),
            cwe_id=cve_data.get("cwe_id"),
            exploit_code=exploit.get("code", ""),
            metadata={
                "cve_id": cve_id,
                "attack_vector": exploit.get("attack_vector", ""),
                "execution_time": validation_result.get("execution_time"),
                "features": features,
            },
        )

        # Update similarity graph
        await self._update_similarity_graph(
            cve_id=cve_id,
            pattern_id=pattern.pattern_id,
            similar_cves=similar_cves,
            features=features,
        )

        # Update metrics
        self.metrics.successful_exploits += 1
        self.metrics.total_exploits += 1
        if similar_cves:
            self.metrics.patterns_reused += 1
        else:
            self.metrics.patterns_created += 1

        self.logger.info(
            "pattern_learned",
            cve_id=cve_id,
            pattern_id=pattern.pattern_id,
            similar_cves=len(similar_cves),
        )

        return pattern

    async def recommend_strategy(
        self,
        cve_data: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Recommend exploit generation strategy for a CVE.

        Args:
            cve_data: CVE metadata

        Returns:
            Strategy recommendation with confidence score
        """
        self.logger.info(
            "recommending_strategy",
            cve_id=cve_data.get("cve_id", "unknown"),
            vuln_type=cve_data.get("vulnerability_type", "unknown"),
        )

        # Extract features
        features = self._extract_features(cve_data, {})

        # Find similar successful CVEs
        similar = await self._find_similar_cves(features, limit=5)

        if similar:
            # Use successful strategy from similar CVE
            best_match = similar[0]

            # Get pattern
            pattern = await self.pattern_library.get_pattern(
                best_match["pattern_id"]
            )

            if pattern:
                self.logger.info(
                    "strategy_recommended",
                    strategy="pattern_based",
                    pattern_id=pattern.pattern_id,
                    confidence=best_match["similarity"],
                )

                return {
                    "strategy": "pattern_based",
                    "pattern": pattern,
                    "confidence": best_match["similarity"],
                    "similar_cves": [s["cve_id"] for s in similar[:3]],
                    "reason": f"Similar to {best_match['cve_id']} ({best_match['similarity']:.2%} match)",
                }

        # No similar patterns - use LLM generation
        self.logger.info(
            "strategy_recommended",
            strategy="llm_based",
            confidence=0.5,
        )

        return {
            "strategy": "llm_based",
            "confidence": 0.5,
            "reason": "No similar patterns found, using LLM generation",
        }

    def _extract_features(
        self,
        cve_data: dict[str, Any],
        exploit: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Extract features from CVE and exploit for similarity matching.

        Args:
            cve_data: CVE metadata
            exploit: Exploit data

        Returns:
            Feature dictionary
        """
        features = {
            "vulnerability_type": cve_data.get("vulnerability_type", "unknown"),
            "cwe_id": cve_data.get("cwe_id"),
            "cvss_score": cve_data.get("cvss_score", 0.0),
            "attack_vector": cve_data.get("attack_vector", "network"),
            "attack_complexity": cve_data.get("attack_complexity", "low"),
        }

        # Add exploit features if available
        if exploit:
            features["exploit_attack_vector"] = exploit.get("attack_vector", "")
            features["exploit_strategy"] = exploit.get("strategy", "")

        # Extract keywords from description
        description = cve_data.get("description", "").lower()
        keywords = self._extract_keywords(description)
        features["keywords"] = keywords

        return features

    def _extract_keywords(self, text: str) -> list[str]:
        """
        Extract relevant keywords from text.

        Args:
            text: Text to extract keywords from

        Returns:
            List of keywords
        """
        # Common vulnerability-related keywords
        keyword_patterns = [
            "sql injection",
            "xss",
            "cross-site scripting",
            "remote code execution",
            "rce",
            "buffer overflow",
            "authentication bypass",
            "csrf",
            "ssrf",
            "path traversal",
            "file upload",
            "deserialization",
            "xxe",
            "command injection",
            "ldap injection",
        ]

        keywords = []
        for pattern in keyword_patterns:
            if pattern in text:
                keywords.append(pattern)

        return keywords

    async def _find_similar_cves(
        self,
        features: dict[str, Any],
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """
        Find similar CVEs based on features.

        Args:
            features: Feature dictionary
            limit: Maximum number of results

        Returns:
            List of similar CVE data with similarity scores
        """
        # Get all patterns for the vulnerability type
        vuln_type = features.get("vulnerability_type", "unknown")

        patterns = await self.pattern_library.find_patterns_by_type(vuln_type)

        if not patterns:
            return []

        # Calculate similarity for each pattern
        similarities = []
        for pattern in patterns:
            similarity = self._calculate_similarity(features, pattern)

            similarities.append(
                {
                    "cve_id": pattern.metadata.get("cve_id", "unknown"),
                    "pattern_id": pattern.pattern_id,
                    "similarity": similarity,
                    "pattern": pattern,
                }
            )

        # Sort by similarity (descending)
        similarities.sort(key=lambda x: x["similarity"], reverse=True)

        # Return top results
        return similarities[:limit]

    def _calculate_similarity(
        self,
        features: dict[str, Any],
        pattern: ExploitPattern,
    ) -> float:
        """
        Calculate similarity between features and a pattern.

        Args:
            features: Feature dictionary
            pattern: Exploit pattern

        Returns:
            Similarity score (0.0 to 1.0)
        """
        score = 0.0
        weight_sum = 0.0

        # Vulnerability type (weight: 0.3)
        if features.get("vulnerability_type") == pattern.vulnerability_type:
            score += 0.3
        weight_sum += 0.3

        # CWE ID (weight: 0.2)
        if features.get("cwe_id") == pattern.cwe_id:
            score += 0.2
        weight_sum += 0.2

        # Attack vector (weight: 0.15) — skip when pattern has no data for this field
        if pattern.attack_vector:
            if features.get("attack_vector") == pattern.attack_vector:
                score += 0.15
            weight_sum += 0.15

        # CVSS score similarity (weight: 0.1)
        pattern_features = pattern.metadata.get("features", {})
        if "cvss_score" in features and "cvss_score" in pattern_features:
            score_diff = abs(
                features["cvss_score"] - pattern_features["cvss_score"]
            )
            score += max(0, 0.1 * (1 - score_diff / 10.0))
        weight_sum += 0.1

        # Keyword overlap (weight: 0.25)
        feature_keywords = set(features.get("keywords", []))
        pattern_keywords = set(pattern_features.get("keywords", []))

        if feature_keywords and pattern_keywords:
            overlap = len(feature_keywords & pattern_keywords)
            total = len(feature_keywords | pattern_keywords)
            keyword_similarity = overlap / total if total > 0 else 0.0
            score += 0.25 * keyword_similarity
        weight_sum += 0.25

        # Normalize score
        return score / weight_sum if weight_sum > 0 else 0.0

    async def _update_similarity_graph(
        self,
        cve_id: str,
        pattern_id: str,
        similar_cves: list[dict[str, Any]],
        features: dict[str, Any],
    ) -> None:
        """
        Update CVE similarity graph.

        Args:
            cve_id: CVE identifier
            pattern_id: Pattern identifier
            similar_cves: List of similar CVEs
            features: Feature dictionary
        """
        # Store in Redis for quick lookups
        key = f"similarity:{cve_id}"

        similarity_data = {
            "cve_id": cve_id,
            "pattern_id": pattern_id,
            "features": features,
            "similar_cves": [
                {
                    "cve_id": s["cve_id"],
                    "pattern_id": s["pattern_id"],
                    "similarity": s["similarity"],
                }
                for s in similar_cves[:10]
            ],
            "updated_at": datetime.utcnow().isoformat(),
        }

        await self.redis_client.set_async(
            key,
            similarity_data,
            ttl=86400 * 30,  # Keep for 30 days
        )

        self.logger.debug(
            "similarity_graph_updated",
            cve_id=cve_id,
            similar_count=len(similar_cves),
        )

    async def get_similar_cves(
        self,
        cve_id: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """
        Get similar CVEs for a given CVE.

        Args:
            cve_id: CVE identifier
            limit: Maximum number of results

        Returns:
            List of similar CVEs
        """
        key = f"similarity:{cve_id}"
        data = await self.redis_client.get_async(key)

        if not data:
            return []

        similar = data.get("similar_cves", [])
        return similar[:limit]

    def get_metrics(self) -> LearningMetrics:
        """
        Get learning metrics.

        Returns:
            Learning metrics
        """
        # Update calculated metrics
        if self.metrics.total_exploits > 0:
            self.metrics.pattern_success_rate = (
                self.metrics.patterns_reused / self.metrics.total_exploits
            )

        return self.metrics

    async def export_knowledge(self, file_path: str) -> None:
        """
        Export learning knowledge to file.

        Args:
            file_path: Path to export file
        """
        knowledge = {
            "patterns": [],
            "metrics": self.metrics.to_dict(),
            "exported_at": datetime.utcnow().isoformat(),
        }

        # Get all patterns
        for vuln_type in ["sqli", "xss", "rce", "other"]:
            patterns = await self.pattern_library.find_patterns_by_type(vuln_type)
            for pattern in patterns:
                knowledge["patterns"].append(pattern.to_dict())

        # Write to file
        with open(file_path, "w") as f:
            json.dump(knowledge, f, indent=2)

        self.logger.info(
            "knowledge_exported",
            file_path=file_path,
            pattern_count=len(knowledge["patterns"]),
        )

    async def import_knowledge(self, file_path: str) -> int:
        """
        Import learning knowledge from file.

        Args:
            file_path: Path to import file

        Returns:
            Number of patterns imported
        """
        with open(file_path, "r") as f:
            knowledge = json.load(f)

        imported = 0
        for pattern_data in knowledge.get("patterns", []):
            pattern = ExploitPattern.from_dict(pattern_data)
            await self.pattern_library.store_pattern(pattern)
            imported += 1

        self.logger.info(
            "knowledge_imported",
            file_path=file_path,
            patterns_imported=imported,
        )

        return imported
