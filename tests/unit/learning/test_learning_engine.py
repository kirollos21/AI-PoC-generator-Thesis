"""
Unit tests for learning engine.

Tests pattern recognition, similarity matching, and strategy recommendations.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock
from datetime import datetime

from src.learning.learning_engine import LearningEngine
from src.learning.pattern_library import PatternLibrary
from src.learning.models import ExploitPattern


class TestLearningEngine:
    """Test learning engine functionality."""

    @pytest.fixture
    def mock_pattern_library(self):
        """Create mock pattern library."""
        library = AsyncMock(spec=PatternLibrary)
        library.add_or_update_pattern = AsyncMock()
        library.find_patterns_by_type = AsyncMock(return_value=[])
        library.get_pattern = AsyncMock()
        return library

    @pytest.fixture
    def mock_redis_client(self):
        """Create mock Redis client."""
        client = AsyncMock()
        client.set_async = AsyncMock()
        client.get_async = AsyncMock()
        return client

    @pytest.fixture
    def learning_engine(self, mock_pattern_library, mock_redis_client):
        """Create learning engine instance."""
        return LearningEngine(
            pattern_library=mock_pattern_library,
            redis_client=mock_redis_client,
        )

    @pytest.mark.asyncio
    async def test_learn_from_successful_exploit(
        self, learning_engine, mock_pattern_library
    ):
        """Test learning from successful exploit."""
        cve_data = {
            "cve_id": "CVE-2023-0001",
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "cvss_score": 9.8,
            "description": "SQL injection vulnerability",
        }

        exploit = {
            "code": "exploit_code_here",
            "attack_vector": "network",
            "strategy": "union_based",
        }

        validation_result = {
            "success": True,
            "execution_time": 5.2,
        }

        mock_pattern = ExploitPattern(
            pattern_id="pat-123",
            vulnerability_type="sqli",
            cwe_id="CWE-89",
        )
        mock_pattern_library.add_or_update_pattern.return_value = mock_pattern

        pattern = await learning_engine.learn_from_exploit(
            cve_id="CVE-2023-0001",
            cve_data=cve_data,
            exploit=exploit,
            validation_result=validation_result,
        )

        assert pattern is not None
        assert pattern.pattern_id == "pat-123"
        assert learning_engine.metrics.successful_exploits == 1

        mock_pattern_library.add_or_update_pattern.assert_called_once()

    @pytest.mark.asyncio
    async def test_skip_failed_exploit(
        self, learning_engine, mock_pattern_library
    ):
        """Test skipping failed exploit."""
        cve_data = {"cve_id": "CVE-2023-0001", "vulnerability_type": "sqli"}
        exploit = {"code": "failed_exploit"}
        validation_result = {"success": False}

        pattern = await learning_engine.learn_from_exploit(
            cve_id="CVE-2023-0001",
            cve_data=cve_data,
            exploit=exploit,
            validation_result=validation_result,
        )

        assert pattern is None
        mock_pattern_library.add_or_update_pattern.assert_not_called()

    def test_extract_features(self, learning_engine):
        """Test feature extraction from CVE."""
        cve_data = {
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "cvss_score": 9.8,
            "attack_vector": "network",
            "attack_complexity": "low",
            "description": "This is a SQL injection vulnerability in the login form",
        }

        exploit = {
            "attack_vector": "web",
            "strategy": "union_based",
        }

        features = learning_engine._extract_features(cve_data, exploit)

        assert features["vulnerability_type"] == "sqli"
        assert features["cwe_id"] == "CWE-89"
        assert features["cvss_score"] == 9.8
        assert "exploit_attack_vector" in features
        assert "keywords" in features
        assert "sql injection" in features["keywords"]

    def test_extract_keywords(self, learning_engine):
        """Test keyword extraction."""
        text = "This vulnerability allows SQL injection via the username parameter"

        keywords = learning_engine._extract_keywords(text.lower())

        assert "sql injection" in keywords

    @pytest.mark.asyncio
    async def test_recommend_strategy_with_similar_pattern(
        self, learning_engine, mock_pattern_library
    ):
        """Test strategy recommendation with similar pattern."""
        # Create mock pattern
        mock_pattern = ExploitPattern(
            pattern_id="pat-123",
            vulnerability_type="sqli",
            cwe_id="CWE-89",
            exploit_template="exploit_template",
            success_rate=0.95,
            metadata={"cve_id": "CVE-2023-0001", "features": {}},
        )

        mock_pattern_library.find_patterns_by_type.return_value = [mock_pattern]
        mock_pattern_library.get_pattern.return_value = mock_pattern

        cve_data = {
            "cve_id": "CVE-2023-0002",
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "cvss_score": 9.0,
            "description": "SQL injection",
        }

        recommendation = await learning_engine.recommend_strategy(cve_data)

        assert recommendation["strategy"] == "pattern_based"
        assert recommendation["pattern"] == mock_pattern
        assert recommendation["confidence"] > 0.5

    @pytest.mark.asyncio
    async def test_recommend_strategy_no_pattern(
        self, learning_engine, mock_pattern_library
    ):
        """Test strategy recommendation with no similar patterns."""
        mock_pattern_library.find_patterns_by_type.return_value = []

        cve_data = {
            "cve_id": "CVE-2023-0001",
            "vulnerability_type": "sqli",
            "description": "SQL injection",
        }

        recommendation = await learning_engine.recommend_strategy(cve_data)

        assert recommendation["strategy"] == "llm_based"
        assert recommendation["confidence"] == 0.5

    def test_calculate_similarity_exact_match(self, learning_engine):
        """Test similarity calculation with exact match."""
        features = {
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "attack_vector": "network",
            "cvss_score": 9.0,
            "keywords": ["sql injection"],
        }

        pattern = ExploitPattern(
            pattern_id="pat-123",
            vulnerability_type="sqli",
            cwe_id="CWE-89",
            attack_vector="network",
            metadata={
                "features": {
                    "cvss_score": 9.0,
                    "keywords": ["sql injection"],
                }
            },
        )

        similarity = learning_engine._calculate_similarity(features, pattern)

        # Should be very high (close to 1.0)
        assert similarity > 0.9

    def test_calculate_similarity_partial_match(self, learning_engine):
        """Test similarity calculation with partial match."""
        features = {
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "attack_vector": "network",
            "cvss_score": 9.0,
            "keywords": ["sql injection"],
        }

        pattern = ExploitPattern(
            pattern_id="pat-123",
            vulnerability_type="sqli",
            cwe_id="CWE-XX",  # Different CWE
            attack_vector="local",  # Different attack vector
            metadata={
                "features": {
                    "cvss_score": 5.0,  # Different score
                    "keywords": [],  # No keywords
                }
            },
        )

        similarity = learning_engine._calculate_similarity(features, pattern)

        # Should be lower but not zero
        assert 0.0 < similarity < 0.5

    def test_calculate_similarity_no_match(self, learning_engine):
        """Test similarity calculation with no match."""
        features = {
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "keywords": [],
        }

        pattern = ExploitPattern(
            pattern_id="pat-123",
            vulnerability_type="xss",  # Different type
            cwe_id="CWE-79",  # Different CWE
            metadata={"features": {}},
        )

        similarity = learning_engine._calculate_similarity(features, pattern)

        # Should be very low
        assert similarity < 0.5

    @pytest.mark.asyncio
    async def test_get_similar_cves(
        self, learning_engine, mock_redis_client
    ):
        """Test getting similar CVEs."""
        similarity_data = {
            "cve_id": "CVE-2023-0001",
            "similar_cves": [
                {
                    "cve_id": "CVE-2023-0002",
                    "pattern_id": "pat-123",
                    "similarity": 0.95,
                },
                {
                    "cve_id": "CVE-2023-0003",
                    "pattern_id": "pat-456",
                    "similarity": 0.85,
                },
            ],
        }

        mock_redis_client.get_async.return_value = similarity_data

        similar = await learning_engine.get_similar_cves("CVE-2023-0001", limit=5)

        assert len(similar) == 2
        assert similar[0]["similarity"] == 0.95

    def test_get_metrics(self, learning_engine):
        """Test getting learning metrics."""
        learning_engine.metrics.total_exploits = 100
        learning_engine.metrics.successful_exploits = 80
        learning_engine.metrics.patterns_reused = 30

        metrics = learning_engine.get_metrics()

        assert metrics.total_exploits == 100
        assert metrics.successful_exploits == 80
        assert metrics.pattern_success_rate == 0.3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
