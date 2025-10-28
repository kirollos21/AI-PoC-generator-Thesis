"""
Unit tests for environment cache.

Tests caching, LRU eviction, TTL expiration, and metrics.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import time

from src.agents.environment_builder.cache import (
    EnvironmentCache,
    CachedEnvironment,
)
from src.agents.environment_builder.models import Environment, EnvironmentTemplate


class TestCachedEnvironment:
    """Test cached environment data structure."""

    def test_cached_environment_creation(self):
        """Test creating cached environment."""
        env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )

        cached = CachedEnvironment(
            environment=env,
            template_name="sqli",
        )

        assert cached.environment == env
        assert cached.template_name == "sqli"
        assert cached.usage_count == 0
        assert cached.is_available is True

    def test_mark_used(self):
        """Test marking environment as used."""
        env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )

        cached = CachedEnvironment(environment=env, template_name="sqli")

        cached.mark_used()

        assert cached.usage_count == 1
        assert not cached.is_available

    def test_mark_available(self):
        """Test marking environment as available."""
        env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )

        cached = CachedEnvironment(environment=env, template_name="sqli")

        cached.mark_used()
        cached.mark_available()

        assert cached.is_available is True

    def test_age_and_idle_time(self):
        """Test age and idle time calculations."""
        env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )

        cached = CachedEnvironment(environment=env, template_name="sqli")

        time.sleep(0.1)

        assert cached.age > 0
        assert cached.idle_time > 0


class TestEnvironmentCache:
    """Test environment cache functionality."""

    @pytest.fixture
    def mock_builder(self):
        """Create mock environment builder."""
        builder = MagicMock()
        builder.initialize = AsyncMock()
        builder.get_template = MagicMock()
        builder.create_environment = AsyncMock()
        builder.cleanup_environment = AsyncMock()

        # Mock template
        template = EnvironmentTemplate(
            name="sqli",
            description="SQL Injection",
            vulnerability_types=["sqli"],
            containers=[],
        )
        builder.get_template.return_value = template

        return builder

    @pytest.fixture
    async def cache(self, mock_builder):
        """Create environment cache instance."""
        cache = EnvironmentCache(
            builder=mock_builder,
            max_pool_size=5,
            ttl=3600,
            max_idle_time=1800,
            cleanup_interval=60,
        )
        # Don't start automatic cleanup for tests
        cache._cleanup_task = None
        return cache

    @pytest.mark.asyncio
    async def test_cache_initialization(self, cache, mock_builder):
        """Test cache initialization."""
        await cache.initialize()

        mock_builder.initialize.assert_called_once()
        assert cache._cleanup_task is not None

        # Cleanup
        await cache.shutdown()

    @pytest.mark.asyncio
    async def test_get_or_create_cache_miss(self, cache, mock_builder):
        """Test cache miss - create new environment."""
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )

        assert env == mock_env
        assert cache.metrics["cache_misses"] == 1
        assert cache.metrics["environments_created"] == 1
        assert len(cache.cache) == 1

        mock_builder.create_environment.assert_called_once()

    @pytest.mark.asyncio
    async def test_get_or_create_cache_hit(self, cache, mock_builder):
        """Test cache hit - reuse existing environment."""
        # Create first environment
        mock_env1 = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env1

        env1 = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )

        # Release it
        await cache.release(env1.environment_id)

        # Request same template again
        env2 = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0002",
        )

        # Should reuse same environment
        assert env2 == env1
        assert cache.metrics["cache_hits"] == 1
        assert cache.metrics["environments_reused"] == 1

        # Should only create once
        assert mock_builder.create_environment.call_count == 1

    @pytest.mark.asyncio
    async def test_release_environment(self, cache, mock_builder):
        """Test releasing environment back to cache."""
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )

        # Should be in use
        cached = cache.cache[env.environment_id]
        assert not cached.is_available

        # Release
        await cache.release(env.environment_id)

        # Should be available
        assert cached.is_available

    @pytest.mark.asyncio
    async def test_lru_eviction(self, cache, mock_builder):
        """Test LRU eviction when cache is full."""

        # Fill cache to max
        envs = []
        for i in range(5):
            mock_env = Environment(
                environment_id=f"env-{i}",
                cve_id=f"CVE-2023-000{i}",
                template_name="sqli",
            )
            mock_builder.create_environment.return_value = mock_env

            env = await cache.get_or_create(
                template_name="sqli",
                cve_id=f"CVE-2023-000{i}",
            )
            envs.append(env)

            # Release immediately
            await cache.release(env.environment_id)

            # Small delay to ensure different timestamps
            await asyncio.sleep(0.01)

        # Cache should be full
        assert len(cache.cache) == 5

        # Create one more - should evict LRU (env-0)
        mock_env = Environment(
            environment_id="env-new",
            cve_id="CVE-2023-9999",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        new_env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-9999",
        )

        # Should still be at max size
        assert len(cache.cache) == 5

        # LRU (env-0) should be evicted
        assert "env-0" not in cache.cache
        assert "env-new" in cache.cache

        # Should have called cleanup
        assert mock_builder.cleanup_environment.call_count >= 1

    @pytest.mark.asyncio
    async def test_prefer_new_bypasses_cache(self, cache, mock_builder):
        """Test prefer_new flag bypasses cache."""
        # Create first environment
        mock_env1 = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env1

        env1 = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )
        await cache.release(env1.environment_id)

        # Request with prefer_new
        mock_env2 = Environment(
            environment_id="env-456",
            cve_id="CVE-2023-0002",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env2

        env2 = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0002",
            prefer_new=True,
        )

        # Should create new environment
        assert env2.environment_id == "env-456"
        assert mock_builder.create_environment.call_count == 2

    @pytest.mark.asyncio
    async def test_cleanup_stale_by_ttl(self, cache, mock_builder):
        """Test cleanup of stale environments by TTL."""
        # Create environment
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )
        await cache.release(env.environment_id)

        # Make it stale by TTL
        cached = cache.cache[env.environment_id]
        cached.created_at = time.time() - 7200  # 2 hours ago (> TTL)

        # Cleanup
        removed = await cache.cleanup_stale()

        assert removed == 1
        assert env.environment_id not in cache.cache

    @pytest.mark.asyncio
    async def test_cleanup_stale_by_idle_time(self, cache, mock_builder):
        """Test cleanup of stale environments by idle time."""
        # Set short idle time for test
        cache.max_idle_time = 1  # 1 second

        # Create environment
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )
        await cache.release(env.environment_id)

        # Wait for idle timeout
        await asyncio.sleep(1.1)

        # Cleanup
        removed = await cache.cleanup_stale()

        assert removed == 1
        assert env.environment_id not in cache.cache

    @pytest.mark.asyncio
    async def test_cleanup_all(self, cache, mock_builder):
        """Test cleaning up all environments."""
        # Create multiple environments
        for i in range(3):
            mock_env = Environment(
                environment_id=f"env-{i}",
                cve_id=f"CVE-2023-000{i}",
                template_name="sqli",
            )
            mock_builder.create_environment.return_value = mock_env

            env = await cache.get_or_create(
                template_name="sqli",
                cve_id=f"CVE-2023-000{i}",
            )
            await cache.release(env.environment_id)

        assert len(cache.cache) == 3

        # Cleanup all
        await cache.cleanup_all()

        assert len(cache.cache) == 0
        assert mock_builder.cleanup_environment.call_count == 3

    @pytest.mark.asyncio
    async def test_get_cache_stats(self, cache, mock_builder):
        """Test getting cache statistics."""
        # Create environment
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )

        stats = cache.get_cache_stats()

        assert stats["cache_size"] == 1
        assert stats["max_pool_size"] == 5
        assert stats["cache_misses"] == 1
        assert stats["in_use_environments"] == 1

        # Release and check again
        await cache.release(env.environment_id)

        stats = cache.get_cache_stats()
        assert stats["available_environments"] == 1
        assert stats["in_use_environments"] == 0

    @pytest.mark.asyncio
    async def test_get_environment_stats(self, cache, mock_builder):
        """Test getting environment statistics."""
        # Create environment
        mock_env = Environment(
            environment_id="env-123",
            cve_id="CVE-2023-0001",
            template_name="sqli",
        )
        mock_builder.create_environment.return_value = mock_env

        env = await cache.get_or_create(
            template_name="sqli",
            cve_id="CVE-2023-0001",
        )

        stats = cache.get_environment_stats(env.environment_id)

        assert stats is not None
        assert stats["environment_id"] == "env-123"
        assert stats["template_name"] == "sqli"
        assert stats["usage_count"] == 1
        assert not stats["is_available"]

    @pytest.mark.asyncio
    async def test_warmup(self, cache, mock_builder):
        """Test cache warmup."""

        def create_env_side_effect(*args, **kwargs):
            return Environment(
                environment_id=f"env-{len(cache.cache)}",
                cve_id=kwargs.get("cve_id", "CVE-test"),
                template_name=kwargs["template"].name,
            )

        mock_builder.create_environment.side_effect = create_env_side_effect

        # Warmup with 2 sqli and 1 xss environments
        await cache.warmup([("sqli", 2), ("xss", 1)])

        assert len(cache.cache) == 3
        assert mock_builder.create_environment.call_count == 3

        # All should be available
        stats = cache.get_cache_stats()
        assert stats["available_environments"] == 3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
