"""
Environment caching system for reusing Docker environments.

Implements environment pooling, LRU eviction, and TTL-based cleanup
to speed up validation by 2-3x.
"""

import asyncio
import time
import structlog
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.agents.environment_builder.models import Environment, EnvironmentTemplate
from src.utils.exceptions import EnvironmentBuilderException

logger = structlog.get_logger(__name__)


@dataclass
class CachedEnvironment:
    """
    Cached environment with usage tracking.

    Tracks usage statistics for LRU eviction and TTL expiration.
    """

    environment: Environment
    template_name: str
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    usage_count: int = 0
    is_available: bool = True  # False when in use

    def mark_used(self) -> None:
        """Mark environment as used."""
        self.last_used = time.time()
        self.usage_count += 1
        self.is_available = False

    def mark_available(self) -> None:
        """Mark environment as available."""
        self.is_available = True
        self.last_used = time.time()

    @property
    def age(self) -> float:
        """Get environment age in seconds."""
        return time.time() - self.created_at

    @property
    def idle_time(self) -> float:
        """Get time since last use in seconds."""
        return time.time() - self.last_used


class EnvironmentCache:
    """
    Cache for reusing Docker environments.

    Features:
    - Environment pooling and reuse
    - LRU (Least Recently Used) eviction
    - TTL (Time To Live) expiration
    - Resource limit management
    - Smart cleanup strategies
    """

    def __init__(
        self,
        builder: Optional[EnvironmentBuilder] = None,
        max_pool_size: int = 10,
        ttl: int = 3600,  # 1 hour
        max_idle_time: int = 1800,  # 30 minutes
        cleanup_interval: int = 300,  # 5 minutes
    ):
        """
        Initialize environment cache.

        Args:
            builder: Environment builder instance
            max_pool_size: Maximum number of cached environments
            ttl: Time to live for cached environments (seconds)
            max_idle_time: Maximum idle time before eviction (seconds)
            cleanup_interval: Interval for automatic cleanup (seconds)
        """
        self.builder = builder or EnvironmentBuilder()
        self.max_pool_size = max_pool_size
        self.ttl = ttl
        self.max_idle_time = max_idle_time
        self.cleanup_interval = cleanup_interval

        self.cache: dict[str, CachedEnvironment] = {}
        self._cleanup_task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()

        self.logger = logger.bind(component="environment_cache")

        # Metrics
        self.metrics = {
            "cache_hits": 0,
            "cache_misses": 0,
            "environments_created": 0,
            "environments_reused": 0,
            "environments_evicted": 0,
        }

    async def initialize(self) -> None:
        """Initialize cache and start cleanup task."""
        await self.builder.initialize()

        # Start automatic cleanup
        self._cleanup_task = asyncio.create_task(self._automatic_cleanup())

        self.logger.info(
            "cache_initialized",
            max_pool_size=self.max_pool_size,
            ttl=self.ttl,
            cleanup_interval=self.cleanup_interval,
        )

    async def shutdown(self) -> None:
        """Shutdown cache and cleanup all environments."""
        # Cancel cleanup task
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

        # Cleanup all cached environments
        await self.cleanup_all()

        self.logger.info("cache_shutdown")

    async def get_or_create(
        self,
        template_name: str,
        cve_id: str,
        prefer_new: bool = False,
    ) -> Environment:
        """
        Get environment from cache or create new.

        Args:
            template_name: Name of environment template
            cve_id: CVE identifier (for labeling)
            prefer_new: Prefer creating new environment over reusing

        Returns:
            Environment instance

        Raises:
            EnvironmentBuilderException: If environment creation fails
        """
        async with self._lock:
            # Try to find suitable environment in cache
            if not prefer_new:
                cached = self._find_available_in_cache(template_name)

                if cached:
                    # Cache hit - reuse environment
                    cached.mark_used()
                    self.metrics["cache_hits"] += 1
                    self.metrics["environments_reused"] += 1

                    self.logger.info(
                        "cache_hit",
                        template=template_name,
                        env_id=cached.environment.environment_id,
                        usage_count=cached.usage_count,
                    )

                    return cached.environment

            # Cache miss - create new environment
            self.metrics["cache_misses"] += 1

            # Check if we need to evict
            if len(self.cache) >= self.max_pool_size:
                await self._evict_lru()

            # Create new environment
            template = self.builder.get_template(template_name)
            if not template:
                raise EnvironmentBuilderException(
                    f"Template not found: {template_name}"
                )

            env = await self.builder.create_environment(
                template=template,
                cve_id=cve_id,
            )

            # Add to cache
            cached_env = CachedEnvironment(
                environment=env,
                template_name=template_name,
            )
            cached_env.mark_used()

            self.cache[env.environment_id] = cached_env
            self.metrics["environments_created"] += 1

            self.logger.info(
                "environment_created",
                template=template_name,
                env_id=env.environment_id,
                cache_size=len(self.cache),
            )

            return env

    async def release(self, environment_id: str) -> None:
        """
        Release environment back to cache.

        Args:
            environment_id: Environment identifier
        """
        async with self._lock:
            if environment_id in self.cache:
                cached = self.cache[environment_id]
                cached.mark_available()

                self.logger.debug(
                    "environment_released",
                    env_id=environment_id,
                    usage_count=cached.usage_count,
                )

    def _find_available_in_cache(
        self, template_name: str
    ) -> Optional[CachedEnvironment]:
        """
        Find available environment in cache for template.

        Args:
            template_name: Template name to match

        Returns:
            Cached environment if found, None otherwise
        """
        # Find matching environments
        candidates = [
            cached
            for cached in self.cache.values()
            if cached.template_name == template_name
            and cached.is_available
            and cached.age < self.ttl
        ]

        if not candidates:
            return None

        # Return most recently used (LRU)
        return max(candidates, key=lambda c: c.last_used)

    async def _evict_lru(self) -> None:
        """Evict least recently used environment."""
        if not self.cache:
            return

        # Find available (not in use) environments
        available = [
            cached for cached in self.cache.values() if cached.is_available
        ]

        if not available:
            self.logger.warning(
                "cache_full_no_available",
                cache_size=len(self.cache),
                max_size=self.max_pool_size,
            )
            return

        # Find LRU
        lru = min(available, key=lambda c: c.last_used)

        # Remove from cache
        await self._evict_environment(lru.environment.environment_id)

    async def _evict_environment(self, environment_id: str) -> None:
        """
        Evict specific environment.

        Args:
            environment_id: Environment to evict
        """
        if environment_id not in self.cache:
            return

        cached = self.cache[environment_id]

        try:
            # Cleanup environment
            await self.builder.cleanup_environment(environment_id)

            # Remove from cache
            del self.cache[environment_id]
            self.metrics["environments_evicted"] += 1

            self.logger.info(
                "environment_evicted",
                env_id=environment_id,
                age=cached.age,
                usage_count=cached.usage_count,
            )

        except Exception as e:
            self.logger.error(
                "eviction_failed",
                env_id=environment_id,
                error=str(e),
            )

    async def cleanup_stale(self) -> int:
        """
        Cleanup stale environments based on TTL and idle time.

        Returns:
            Number of environments cleaned up
        """
        async with self._lock:
            now = time.time()
            to_remove = []

            for env_id, cached in self.cache.items():
                # Skip if in use
                if not cached.is_available:
                    continue

                # Check TTL
                if cached.age > self.ttl:
                    to_remove.append(env_id)
                    continue

                # Check idle time
                if cached.idle_time > self.max_idle_time:
                    to_remove.append(env_id)
                    continue

            # Remove stale environments
            for env_id in to_remove:
                await self._evict_environment(env_id)

            if to_remove:
                self.logger.info(
                    "stale_cleanup",
                    removed=len(to_remove),
                    remaining=len(self.cache),
                )

            return len(to_remove)

    async def cleanup_all(self) -> None:
        """Cleanup all cached environments."""
        async with self._lock:
            env_ids = list(self.cache.keys())

            for env_id in env_ids:
                await self._evict_environment(env_id)

            self.logger.info(
                "cache_cleared",
                environments_cleaned=len(env_ids),
            )

    async def _automatic_cleanup(self) -> None:
        """Background task for automatic cleanup."""
        while True:
            try:
                await asyncio.sleep(self.cleanup_interval)
                await self.cleanup_stale()

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(
                    "cleanup_error",
                    error=str(e),
                    exc_info=True,
                )

    def get_cache_stats(self) -> dict[str, Any]:
        """
        Get cache statistics.

        Returns:
            Dictionary with cache statistics
        """
        total_requests = (
            self.metrics["cache_hits"] + self.metrics["cache_misses"]
        )
        hit_rate = (
            self.metrics["cache_hits"] / total_requests if total_requests > 0 else 0.0
        )

        return {
            "cache_size": len(self.cache),
            "max_pool_size": self.max_pool_size,
            "cache_hit_rate": hit_rate,
            "available_environments": sum(
                1 for c in self.cache.values() if c.is_available
            ),
            "in_use_environments": sum(
                1 for c in self.cache.values() if not c.is_available
            ),
            **self.metrics,
        }

    def get_environment_stats(self, environment_id: str) -> Optional[dict[str, Any]]:
        """
        Get statistics for specific environment.

        Args:
            environment_id: Environment identifier

        Returns:
            Environment statistics or None if not found
        """
        if environment_id not in self.cache:
            return None

        cached = self.cache[environment_id]

        return {
            "environment_id": environment_id,
            "template_name": cached.template_name,
            "age": cached.age,
            "idle_time": cached.idle_time,
            "usage_count": cached.usage_count,
            "is_available": cached.is_available,
            "created_at": datetime.fromtimestamp(cached.created_at).isoformat(),
            "last_used": datetime.fromtimestamp(cached.last_used).isoformat(),
        }

    async def warmup(self, template_configs: list[tuple[str, int]]) -> None:
        """
        Pre-create environments to warm up cache.

        Args:
            template_configs: List of (template_name, count) tuples
        """
        self.logger.info(
            "cache_warmup_started",
            configs=template_configs,
        )

        for template_name, count in template_configs:
            for i in range(count):
                try:
                    env = await self.get_or_create(
                        template_name=template_name,
                        cve_id=f"warmup-{template_name}-{i}",
                    )
                    # Immediately release for cache
                    await self.release(env.environment_id)

                except Exception as e:
                    self.logger.error(
                        "warmup_failed",
                        template=template_name,
                        error=str(e),
                    )

        self.logger.info(
            "cache_warmup_completed",
            cache_size=len(self.cache),
        )
