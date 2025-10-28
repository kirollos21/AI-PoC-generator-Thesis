"""
Cache management API endpoints.

Endpoints for managing the environment cache.
"""

import structlog
from fastapi import APIRouter, HTTPException

from src.api.models import (
    CacheStatsResponse,
    CacheWarmupRequest,
    EnvironmentResponse,
)

logger = structlog.get_logger(__name__)

router = APIRouter()


@router.get(
    "/stats",
    response_model=CacheStatsResponse,
    summary="Get cache statistics",
    description="Get current cache statistics",
)
async def get_cache_stats():
    """
    Get cache statistics.

    Returns:
        Cache statistics

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import env_cache

    try:
        stats = env_cache.get_cache_stats()

        return CacheStatsResponse(
            cache_size=stats["cache_size"],
            max_pool_size=stats["max_pool_size"],
            cache_hit_rate=stats["cache_hit_rate"],
            available_environments=stats["available_environments"],
            in_use_environments=stats["in_use_environments"],
            cache_hits=stats["cache_hits"],
            cache_misses=stats["cache_misses"],
            environments_created=stats["environments_created"],
            environments_reused=stats["environments_reused"],
            environments_evicted=stats["environments_evicted"],
        )

    except Exception as e:
        logger.error("failed_to_get_cache_stats", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get cache stats: {str(e)}")


@router.post(
    "/warmup",
    summary="Warm up cache",
    description="Pre-create environments to warm up the cache",
)
async def warmup_cache(request: CacheWarmupRequest):
    """
    Warm up cache.

    Args:
        request: Warmup request with template configurations

    Returns:
        Warmup result

    Raises:
        HTTPException: If warmup fails
    """
    from src.api.server import env_cache

    try:
        await env_cache.warmup(request.template_configs)

        logger.info("cache_warmed_up", configs=request.template_configs)

        return {
            "warmed_up": True,
            "cache_size": len(env_cache.cache),
        }

    except Exception as e:
        logger.error("failed_to_warmup_cache", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to warm up cache: {str(e)}")


@router.delete(
    "",
    summary="Clear cache",
    description="Clear all cached environments",
)
async def clear_cache():
    """
    Clear all cached environments.

    Returns:
        Clearance result

    Raises:
        HTTPException: If clearance fails
    """
    from src.api.server import env_cache

    try:
        cache_size = len(env_cache.cache)

        await env_cache.cleanup_all()

        logger.info("cache_cleared", environments_cleared=cache_size)

        return {
            "cleared": True,
            "environments_cleared": cache_size,
        }

    except Exception as e:
        logger.error("failed_to_clear_cache", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to clear cache: {str(e)}")


@router.get(
    "/environments",
    response_model=list[EnvironmentResponse],
    summary="List cached environments",
    description="List all cached environments",
)
async def list_cached_environments():
    """
    List cached environments.

    Returns:
        List of cached environments

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import env_cache

    try:
        environments = []

        for env_id, cached in env_cache.cache.items():
            env_stats = env_cache.get_environment_stats(env_id)
            if env_stats:
                environments.append(
                    EnvironmentResponse(
                        environment_id=env_stats["environment_id"],
                        template_name=env_stats["template_name"],
                        age=env_stats["age"],
                        idle_time=env_stats["idle_time"],
                        usage_count=env_stats["usage_count"],
                        is_available=env_stats["is_available"],
                        created_at=env_stats["created_at"],
                        last_used=env_stats["last_used"],
                    )
                )

        return environments

    except Exception as e:
        logger.error("failed_to_list_environments", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to list environments: {str(e)}")


@router.delete(
    "/environments/{environment_id}",
    summary="Remove environment",
    description="Remove a specific environment from cache",
)
async def remove_environment(environment_id: str):
    """
    Remove environment from cache.

    Args:
        environment_id: Environment identifier

    Returns:
        Removal result

    Raises:
        HTTPException: If removal fails
    """
    from src.api.server import env_cache

    try:
        if environment_id not in env_cache.cache:
            raise HTTPException(status_code=404, detail=f"Environment not found: {environment_id}")

        await env_cache._evict_environment(environment_id)

        logger.info("environment_removed", environment_id=environment_id)

        return {
            "environment_id": environment_id,
            "removed": True,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error("failed_to_remove_environment", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to remove environment: {str(e)}")
