"""
Pattern library API endpoints.

Endpoints for managing exploit patterns.
"""

import structlog
from fastapi import APIRouter, HTTPException, Query

from src.api.models import (
    PatternResponse,
    PatternListResponse,
    PatternCreateRequest,
    PatternStatsResponse,
)

logger = structlog.get_logger(__name__)

router = APIRouter()


@router.get(
    "",
    response_model=PatternListResponse,
    summary="List patterns",
    description="List all exploit patterns",
)
async def list_patterns(
    vulnerability_type: str = Query(None, description="Filter by vulnerability type"),
    min_success_rate: float = Query(0.0, ge=0.0, le=1.0, description="Minimum success rate"),
    limit: int = Query(50, ge=1, le=200, description="Maximum results"),
):
    """
    List patterns.

    Args:
        vulnerability_type: Optional vulnerability type filter
        min_success_rate: Minimum success rate filter
        limit: Maximum results

    Returns:
        List of patterns
    """
    from src.api.server import learning_engine

    try:
        # Get patterns
        if vulnerability_type:
            patterns = await learning_engine.pattern_library.find_patterns_by_type(
                vulnerability_type
            )
        else:
            patterns = await learning_engine.pattern_library.get_top_patterns(limit=limit)

        # Filter by success rate
        patterns = [p for p in patterns if p.success_rate >= min_success_rate]

        # Convert to response models
        pattern_responses = [
            PatternResponse(
                pattern_id=p.pattern_id,
                vulnerability_type=p.vulnerability_type,
                cwe_id=p.cwe_id,
                attack_vector=p.attack_vector,
                success_rate=p.success_rate,
                usage_count=p.usage_count,
                created_at=p.created_at,
                updated_at=p.updated_at,
            )
            for p in patterns[:limit]
        ]

        return PatternListResponse(
            patterns=pattern_responses,
            total=len(pattern_responses),
        )

    except Exception as e:
        logger.error("failed_to_list_patterns", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to list patterns: {str(e)}")


@router.get(
    "/{pattern_id}",
    response_model=PatternResponse,
    summary="Get pattern",
    description="Get detailed information about a pattern",
)
async def get_pattern(pattern_id: str):
    """
    Get pattern details.

    Args:
        pattern_id: Pattern identifier

    Returns:
        Pattern information

    Raises:
        HTTPException: If pattern not found
    """
    from src.api.server import learning_engine

    try:
        pattern = await learning_engine.pattern_library.get_pattern(pattern_id)

        if not pattern:
            raise HTTPException(status_code=404, detail=f"Pattern not found: {pattern_id}")

        return PatternResponse(
            pattern_id=pattern.pattern_id,
            vulnerability_type=pattern.vulnerability_type,
            cwe_id=pattern.cwe_id,
            attack_vector=pattern.attack_vector,
            success_rate=pattern.success_rate,
            usage_count=pattern.usage_count,
            created_at=pattern.created_at,
            updated_at=pattern.updated_at,
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error("failed_to_get_pattern", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get pattern: {str(e)}")


@router.post(
    "",
    response_model=PatternResponse,
    summary="Create pattern",
    description="Create a new exploit pattern",
)
async def create_pattern(request: PatternCreateRequest):
    """
    Create a new pattern.

    Args:
        request: Pattern creation request

    Returns:
        Created pattern

    Raises:
        HTTPException: If creation fails
    """
    from src.api.server import learning_engine

    try:
        pattern = await learning_engine.pattern_library.add_or_update_pattern(
            vulnerability_type=request.vulnerability_type,
            cwe_id=request.cwe_id,
            exploit_code=request.exploit_code,
            metadata=request.metadata or {},
        )

        logger.info("pattern_created", pattern_id=pattern.pattern_id)

        return PatternResponse(
            pattern_id=pattern.pattern_id,
            vulnerability_type=pattern.vulnerability_type,
            cwe_id=pattern.cwe_id,
            attack_vector=pattern.attack_vector,
            success_rate=pattern.success_rate,
            usage_count=pattern.usage_count,
            created_at=pattern.created_at,
            updated_at=pattern.updated_at,
        )

    except Exception as e:
        logger.error("failed_to_create_pattern", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to create pattern: {str(e)}")


@router.delete(
    "/{pattern_id}",
    summary="Delete pattern",
    description="Deprecate a pattern",
)
async def delete_pattern(pattern_id: str):
    """
    Deprecate a pattern.

    Args:
        pattern_id: Pattern identifier

    Returns:
        Deletion result

    Raises:
        HTTPException: If deletion fails
    """
    from src.api.server import learning_engine

    try:
        await learning_engine.pattern_library.deprecate_pattern(pattern_id)

        logger.info("pattern_deprecated", pattern_id=pattern_id)

        return {"pattern_id": pattern_id, "deprecated": True}

    except Exception as e:
        logger.error("failed_to_deprecate_pattern", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to deprecate pattern: {str(e)}")


@router.get(
    "/stats/summary",
    response_model=PatternStatsResponse,
    summary="Get pattern statistics",
    description="Get overall pattern library statistics",
)
async def get_pattern_stats():
    """
    Get pattern statistics.

    Returns:
        Pattern statistics

    Raises:
        HTTPException: If retrieval fails
    """
    from src.api.server import learning_engine

    try:
        stats = await learning_engine.pattern_library.get_statistics()

        return PatternStatsResponse(
            total_patterns=stats["total_patterns"],
            avg_success_rate=stats["avg_success_rate"],
            total_usage=stats["total_usage"],
            patterns_by_type=stats["patterns_by_type"],
        )

    except Exception as e:
        logger.error("failed_to_get_pattern_stats", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to get pattern statistics: {str(e)}")
