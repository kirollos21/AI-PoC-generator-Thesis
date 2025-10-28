"""
API Authentication module.

Provides API key authentication and authorization.
"""

import hashlib
import secrets
import structlog
from datetime import datetime, timedelta
from typing import Optional
from fastapi import Security, HTTPException, status
from fastapi.security import APIKeyHeader
from pydantic import BaseModel

from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)

# API key header
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class APIKey(BaseModel):
    """API key model."""

    key_id: str
    key_hash: str
    name: str
    tier: str = "free"  # free, standard, premium
    created_at: datetime
    last_used: Optional[datetime] = None
    is_active: bool = True
    rate_limit: int = 100  # requests per hour


class APIKeyManager:
    """
    Manages API keys for authentication.

    Features:
    - API key generation
    - Key validation
    - Usage tracking
    - Tier-based access control
    """

    def __init__(self, redis_client: Optional[RedisClient] = None):
        """
        Initialize API key manager.

        Args:
            redis_client: Redis client for key storage
        """
        self.redis_client = redis_client or RedisClient()
        self.logger = logger.bind(component="api_key_manager")

    def generate_api_key(
        self,
        name: str,
        tier: str = "free",
    ) -> tuple[str, APIKey]:
        """
        Generate a new API key.

        Args:
            name: Key name/description
            tier: Access tier (free, standard, premium)

        Returns:
            Tuple of (raw_key, api_key_object)
        """
        # Generate random key
        raw_key = secrets.token_urlsafe(32)

        # Hash the key for storage
        key_hash = self._hash_key(raw_key)

        # Create key ID
        key_id = secrets.token_urlsafe(8)

        # Determine rate limit by tier
        rate_limits = {
            "free": 100,
            "standard": 1000,
            "premium": 10000,
        }

        api_key = APIKey(
            key_id=key_id,
            key_hash=key_hash,
            name=name,
            tier=tier,
            created_at=datetime.utcnow(),
            is_active=True,
            rate_limit=rate_limits.get(tier, 100),
        )

        self.logger.info(
            "api_key_generated",
            key_id=key_id,
            name=name,
            tier=tier,
        )

        return raw_key, api_key

    async def store_key(self, api_key: APIKey) -> None:
        """
        Store API key in Redis.

        Args:
            api_key: API key to store
        """
        key = f"api_key:{api_key.key_hash}"
        await self.redis_client.set_async(
            key,
            api_key.dict(),
            ttl=None,  # Keys don't expire
        )

    async def validate_key(self, raw_key: str) -> Optional[APIKey]:
        """
        Validate an API key.

        Args:
            raw_key: Raw API key string

        Returns:
            API key object if valid, None otherwise
        """
        key_hash = self._hash_key(raw_key)
        key = f"api_key:{key_hash}"

        key_data = await self.redis_client.get_async(key)

        if not key_data:
            return None

        api_key = APIKey(**key_data)

        # Check if key is active
        if not api_key.is_active:
            return None

        # Update last used timestamp
        api_key.last_used = datetime.utcnow()
        await self.store_key(api_key)

        return api_key

    async def revoke_key(self, key_hash: str) -> bool:
        """
        Revoke an API key.

        Args:
            key_hash: Hash of key to revoke

        Returns:
            True if revoked, False if not found
        """
        key = f"api_key:{key_hash}"
        key_data = await self.redis_client.get_async(key)

        if not key_data:
            return False

        api_key = APIKey(**key_data)
        api_key.is_active = False
        await self.store_key(api_key)

        self.logger.info("api_key_revoked", key_id=api_key.key_id)

        return True

    def _hash_key(self, raw_key: str) -> str:
        """
        Hash an API key for secure storage.

        Args:
            raw_key: Raw key string

        Returns:
            SHA-256 hash of the key
        """
        return hashlib.sha256(raw_key.encode()).hexdigest()


# Global API key manager
_api_key_manager: Optional[APIKeyManager] = None


def get_api_key_manager() -> APIKeyManager:
    """Get global API key manager instance."""
    global _api_key_manager
    if _api_key_manager is None:
        _api_key_manager = APIKeyManager()
    return _api_key_manager


async def verify_api_key(
    api_key: Optional[str] = Security(api_key_header),
) -> APIKey:
    """
    Verify API key dependency for FastAPI.

    Args:
        api_key: API key from header

    Returns:
        Validated API key object

    Raises:
        HTTPException: If key is invalid or missing
    """
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key required. Provide X-API-Key header.",
        )

    manager = get_api_key_manager()
    validated_key = await manager.validate_key(api_key)

    if not validated_key:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or inactive API key",
        )

    return validated_key


# Optional API key (for endpoints that work with or without auth)
async def optional_api_key(
    api_key: Optional[str] = Security(api_key_header),
) -> Optional[APIKey]:
    """
    Optional API key verification.

    Args:
        api_key: API key from header

    Returns:
        Validated API key if provided, None otherwise
    """
    if not api_key:
        return None

    manager = get_api_key_manager()
    return await manager.validate_key(api_key)


# Development/testing: Create a default API key
async def create_default_api_key() -> str:
    """
    Create a default API key for development.

    Returns:
        Raw API key string
    """
    manager = get_api_key_manager()
    raw_key, api_key = manager.generate_api_key(
        name="default-dev-key",
        tier="premium",
    )
    await manager.store_key(api_key)

    logger.info(
        "default_api_key_created",
        key_id=api_key.key_id,
        message="Use this key for development: X-API-Key: " + raw_key,
    )

    return raw_key
