"""
Database connection and session management.

This module provides database connectivity using SQLAlchemy
with async support and connection pooling.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool, QueuePool

from src.config.settings import settings
from src.data_ingestion.knowledge_module.models import Base
from src.utils.exceptions import ConnectionException, DatabaseException
from src.utils.logging import get_logger

logger = get_logger(__name__)


class Database:
    """
    Database connection manager.

    Handles both sync and async database connections with proper
    connection pooling and session management.
    """

    def __init__(self) -> None:
        """Initialize database connection."""
        self._engine: Any = None
        self._async_engine: AsyncEngine | None = None
        self._session_factory: sessionmaker[Session] | None = None
        self._async_session_factory: async_sessionmaker[AsyncSession] | None = None
        self._initialized = False

    def init_db(self, echo: bool = False) -> None:
        """
        Initialize synchronous database connection.

        Args:
            echo: Enable SQL query logging
        """
        if self._initialized:
            logger.warning("database_already_initialized", operation="init_db")
            return

        try:
            # Create sync engine
            self._engine = create_engine(
                settings.database.url,
                echo=echo,
                poolclass=QueuePool,
                pool_size=10,
                max_overflow=20,
                pool_pre_ping=True,  # Verify connections before using
                pool_recycle=3600,  # Recycle connections after 1 hour
            )

            # Create session factory
            self._session_factory = sessionmaker(
                bind=self._engine,
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
            )

            # Enable pgvector extension on connection
            @event.listens_for(self._engine, "connect")
            def receive_connect(dbapi_conn: Any, connection_record: Any) -> None:
                with dbapi_conn.cursor() as cursor:
                    cursor.execute("CREATE EXTENSION IF NOT EXISTS vector")

            self._initialized = True
            logger.info("database_initialized", url=settings.database.host)

        except Exception as e:
            logger.exception("database_initialization_failed", error=str(e))
            raise ConnectionException(
                "Failed to initialize database connection",
                details={"error": str(e), "url": settings.database.host},
            )

    async def init_async_db(self, echo: bool = False) -> None:
        """
        Initialize asynchronous database connection.

        Args:
            echo: Enable SQL query logging
        """
        if self._async_engine is not None:
            logger.warning("async_database_already_initialized", operation="init_async_db")
            return

        try:
            # Create async engine
            self._async_engine = create_async_engine(
                settings.database.async_url,
                echo=echo,
                poolclass=QueuePool,
                pool_size=10,
                max_overflow=20,
                pool_pre_ping=True,
                pool_recycle=3600,
            )

            # Create async session factory
            self._async_session_factory = async_sessionmaker(
                bind=self._async_engine,
                class_=AsyncSession,
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
            )

            logger.info("async_database_initialized", url=settings.database.host)

        except Exception as e:
            logger.exception("async_database_initialization_failed", error=str(e))
            raise ConnectionException(
                "Failed to initialize async database connection",
                details={"error": str(e), "url": settings.database.host},
            )

    def create_tables(self) -> None:
        """Create all database tables."""
        if not self._engine:
            raise DatabaseException("Database not initialized. Call init_db() first.")

        try:
            Base.metadata.create_all(bind=self._engine)
            logger.info("database_tables_created")
        except Exception as e:
            logger.exception("table_creation_failed", error=str(e))
            raise DatabaseException(
                "Failed to create database tables",
                details={"error": str(e)},
            )

    async def create_tables_async(self) -> None:
        """Create all database tables (async)."""
        if not self._async_engine:
            raise DatabaseException("Async database not initialized. Call init_async_db() first.")

        try:
            async with self._async_engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            logger.info("database_tables_created_async")
        except Exception as e:
            logger.exception("async_table_creation_failed", error=str(e))
            raise DatabaseException(
                "Failed to create database tables (async)",
                details={"error": str(e)},
            )

    def drop_tables(self) -> None:
        """Drop all database tables. Use with caution!"""
        if not self._engine:
            raise DatabaseException("Database not initialized. Call init_db() first.")

        try:
            Base.metadata.drop_all(bind=self._engine)
            logger.warning("database_tables_dropped")
        except Exception as e:
            logger.exception("table_drop_failed", error=str(e))
            raise DatabaseException(
                "Failed to drop database tables",
                details={"error": str(e)},
            )

    def get_session(self) -> Session:
        """
        Get a new database session.

        Returns:
            SQLAlchemy Session instance

        Raises:
            DatabaseException: If database not initialized
        """
        if not self._session_factory:
            raise DatabaseException("Database not initialized. Call init_db() first.")

        return self._session_factory()

    @asynccontextmanager
    async def get_async_session(self) -> AsyncGenerator[AsyncSession, None]:
        """
        Get a new async database session context manager.

        Yields:
            AsyncSession instance

        Raises:
            DatabaseException: If async database not initialized

        Example:
            async with db.get_async_session() as session:
                result = await session.execute(query)
        """
        if not self._async_session_factory:
            raise DatabaseException("Async database not initialized. Call init_async_db() first.")

        session = self._async_session_factory()
        try:
            yield session
            await session.commit()
        except Exception as e:
            await session.rollback()
            logger.exception("session_error", error=str(e))
            raise
        finally:
            await session.close()

    def close(self) -> None:
        """Close database connection."""
        if self._engine:
            self._engine.dispose()
            self._engine = None
            self._session_factory = None
            self._initialized = False
            logger.info("database_connection_closed")

    async def close_async(self) -> None:
        """Close async database connection."""
        if self._async_engine:
            await self._async_engine.dispose()
            self._async_engine = None
            self._async_session_factory = None
            logger.info("async_database_connection_closed")

    def health_check(self) -> bool:
        """
        Check database connection health.

        Returns:
            True if connection is healthy, False otherwise
        """
        if not self._engine:
            return False

        try:
            with self._engine.connect() as conn:
                conn.execute("SELECT 1")
            return True
        except Exception as e:
            logger.error("database_health_check_failed", error=str(e))
            return False

    async def health_check_async(self) -> bool:
        """
        Check async database connection health.

        Returns:
            True if connection is healthy, False otherwise
        """
        if not self._async_engine:
            return False

        try:
            async with self._async_engine.connect() as conn:
                await conn.execute("SELECT 1")
            return True
        except Exception as e:
            logger.error("async_database_health_check_failed", error=str(e))
            return False


# Global database instance
db = Database()


# Dependency for FastAPI (if API is implemented)
async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """
    Dependency function for FastAPI to get database session.

    Yields:
        AsyncSession instance
    """
    async with db.get_async_session() as session:
        yield session
