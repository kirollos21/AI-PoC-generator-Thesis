"""
Pytest configuration and fixtures.

This module provides shared fixtures for all tests including
database setup, mock data, and test utilities.
"""

import asyncio
from typing import AsyncGenerator, Generator

import pytest
import pytest_asyncio
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from src.communication.redis_client import RedisClient
from src.config.settings import settings
from src.data_ingestion.knowledge_module.database import Database
from src.data_ingestion.knowledge_module.models import Base
from src.data_ingestion.knowledge_module.repository import (
    AuditLogRepository,
    ExploitAttemptRepository,
    SourceCodeRepository,
    VulnerabilityRepository,
)
from tests.fixtures.sample_cves.sample_cve_data import SAMPLE_CVES


# Configure pytest-asyncio
pytest_plugins = ("pytest_asyncio",)


@pytest.fixture(scope="session")
def event_loop() -> Generator:
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


# Database fixtures
@pytest.fixture(scope="function")
def test_db_engine():
    """Create in-memory SQLite engine for testing."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture(scope="function")
def test_db_session(test_db_engine) -> Generator[Session, None, None]:
    """Create test database session."""
    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_db_engine,
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest_asyncio.fixture(scope="function")
async def test_async_db_engine():
    """Create in-memory async SQLite engine for testing."""
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield engine

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

    await engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def test_async_db_session(test_async_db_engine) -> AsyncGenerator[AsyncSession, None]:
    """Create test async database session."""
    from sqlalchemy.ext.asyncio import async_sessionmaker

    TestingAsyncSessionLocal = async_sessionmaker(
        bind=test_async_db_engine,
        class_=AsyncSession,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    async with TestingAsyncSessionLocal() as session:
        yield session


# Repository fixtures
@pytest.fixture
def vulnerability_repo(test_db_session) -> VulnerabilityRepository:
    """Create vulnerability repository for testing."""
    return VulnerabilityRepository(test_db_session)


@pytest_asyncio.fixture
async def async_vulnerability_repo(test_async_db_session) -> VulnerabilityRepository:
    """Create async vulnerability repository for testing."""
    return VulnerabilityRepository(test_async_db_session)


@pytest.fixture
def source_code_repo(test_db_session) -> SourceCodeRepository:
    """Create source code repository for testing."""
    return SourceCodeRepository(test_db_session)


@pytest.fixture
def exploit_attempt_repo(test_db_session) -> ExploitAttemptRepository:
    """Create exploit attempt repository for testing."""
    return ExploitAttemptRepository(test_db_session)


@pytest.fixture
def audit_log_repo(test_db_session) -> AuditLogRepository:
    """Create audit log repository for testing."""
    return AuditLogRepository(test_db_session)


# Sample data fixtures
@pytest.fixture
def sample_cves():
    """Provide sample CVE data."""
    return SAMPLE_CVES


@pytest.fixture
def sample_sqli_cve():
    """Provide sample SQL injection CVE."""
    return SAMPLE_CVES[0]


@pytest.fixture
def sample_xss_cve():
    """Provide sample XSS CVE."""
    return SAMPLE_CVES[1]


@pytest.fixture
def sample_rce_cve():
    """Provide sample RCE CVE."""
    return SAMPLE_CVES[2]


# Mock fixtures for API responses
@pytest.fixture
def mock_nvd_response():
    """Provide mock NVD API response."""
    from tests.fixtures.sample_cves.sample_cve_data import MOCK_NVD_RESPONSE_SQLI
    return MOCK_NVD_RESPONSE_SQLI


@pytest.fixture
def mock_github_advisory():
    """Provide mock GitHub advisory response."""
    return {
        "data": {
            "securityAdvisories": {
                "nodes": [
                    {
                        "ghsaId": "GHSA-test-1234-5678",
                        "summary": "SQL Injection in webapp",
                        "description": "A SQL injection vulnerability exists...",
                        "severity": "CRITICAL",
                        "publishedAt": "2023-01-15T10:30:00Z",
                        "updatedAt": "2023-01-20T14:45:00Z",
                        "withdrawnAt": None,
                        "references": [
                            {"url": "https://github.com/testvendor/webapp/commit/abc123"}
                        ],
                        "vulnerabilities": {
                            "nodes": [
                                {
                                    "package": {
                                        "name": "webapp",
                                        "ecosystem": "PIP"
                                    },
                                    "vulnerableVersionRange": "< 1.3.0",
                                    "firstPatchedVersion": {
                                        "identifier": "1.3.0"
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
        }
    }


# Redis fixtures
@pytest.fixture(scope="function")
def test_redis_client():
    """Create test Redis client (uses fakeredis if available, otherwise skips)."""
    try:
        import fakeredis.aioredis
        client = RedisClient()
        # Override with fake Redis for testing
        client._async_client = fakeredis.aioredis.FakeRedis(decode_responses=True)
        yield client
    except ImportError:
        pytest.skip("fakeredis not available, skipping Redis tests")


# HTTP mock fixtures
@pytest.fixture
def mock_http_response():
    """Create mock HTTP response."""
    class MockResponse:
        def __init__(self, json_data, status_code=200, text=""):
            self._json_data = json_data
            self.status_code = status_code
            self.text = text or str(json_data)
            self.headers = {}

        def json(self):
            return self._json_data

        def raise_for_status(self):
            if self.status_code >= 400:
                raise Exception(f"HTTP {self.status_code}")

    return MockResponse


# Utility fixtures
@pytest.fixture
def temp_output_dir(tmp_path):
    """Create temporary output directory for tests."""
    output_dir = tmp_path / "outputs"
    output_dir.mkdir()
    return output_dir


@pytest.fixture
def temp_reports_dir(tmp_path):
    """Create temporary reports directory for tests."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    return reports_dir


# Markers
def pytest_configure(config):
    """Register custom markers."""
    config.addinivalue_line("markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')")
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "e2e: marks tests as end-to-end tests")
    config.addinivalue_line("markers", "requires_docker: marks tests that require Docker")
    config.addinivalue_line("markers", "requires_api_key: marks tests that require API keys")


# Auto-use fixtures
@pytest.fixture(autouse=True)
def reset_settings():
    """Reset settings to test defaults after each test."""
    yield
    # Settings are immutable, so we don't need to reset them
    # This is here for future use if needed
