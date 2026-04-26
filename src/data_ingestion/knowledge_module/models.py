"""
SQLAlchemy models for the Knowledge Module.

This module defines the database schema for storing vulnerability data,
source code references, and exploitation history.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Index, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

try:
    from sqlalchemy.dialects.postgresql import JSONB as _PG_JSONB
    _HAS_JSONB = True
except ImportError:
    _HAS_JSONB = False


class JSONB(TypeDecorator):
    """JSONB on PostgreSQL, plain JSON everywhere else (e.g. SQLite in tests)."""

    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if _HAS_JSONB and dialect.name == "postgresql":
            return dialect.type_descriptor(_PG_JSONB())
        return dialect.type_descriptor(JSON())
from pgvector.sqlalchemy import Vector


class Base(DeclarativeBase):
    """Base class for all models."""

    pass


class Vulnerability(Base):
    """
    Vulnerability information from CVE databases.

    Stores comprehensive CVE data including descriptions, severity,
    affected versions, and references.
    """

    __tablename__ = "vulnerabilities"

    # Primary identification
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)

    # Basic information
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    description_embedding: Mapped[Optional[Vector]] = mapped_column(
        Vector(1536), nullable=True
    )  # OpenAI ada-002 dimension

    # Classification
    vulnerability_type: Mapped[Optional[str]] = mapped_column(
        String(100), nullable=True, index=True
    )  # SQLi, XSS, RCE, etc.
    cwe_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True, index=True)
    cwe_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Severity
    cvss_version: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(nullable=True, index=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True, index=True
    )  # CRITICAL, HIGH, MEDIUM, LOW

    # Affected software
    affected_product: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    affected_vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    affected_versions: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # References and metadata
    references: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    nvd_data: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    github_advisory_data: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Status
    published_date: Mapped[Optional[datetime]] = mapped_column(nullable=True, index=True)
    last_modified_date: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    exploitation_status: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True
    )  # not_attempted, in_progress, successful, failed

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        """String representation."""
        return f"<Vulnerability(cve_id='{self.cve_id}', type='{self.vulnerability_type}')>"


# Create index for vector similarity search
Index(
    "idx_vulnerability_embedding",
    Vulnerability.description_embedding,
    postgresql_using="ivfflat",
    postgresql_with={"lists": 100},
    postgresql_ops={"description_embedding": "vector_cosine_ops"},
)


class SourceCode(Base):
    """
    Source code references associated with vulnerabilities.

    Stores vulnerable source code, patches, and related files.
    """

    __tablename__ = "source_code"

    # Primary identification
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    # Repository information
    repository_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    repository_type: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True
    )  # github, gitlab, etc.
    commit_hash: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    branch: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # File information
    file_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True, index=True)
    file_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    language: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True
    )  # python, javascript, php, etc.

    # Code content
    source_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    vulnerable_function: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    line_number: Mapped[Optional[int]] = mapped_column(nullable=True)
    code_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Analysis
    is_patched: Mapped[bool] = mapped_column(default=False, nullable=False)
    patch_diff: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    analysis_metadata: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        """String representation."""
        return f"<SourceCode(cve_id='{self.cve_id}', file='{self.file_name}')>"


class ExploitAttempt(Base):
    """
    Exploitation attempts and their results.

    Tracks all attempts to generate and validate exploits for vulnerabilities.
    """

    __tablename__ = "exploit_attempts"

    # Primary identification
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    attempt_number: Mapped[int] = mapped_column(nullable=False, default=1)

    # Exploit information
    exploit_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    exploit_language: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True
    )  # python, bash, javascript, etc.
    exploit_type: Mapped[Optional[str]] = mapped_column(
        String(100), nullable=True
    )  # SQLi, XSS, RCE, etc.

    # Generation metadata
    generated_by_agent: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    llm_provider: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    llm_model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    generation_prompt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Validation results
    validation_status: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True, index=True
    )  # pending, running, success, failed
    validation_evidence: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    validation_logs: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    validation_errors: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Feedback loop
    feedback_received: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    refinement_suggestions: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Docker container information
    container_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    docker_image: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    execution_time_seconds: Mapped[Optional[float]] = mapped_column(nullable=True)

    # Success metrics
    is_successful: Mapped[bool] = mapped_column(default=False, nullable=False)
    success_indicators: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Enhanced validation fields
    validation_score: Mapped[Optional[float]] = mapped_column(nullable=True)
    validation_stage: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # 'pre_validation', 'execution', 'post_validation'
    monitoring_data: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    success_confidence: Mapped[Optional[float]] = mapped_column(nullable=True)
    network_mode_used: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    enhanced_monitoring_enabled: Mapped[bool] = mapped_column(default=False, nullable=False)
    refinement_iteration: Mapped[int] = mapped_column(default=0, nullable=False)

    # Timestamps
    started_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        """String representation."""
        return f"<ExploitAttempt(cve_id='{self.cve_id}', attempt={self.attempt_number}, status='{self.validation_status}')>"


class Report(Base):
    """
    Generated security reports.

    Stores final reports with exploit code, evidence, and remediation guidance.
    """

    __tablename__ = "reports"

    # Primary identification
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    report_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )  # markdown, html, pdf

    # Report content
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    executive_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    vulnerability_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    exploit_documentation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    validation_evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation_guidance: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Files
    file_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    file_size_bytes: Mapped[Optional[int]] = mapped_column(nullable=True)

    # Metadata
    successful_exploit_attempt_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    generation_metadata: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    # Timestamps
    generated_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        """String representation."""
        return f"<Report(cve_id='{self.cve_id}', type='{self.report_type}')>"


class AuditLog(Base):
    """
    Audit log for tracking all system operations.

    Provides comprehensive audit trail for security and compliance.
    """

    __tablename__ = "audit_logs"

    # Primary identification
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Event information
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    event_category: Mapped[str] = mapped_column(
        String(50), nullable=False, index=True
    )  # scraping, analysis, exploitation, reporting
    event_description: Mapped[str] = mapped_column(Text, nullable=False)

    # Context
    cve_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True, index=True)
    agent_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Details
    event_data: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="info"
    )  # debug, info, warning, error, critical

    # Result
    success: Mapped[bool] = mapped_column(default=True, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Timestamp
    timestamp: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False, index=True
    )

    def __repr__(self) -> str:
        """String representation."""
        return f"<AuditLog(event='{self.event_type}', cve='{self.cve_id}', timestamp='{self.timestamp}')>"


# Create indexes for common queries
Index("idx_vulnerability_type_severity", Vulnerability.vulnerability_type, Vulnerability.severity)
Index("idx_exploit_attempts_cve_status", ExploitAttempt.cve_id, ExploitAttempt.validation_status)
Index("idx_source_code_cve_file", SourceCode.cve_id, SourceCode.file_path)
Index("idx_audit_logs_category_timestamp", AuditLog.event_category, AuditLog.timestamp)
