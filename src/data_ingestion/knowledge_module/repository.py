"""
Repository pattern for data access.

This module provides a clean abstraction over database operations
using the repository pattern for better testability and maintainability.
"""

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import delete, desc, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from src.data_ingestion.knowledge_module.models import (
    AuditLog,
    ExploitAttempt,
    Report,
    SourceCode,
    Vulnerability,
)
from src.utils.exceptions import QueryException
from src.utils.logging import get_logger

logger = get_logger(__name__)


class VulnerabilityRepository:
    """Repository for vulnerability data operations."""

    def __init__(self, session: Session | AsyncSession) -> None:
        """
        Initialize repository.

        Args:
            session: Database session (sync or async)
        """
        self.session = session
        self.is_async = isinstance(session, AsyncSession)

    async def create(self, vulnerability_data: dict[str, Any]) -> Vulnerability:
        """
        Create a new vulnerability record.

        Args:
            vulnerability_data: Vulnerability data dictionary

        Returns:
            Created Vulnerability instance
        """
        try:
            vulnerability = Vulnerability(**vulnerability_data)
            self.session.add(vulnerability)

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            logger.info("vulnerability_created", cve_id=vulnerability.cve_id)
            return vulnerability

        except Exception as e:
            logger.exception("vulnerability_creation_failed", error=str(e))
            raise QueryException(
                "Failed to create vulnerability record",
                details={"error": str(e), "data": vulnerability_data},
            )

    async def get_by_cve_id(self, cve_id: str) -> Optional[Vulnerability]:
        """
        Get vulnerability by CVE ID.

        Args:
            cve_id: CVE identifier

        Returns:
            Vulnerability instance or None
        """
        try:
            query = select(Vulnerability).where(Vulnerability.cve_id == cve_id)

            if self.is_async:
                result = await self.session.execute(query)
                return result.scalar_one_or_none()
            else:
                result = self.session.execute(query)
                return result.scalar_one_or_none()

        except Exception as e:
            logger.exception("vulnerability_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query vulnerability",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def get_by_id(self, vulnerability_id: int) -> Optional[Vulnerability]:
        """
        Get vulnerability by ID.

        Args:
            vulnerability_id: Vulnerability ID

        Returns:
            Vulnerability instance or None
        """
        try:
            if self.is_async:
                return await self.session.get(Vulnerability, vulnerability_id)
            else:
                return self.session.get(Vulnerability, vulnerability_id)

        except Exception as e:
            logger.exception("vulnerability_query_failed", id=vulnerability_id, error=str(e))
            raise QueryException(
                "Failed to query vulnerability by ID",
                details={"error": str(e), "id": vulnerability_id},
            )

    async def update(self, cve_id: str, update_data: dict[str, Any]) -> Optional[Vulnerability]:
        """
        Update vulnerability record.

        Args:
            cve_id: CVE identifier
            update_data: Fields to update

        Returns:
            Updated Vulnerability instance or None
        """
        try:
            stmt = (
                update(Vulnerability)
                .where(Vulnerability.cve_id == cve_id)
                .values(**update_data)
                .returning(Vulnerability)
            )

            if self.is_async:
                result = await self.session.execute(stmt)
                await self.session.flush()
            else:
                result = self.session.execute(stmt)
                self.session.flush()

            vulnerability = result.scalar_one_or_none()
            if vulnerability:
                logger.info("vulnerability_updated", cve_id=cve_id)
            return vulnerability

        except Exception as e:
            logger.exception("vulnerability_update_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to update vulnerability",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def delete(self, cve_id: str) -> bool:
        """
        Delete vulnerability record.

        Args:
            cve_id: CVE identifier

        Returns:
            True if deleted, False if not found
        """
        try:
            stmt = delete(Vulnerability).where(Vulnerability.cve_id == cve_id)

            if self.is_async:
                result = await self.session.execute(stmt)
                await self.session.flush()
            else:
                result = self.session.execute(stmt)
                self.session.flush()

            deleted = result.rowcount > 0
            if deleted:
                logger.info("vulnerability_deleted", cve_id=cve_id)
            return deleted

        except Exception as e:
            logger.exception("vulnerability_deletion_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to delete vulnerability",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def list_by_type(
        self, vulnerability_type: str, limit: int = 100, offset: int = 0
    ) -> list[Vulnerability]:
        """
        List vulnerabilities by type.

        Args:
            vulnerability_type: Type of vulnerability (SQLi, XSS, etc.)
            limit: Maximum number of results
            offset: Offset for pagination

        Returns:
            List of Vulnerability instances
        """
        try:
            query = (
                select(Vulnerability)
                .where(Vulnerability.vulnerability_type == vulnerability_type)
                .order_by(desc(Vulnerability.published_date))
                .limit(limit)
                .offset(offset)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("vulnerability_list_failed", type=vulnerability_type, error=str(e))
            raise QueryException(
                "Failed to list vulnerabilities by type",
                details={"error": str(e), "type": vulnerability_type},
            )

    async def list_by_severity(
        self, severity: str, limit: int = 100, offset: int = 0
    ) -> list[Vulnerability]:
        """
        List vulnerabilities by severity.

        Args:
            severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW)
            limit: Maximum number of results
            offset: Offset for pagination

        Returns:
            List of Vulnerability instances
        """
        try:
            query = (
                select(Vulnerability)
                .where(Vulnerability.severity == severity)
                .order_by(desc(Vulnerability.cvss_score))
                .limit(limit)
                .offset(offset)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("vulnerability_list_failed", severity=severity, error=str(e))
            raise QueryException(
                "Failed to list vulnerabilities by severity",
                details={"error": str(e), "severity": severity},
            )

    async def search(self, search_term: str, limit: int = 50) -> list[Vulnerability]:
        """
        Search vulnerabilities by description or summary.

        Args:
            search_term: Search term
            limit: Maximum number of results

        Returns:
            List of Vulnerability instances
        """
        try:
            query = (
                select(Vulnerability)
                .where(
                    (Vulnerability.description.ilike(f"%{search_term}%"))
                    | (Vulnerability.summary.ilike(f"%{search_term}%"))
                    | (Vulnerability.cve_id.ilike(f"%{search_term}%"))
                )
                .order_by(desc(Vulnerability.cvss_score))
                .limit(limit)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("vulnerability_search_failed", term=search_term, error=str(e))
            raise QueryException(
                "Failed to search vulnerabilities",
                details={"error": str(e), "search_term": search_term},
            )


class SourceCodeRepository:
    """Repository for source code data operations."""

    def __init__(self, session: Session | AsyncSession) -> None:
        """Initialize repository."""
        self.session = session
        self.is_async = isinstance(session, AsyncSession)

    async def create(self, source_code_data: dict[str, Any]) -> SourceCode:
        """Create a new source code record."""
        try:
            source_code = SourceCode(**source_code_data)
            self.session.add(source_code)

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            logger.info("source_code_created", cve_id=source_code.cve_id)
            return source_code

        except Exception as e:
            logger.exception("source_code_creation_failed", error=str(e))
            raise QueryException(
                "Failed to create source code record",
                details={"error": str(e)},
            )

    async def get_by_cve_id(self, cve_id: str) -> list[SourceCode]:
        """Get all source code records for a CVE."""
        try:
            query = select(SourceCode).where(SourceCode.cve_id == cve_id)

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("source_code_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query source code",
                details={"error": str(e), "cve_id": cve_id},
            )


class ExploitAttemptRepository:
    """Repository for exploit attempt data operations."""

    def __init__(self, session: Session | AsyncSession) -> None:
        """Initialize repository."""
        self.session = session
        self.is_async = isinstance(session, AsyncSession)

    async def create(self, attempt_data: dict[str, Any]) -> ExploitAttempt:
        """Create a new exploit attempt record."""
        try:
            attempt = ExploitAttempt(**attempt_data)
            self.session.add(attempt)

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            logger.info("exploit_attempt_created", cve_id=attempt.cve_id, attempt=attempt.attempt_number)
            return attempt

        except Exception as e:
            logger.exception("exploit_attempt_creation_failed", error=str(e))
            raise QueryException(
                "Failed to create exploit attempt record",
                details={"error": str(e)},
            )

    async def get_by_cve_id(self, cve_id: str) -> list[ExploitAttempt]:
        """Get all exploit attempts for a CVE."""
        try:
            query = (
                select(ExploitAttempt)
                .where(ExploitAttempt.cve_id == cve_id)
                .order_by(ExploitAttempt.attempt_number)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("exploit_attempts_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query exploit attempts",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def get_successful_attempts(
        self, cve_id: str
    ) -> list[ExploitAttempt]:
        """Get successful exploit attempts for a CVE."""
        try:
            query = (
                select(ExploitAttempt)
                .where(
                    ExploitAttempt.cve_id == cve_id,
                    ExploitAttempt.is_successful == True,
                )
                .order_by(ExploitAttempt.attempt_number)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("successful_attempts_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query successful exploit attempts",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def update_status(
        self, attempt_id: int, status: str, evidence: Optional[dict[str, Any]] = None
    ) -> Optional[ExploitAttempt]:
        """Update exploit attempt status."""
        try:
            update_data: dict[str, Any] = {"validation_status": status}
            if evidence:
                update_data["validation_evidence"] = evidence

            stmt = (
                update(ExploitAttempt)
                .where(ExploitAttempt.id == attempt_id)
                .values(**update_data)
                .returning(ExploitAttempt)
            )

            if self.is_async:
                result = await self.session.execute(stmt)
                await self.session.flush()
            else:
                result = self.session.execute(stmt)
                self.session.flush()

            return result.scalar_one_or_none()

        except Exception as e:
            logger.exception("exploit_attempt_update_failed", id=attempt_id, error=str(e))
            raise QueryException(
                "Failed to update exploit attempt",
                details={"error": str(e), "attempt_id": attempt_id},
            )


class AuditLogRepository:
    """Repository for audit log operations."""

    def __init__(self, session: Session | AsyncSession) -> None:
        """Initialize repository."""
        self.session = session
        self.is_async = isinstance(session, AsyncSession)

    async def log_event(
        self,
        event_type: str,
        event_category: str,
        event_description: str,
        cve_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        event_data: Optional[dict[str, Any]] = None,
        severity: str = "info",
        success: bool = True,
        error_message: Optional[str] = None,
    ) -> AuditLog:
        """Log an audit event."""
        try:
            audit_log = AuditLog(
                event_type=event_type,
                event_category=event_category,
                event_description=event_description,
                cve_id=cve_id,
                agent_id=agent_id,
                event_data=event_data,
                severity=severity,
                success=success,
                error_message=error_message,
            )
            self.session.add(audit_log)

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            return audit_log

        except Exception as e:
            logger.exception("audit_log_failed", error=str(e))
            # Don't raise exception for audit logging failures
            return audit_log

    async def get_logs_by_cve(
        self, cve_id: str, limit: int = 100
    ) -> list[AuditLog]:
        """Get audit logs for a specific CVE."""
        try:
            query = (
                select(AuditLog)
                .where(AuditLog.cve_id == cve_id)
                .order_by(desc(AuditLog.timestamp))
                .limit(limit)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("audit_logs_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query audit logs",
                details={"error": str(e), "cve_id": cve_id},
            )


class ReportRepository:
    """Repository for report data operations."""

    def __init__(self, session: Session | AsyncSession) -> None:
        """
        Initialize repository.

        Args:
            session: Database session (sync or async)
        """
        self.session = session
        self.is_async = isinstance(session, AsyncSession)

    async def create(self, report_data: dict[str, Any]) -> Report:
        """
        Create a new report record.

        Args:
            report_data: Report data dictionary

        Returns:
            Created Report instance
        """
        try:
            report = Report(**report_data)
            self.session.add(report)

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            logger.info("report_created", report_id=report.id, cve_id=report.cve_id)
            return report

        except Exception as e:
            logger.exception("report_creation_failed", error=str(e))
            raise QueryException(
                "Failed to create report record",
                details={"error": str(e), "data": report_data},
            )

    async def get_by_cve_id(self, cve_id: str) -> list[Report]:
        """
        Get all reports for a CVE.

        Args:
            cve_id: CVE identifier

        Returns:
            List of Report instances
        """
        try:
            query = select(Report).where(Report.cve_id == cve_id).order_by(desc(Report.created_at))

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            return list(result.scalars().all())

        except Exception as e:
            logger.exception("reports_query_failed", cve_id=cve_id, error=str(e))
            raise QueryException(
                "Failed to query reports",
                details={"error": str(e), "cve_id": cve_id},
            )

    async def get_by_id(self, report_id: int) -> Optional[Report]:
        """
        Get report by ID.

        Args:
            report_id: Report ID

        Returns:
            Report instance or None
        """
        try:
            query = select(Report).where(Report.id == report_id)

            if self.is_async:
                result = await self.session.execute(query)
                return result.scalar_one_or_none()
            else:
                result = self.session.execute(query)
                return result.scalar_one_or_none()

        except Exception as e:
            logger.exception("report_query_failed", report_id=report_id, error=str(e))
            raise QueryException(
                "Failed to query report",
                details={"error": str(e), "report_id": report_id},
            )
