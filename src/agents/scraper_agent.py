"""
Scraper Agent for collecting vulnerability data.

Wraps Phase 1 scrapers (NVD, GitHub, Reference) and provides them
as agent capabilities via the message broker.
"""

import asyncio
from typing import Any, Optional

import structlog

from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability
from src.communication.protocol import (
    ActionType,
    Message,
    RequestMessage,
    ResponseMessage,
)
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
from src.data_ingestion.scrapers.github_scraper import GitHubScraper
from src.data_ingestion.scrapers.reference_scraper import ReferenceScraper
from src.data_ingestion.knowledge_module.repository import (
    VulnerabilityRepository,
    SourceCodeRepository,
    AuditLogRepository,
)
from src.data_ingestion.knowledge_module.database import Database
from src.utils.exceptions import ScraperException

logger = structlog.get_logger()


class ScraperAgent(BaseAgent):
    """
    Scraper agent for collecting vulnerability data.

    Capabilities:
    - Scrape CVE data from NVD
    - Scrape GitHub Security Advisories
    - Scrape vendor references
    - Store data in database
    """

    def __init__(
        self,
        agent_id: str = "scraper-1",
        github_token: Optional[str] = None,
        database: Optional[Database] = None,
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        """
        Initialize scraper agent.

        Args:
            agent_id: Unique agent identifier
            github_token: GitHub API token
            database: Database instance
            redis_client: Shared Redis client instance
            agent_registry: Shared agent registry instance
        """
        super().__init__(
            agent_id=agent_id,
            agent_type="scraper",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.github_token = github_token
        self.database = database or Database()

        # Scrapers (initialized on start)
        self.nvd_scraper: Optional[NVDScraper] = None
        self.github_scraper: Optional[GitHubScraper] = None
        self.reference_scraper: Optional[ReferenceScraper] = None

        # Repositories (initialized on start)
        self.vuln_repo: Optional[VulnerabilityRepository] = None
        self.code_repo: Optional[SourceCodeRepository] = None
        self.audit_repo: Optional[AuditLogRepository] = None

        self.logger = logger.bind(
            component="scraper_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return scraper capabilities."""
        return [
            AgentCapability(
                action=ActionType.SCRAPE_CVE.value,
                description="Scrape CVE data from NVD API",
                parameters={
                    "cve_id": "string (required)",
                    "workflow_id": "string (optional)",
                },
                timeout=300,
            ),
            AgentCapability(
                action=ActionType.SCRAPE_GITHUB.value,
                description="Scrape GitHub Security Advisory",
                parameters={
                    "cve_id": "string (required)",
                    "workflow_id": "string (optional)",
                },
                timeout=300,
            ),
            AgentCapability(
                action=ActionType.SCRAPE_REFERENCES.value,
                description="Scrape vendor reference URLs",
                parameters={
                    "urls": "list[string] (required)",
                    "cve_id": "string (optional)",
                },
                timeout=600,
            ),
        ]

    async def start(self) -> None:
        """Start the agent and initialize scrapers."""
        # Initialize scrapers
        self.nvd_scraper = NVDScraper()
        await self.nvd_scraper.init()

        if self.github_token:
            self.github_scraper = GitHubScraper(github_token=self.github_token)
            await self.github_scraper.init()

        self.reference_scraper = ReferenceScraper()
        await self.reference_scraper.init()

        # Initialize database repositories
        await self.database.init_async_db()
        async with self.database.get_async_session() as session:
            self.vuln_repo = VulnerabilityRepository(session)
            self.code_repo = SourceCodeRepository(session)
            self.audit_repo = AuditLogRepository(session)

        self.logger.info("scrapers_initialized")

        # Start base agent
        await super().start()

    async def stop(self) -> None:
        """Stop the agent and cleanup scrapers."""
        # Close scrapers
        if self.nvd_scraper:
            await self.nvd_scraper.close()

        if self.github_scraper:
            await self.github_scraper.close()

        if self.reference_scraper:
            await self.reference_scraper.close()

        # Close database
        await self.database.close_async()

        self.logger.info("scrapers_closed")

        # Stop base agent
        await super().stop()

    async def handle_message(self, message: RequestMessage) -> Optional[ResponseMessage]:
        """Handle incoming scraping requests."""
        try:
            if message.action == ActionType.SCRAPE_CVE:
                return await self._handle_scrape_cve(message)
            elif message.action == ActionType.SCRAPE_GITHUB:
                return await self._handle_scrape_github(message)
            elif message.action == ActionType.SCRAPE_REFERENCES:
                return await self._handle_scrape_references(message)
            else:
                self.logger.warning(
                    "unknown_action",
                    action=message.action,
                )
                return message.create_response(
                    self.agent_id,
                    {},
                    error={"message": f"Unknown action: {message.action}"},
                )

        except Exception as e:
            self.logger.error(
                "message_handling_error",
                error=str(e),
                message_id=message.message_id,
            )
            return message.create_response(
                self.agent_id,
                {},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_scrape_cve(self, message: RequestMessage) -> ResponseMessage:
        """Handle CVE scraping request."""
        cve_id = message.payload.get("cve_id")
        workflow_id = message.payload.get("workflow_id")

        if not cve_id:
            raise ScraperException("cve_id is required")

        self.logger.info("scraping_cve", cve_id=cve_id, workflow_id=workflow_id)

        try:
            # Scrape from NVD
            nvd_data = await self.nvd_scraper.scrape_cve(cve_id)

            # Try to get GitHub data
            github_data = None
            if self.github_scraper:
                try:
                    github_data = await self.github_scraper.scrape_advisory_by_cve(cve_id)
                except Exception as e:
                    self.logger.warning("github_scrape_failed", error=str(e))

            # Combine data
            vulnerability_data = {**nvd_data}
            if github_data:
                vulnerability_data["github_advisory_data"] = github_data

            # Store in database
            if self.vuln_repo:
                async with self.database.get_async_session() as session:
                    self.vuln_repo = VulnerabilityRepository(session)
                    self.audit_repo = AuditLogRepository(session)

                    # Check if already exists
                    existing = await self.vuln_repo.get_by_cve_id(cve_id)
                    if existing:
                        # Update
                        vuln = await self.vuln_repo.update(cve_id, vulnerability_data)
                    else:
                        # Create
                        vuln = await self.vuln_repo.create(vulnerability_data)

                    await session.commit()

                    # Log event
                    await self.audit_repo.log_event(
                        event_type="cve_scraped",
                        event_category="scraping",
                        event_description=f"CVE {cve_id} scraped from NVD",
                        cve_id=cve_id,
                        event_data={
                            "workflow_id": workflow_id,
                            "has_github_data": github_data is not None,
                        },
                        success=True,
                    )
                    await session.commit()

                    self.logger.info(
                        "cve_scraped_and_stored",
                        cve_id=cve_id,
                        has_github_data=github_data is not None,
                    )


            # Flatten vulnerability_data to top level for orchestrator compatibility
            response_payload = {
                "cve_id": cve_id,
                "workflow_id": workflow_id,
                "has_github_data": github_data is not None,
                **vulnerability_data,  # Merge vulnerability_data fields to top level
            }

            return message.create_response(
                self.agent_id,
                response_payload,
            )

        except Exception as e:
            self.logger.error("scrape_cve_failed", error=str(e), cve_id=cve_id)

            # Log failure
            if self.audit_repo:
                async with self.database.get_async_session() as session:
                    self.audit_repo = AuditLogRepository(session)
                    await self.audit_repo.log_event(
                        event_type="cve_scrape_failed",
                        event_category="scraping",
                        event_description=f"Failed to scrape CVE {cve_id}",
                        cve_id=cve_id,
                        success=False,
                        error_message=str(e),
                    )
                    await session.commit()

            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_scrape_github(self, message: RequestMessage) -> ResponseMessage:
        """Handle GitHub advisory scraping."""
        cve_id = message.payload.get("cve_id")

        if not cve_id:
            raise ScraperException("cve_id is required")

        if not self.github_scraper:
            raise ScraperException("GitHub scraper not configured (missing token)")

        self.logger.info("scraping_github", cve_id=cve_id)

        try:
            github_data = await self.github_scraper.scrape_advisory_by_cve(cve_id)

            if github_data:
                # Update vulnerability in database
                if self.vuln_repo:
                    async with self.database.get_async_session() as session:
                        self.vuln_repo = VulnerabilityRepository(session)
                        await self.vuln_repo.update(
                            cve_id,
                            {"github_advisory_data": github_data}
                        )
                        await session.commit()

                self.logger.info("github_data_scraped", cve_id=cve_id)

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "github_data": github_data,
                    "found": github_data is not None,
                },
            )

        except Exception as e:
            self.logger.error("scrape_github_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_scrape_references(self, message: RequestMessage) -> ResponseMessage:
        """Handle reference URL scraping."""
        urls = message.payload.get("urls", [])
        cve_id = message.payload.get("cve_id")

        if not urls:
            raise ScraperException("urls is required")

        self.logger.info("scraping_references", count=len(urls), cve_id=cve_id)

        results = []

        for url in urls:
            try:
                reference_data = await self.reference_scraper.scrape_reference(url)
                results.append({
                    "url": url,
                    "success": True,
                    "data": reference_data,
                })
                self.logger.debug("reference_scraped", url=url)
            except Exception as e:
                self.logger.warning("reference_scrape_failed", url=url, error=str(e))
                results.append({
                    "url": url,
                    "success": False,
                    "error": str(e),
                })

        success_count = sum(1 for r in results if r["success"])

        self.logger.info(
            "references_scraped",
            total=len(urls),
            success=success_count,
        )

        return message.create_response(
            self.agent_id,
            {
                "cve_id": cve_id,
                "results": results,
                "total": len(urls),
                "success_count": success_count,
            },
        )
