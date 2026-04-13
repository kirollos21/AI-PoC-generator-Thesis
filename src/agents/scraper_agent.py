"""
Scraper Agent for collecting vulnerability data.

Wraps Phase 1 scrapers (NVD, GitHub, Reference) and provides them
as agent capabilities via the message broker.
"""

import asyncio
import re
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

            # Fetch patch diffs and source code from referenced commits
            patch_results = await self._fetch_patch_diffs(nvd_data, github_data)
            if patch_results.get("patch_diffs"):
                vulnerability_data["patch_diffs"] = patch_results["patch_diffs"]
            if patch_results.get("source_files"):
                vulnerability_data["source_files"] = patch_results["source_files"]
            if patch_results.get("source_code"):
                vulnerability_data["source_code"] = patch_results["source_code"]
            if patch_results.get("language"):
                vulnerability_data["language"] = patch_results["language"]

            # Fetch reference content (exploit writeups, advisories)
            reference_content = await self._fetch_reference_content(nvd_data)
            if reference_content:
                vulnerability_data["reference_content"] = reference_content

            # Store in database
            if self.vuln_repo:
                async with self.database.get_async_session() as session:
                    self.vuln_repo = VulnerabilityRepository(session)
                    self.audit_repo = AuditLogRepository(session)

                    # reference_content, patch_diffs, and source_files are not
                    # DB columns — strip them before insert/update, keep them for
                    # the response payload that goes to the analyzer.
                    _non_db_fields = ("reference_content", "patch_diffs",
                                      "source_files", "source_code")
                    db_data = {k: v for k, v in vulnerability_data.items()
                               if k not in _non_db_fields}

                    # Check if already exists
                    existing = await self.vuln_repo.get_by_cve_id(cve_id)
                    if existing:
                        # Update
                        vuln = await self.vuln_repo.update(cve_id, db_data)
                    else:
                        # Create
                        vuln = await self.vuln_repo.create(db_data)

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

    # ── Patch diff & source code fetching ──────────────────────────────

    _GITHUB_COMMIT_RE = re.compile(
        r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})"
    )
    _SKIP_EXTENSIONS = frozenset({
        ".md", ".txt", ".rst", ".yml", ".yaml", ".json", ".xml",
        ".lock", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff",
        ".woff2", ".ttf", ".eot", ".min.js", ".min.css", ".map",
    })
    _SKIP_PATHS = ("test/", "tests/", "spec/", "changelog", "CHANGELOG")
    _LANG_MAP = {
        ".py": "python", ".js": "javascript", ".ts": "typescript",
        ".java": "java", ".rb": "ruby", ".php": "php", ".go": "go",
        ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".rs": "rust",
    }
    _MAX_PATCH_URLS = 3
    _MAX_TOTAL_CODE_BYTES = 50_000

    async def _fetch_patch_diffs(
        self,
        nvd_data: dict[str, Any],
        github_data: Optional[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        Fetch patch diffs and pre-fix source files from referenced commits.

        Extracts GitHub commit URLs from NVD patch references and GitHub
        advisory references, fetches the unified diff for each, and
        retrieves the pre-fix (vulnerable) versions of modified files.

        Returns dict with keys: patch_diffs, source_files, source_code, language.
        """
        if not self.github_scraper:
            self.logger.debug("skip_patch_fetch_no_github_token")
            return {}

        # Collect candidate commit URLs from NVD references + GitHub advisory
        commit_urls: list[str] = []
        refs = nvd_data.get("references", {})
        if isinstance(refs, dict):
            for url in refs.get("patches", []):
                commit_urls.append(url)
            # Exploit refs may also point to fix commits
            for url in refs.get("technical", []):
                if "commit" in url:
                    commit_urls.append(url)
        if github_data:
            for url in github_data.get("references", []):
                if "commit" in url:
                    commit_urls.append(url)

        # Deduplicate and parse
        seen_shas: set[str] = set()
        parsed_commits: list[dict[str, str]] = []
        for url in commit_urls:
            m = self._GITHUB_COMMIT_RE.search(url)
            if m and m.group(3) not in seen_shas:
                seen_shas.add(m.group(3))
                parsed_commits.append({
                    "owner": m.group(1),
                    "repo": m.group(2),
                    "sha": m.group(3),
                    "repo_url": f"https://github.com/{m.group(1)}/{m.group(2)}",
                    "url": url,
                })
            if len(parsed_commits) >= self._MAX_PATCH_URLS:
                break

        if not parsed_commits:
            self.logger.debug("no_patch_commit_urls_found")
            return {}

        self.logger.info(
            "fetching_patch_diffs",
            commit_count=len(parsed_commits),
            commits=[c["sha"][:8] for c in parsed_commits],
        )

        # Fetch diffs concurrently (max 3)
        async def _fetch_one_diff(commit: dict) -> Optional[dict]:
            diff = await self.github_scraper.fetch_commit_diff(
                commit["repo_url"], commit["sha"]
            )
            if diff:
                return {
                    "url": commit["url"],
                    "diff": diff[:20_000],  # Cap individual diff size
                    "repo_url": commit["repo_url"],
                    "commit_sha": commit["sha"],
                }
            return None

        diff_results = await asyncio.gather(
            *[_fetch_one_diff(c) for c in parsed_commits],
            return_exceptions=True,
        )

        patch_diffs: list[dict] = []
        for r in diff_results:
            if isinstance(r, dict):
                patch_diffs.append(r)

        if not patch_diffs:
            self.logger.warning("all_patch_diff_fetches_failed")
            return {"patch_diffs": []}

        self.logger.info("patch_diffs_fetched", count=len(patch_diffs))

        # Parse filenames from diffs and fetch pre-fix source files
        source_files: dict[str, str] = {}
        total_bytes = 0
        detected_lang: Optional[str] = None
        file_fetch_tasks: list[tuple[str, str, str]] = []  # (repo_url, path, parent_sha)

        for pd in patch_diffs:
            parent_sha = pd["commit_sha"] + "~1"
            for line in pd["diff"].splitlines():
                if line.startswith("--- a/"):
                    fpath = line[6:]
                    ext = "." + fpath.rsplit(".", 1)[-1] if "." in fpath else ""
                    if ext in self._SKIP_EXTENSIONS:
                        continue
                    if any(skip in fpath for skip in self._SKIP_PATHS):
                        continue
                    if fpath not in source_files:
                        file_fetch_tasks.append((pd["repo_url"], fpath, parent_sha))
                        if not detected_lang and ext in self._LANG_MAP:
                            detected_lang = self._LANG_MAP[ext]

        # Fetch source files concurrently (cap at 5 files)
        async def _fetch_one_file(repo_url: str, fpath: str, ref: str) -> Optional[tuple[str, str]]:
            content = await self.github_scraper.fetch_file_content(repo_url, fpath, ref=ref)
            if content:
                return (fpath, content)
            return None

        if file_fetch_tasks:
            file_results = await asyncio.gather(
                *[_fetch_one_file(r, f, ref) for r, f, ref in file_fetch_tasks[:5]],
                return_exceptions=True,
            )
            for r in file_results:
                if isinstance(r, tuple):
                    fpath, content = r
                    if total_bytes + len(content) <= self._MAX_TOTAL_CODE_BYTES:
                        source_files[fpath] = content
                        total_bytes += len(content)

        result: dict[str, Any] = {"patch_diffs": patch_diffs}
        if source_files:
            result["source_files"] = source_files
            # Use the largest file as the primary source_code
            main_file = max(source_files.values(), key=len)
            result["source_code"] = main_file
            self.logger.info(
                "source_files_fetched",
                file_count=len(source_files),
                total_bytes=total_bytes,
            )
        if detected_lang:
            result["language"] = detected_lang

        return result

    # ── Reference content scraping ─────────────────────────────────────

    _MAX_EXPLOIT_REFS = 3
    _MAX_TECHNICAL_REFS = 2

    async def _fetch_reference_content(
        self,
        nvd_data: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """
        Fetch and analyze content from exploit/technical reference URLs.

        Scrapes up to 5 reference URLs (3 exploit + 2 technical) and
        extracts vulnerability information from each.

        Returns list of {url, content, code_blocks, vuln_info} dicts.
        """
        if not self.reference_scraper:
            return []

        refs = nvd_data.get("references", {})
        if not isinstance(refs, dict):
            return []

        urls_to_fetch: list[str] = []
        for url in refs.get("exploits", [])[:self._MAX_EXPLOIT_REFS]:
            urls_to_fetch.append(url)
        for url in refs.get("technical", [])[:self._MAX_TECHNICAL_REFS]:
            if url not in urls_to_fetch:
                urls_to_fetch.append(url)
        # Also try advisories if we have room
        if len(urls_to_fetch) < 3:
            for url in refs.get("advisories", [])[:2]:
                if url not in urls_to_fetch:
                    urls_to_fetch.append(url)
                    if len(urls_to_fetch) >= 5:
                        break

        if not urls_to_fetch:
            return []

        self.logger.info(
            "fetching_reference_content",
            url_count=len(urls_to_fetch),
        )

        async def _scrape_one(url: str) -> Optional[dict[str, Any]]:
            try:
                scraped = await self.reference_scraper.scrape_reference(url)
                vuln_info = await self.reference_scraper.extract_vulnerability_info(scraped)
                return {
                    "url": url,
                    "content": scraped.get("content", "")[:5000],
                    "code_blocks": scraped.get("code_blocks", [])[:10],
                    "vuln_info": vuln_info,
                }
            except Exception as e:
                self.logger.debug("reference_fetch_failed", url=url, error=str(e))
                return None

        results = await asyncio.gather(
            *[_scrape_one(u) for u in urls_to_fetch],
            return_exceptions=True,
        )

        reference_content: list[dict[str, Any]] = []
        for r in results:
            if isinstance(r, dict):
                reference_content.append(r)

        if reference_content:
            exploit_count = sum(
                1 for rc in reference_content
                if rc.get("vuln_info", {}).get("has_exploit_info")
            )
            self.logger.info(
                "reference_content_fetched",
                total=len(reference_content),
                with_exploit_info=exploit_count,
            )

        return reference_content
