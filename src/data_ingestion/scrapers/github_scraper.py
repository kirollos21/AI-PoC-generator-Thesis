"""
GitHub Security Advisory scraper.

This module provides a scraper for GitHub Security Advisories using
the GitHub GraphQL API to fetch vulnerability data and source code references.
"""

from typing import Any, Optional

from src.config.settings import settings
from src.data_ingestion.scrapers.base_scraper import BaseScraper
from src.utils.exceptions import DataParseException, GitHubAPIException
from src.utils.logging import get_logger
from src.utils.validators import validate_cve_id, validate_github_repo_url

logger = get_logger(__name__)


class GitHubScraper(BaseScraper):
    """
    Scraper for GitHub Security Advisories and source code.

    Uses GitHub GraphQL API to fetch:
    - Security advisories by CVE ID
    - Vulnerable source code from repositories
    - Patches and diffs

    API Documentation: https://docs.github.com/en/graphql
    """

    GITHUB_GRAPHQL_API = "https://api.github.com/graphql"
    GITHUB_REST_API = "https://api.github.com"

    def __init__(self, github_token: Optional[str] = None) -> None:
        """
        Initialize GitHub scraper.

        Args:
            github_token: GitHub personal access token
        """
        # GitHub allows 5000 requests per hour for authenticated requests
        rate_limit = 5000.0 / 3600.0

        super().__init__(
            rate_limit=rate_limit,
            timeout=settings.scraper.http_timeout,
            max_retries=settings.scraper.max_retries,
            retry_delay=settings.scraper.retry_delay,
        )

        self.github_token = github_token or settings.scraper.github_token
        self._add_token_to_headers()

    def _add_token_to_headers(self) -> None:
        """Add GitHub token to request headers."""
        if self.github_token and self.client:
            self.client.headers["Authorization"] = f"Bearer {self.github_token}"
            self.client.headers["Accept"] = "application/vnd.github+json"

    async def init(self) -> None:
        """Initialize HTTP client with GitHub token."""
        await super().init()
        self._add_token_to_headers()

    async def scrape_advisory_by_cve(self, cve_id: str) -> Optional[dict[str, Any]]:
        """
        Scrape GitHub security advisory by CVE ID.

        Args:
            cve_id: CVE identifier

        Returns:
            Dictionary containing advisory data or None if not found

        Raises:
            GitHubAPIException: If API request fails
        """
        cve_id = validate_cve_id(cve_id)

        try:
            # GraphQL query to search for advisory by CVE
            query = """
            query($cveId: String!) {
              securityAdvisories(first: 1, identifier: {type: CVE, value: $cveId}) {
                nodes {
                  ghsaId
                  summary
                  description
                  severity
                  publishedAt
                  updatedAt
                  withdrawnAt
                  references {
                    url
                  }
                  vulnerabilities(first: 10) {
                    nodes {
                      package {
                        name
                        ecosystem
                      }
                      vulnerableVersionRange
                      firstPatchedVersion {
                        identifier
                      }
                    }
                  }
                }
              }
            }
            """

            variables = {"cveId": cve_id}

            response = await self.post(
                self.GITHUB_GRAPHQL_API,
                json={"query": query, "variables": variables},
            )

            data = response.json()

            if "errors" in data:
                error_msg = data["errors"][0]["message"]
                raise GitHubAPIException(
                    f"GitHub GraphQL error: {error_msg}",
                    details={"cve_id": cve_id, "error": error_msg},
                )

            advisories = data.get("data", {}).get("securityAdvisories", {}).get("nodes", [])

            if not advisories:
                # Fallback to REST API to check for unreviewed advisories
                logger.info("no_reviewed_advisory_found_trying_rest_api", cve_id=cve_id)
                return await self._scrape_advisory_via_rest_api(cve_id)

            advisory = advisories[0]
            logger.info("github_advisory_fetched", cve_id=cve_id, ghsa_id=advisory.get("ghsaId"))

            return self._normalize_advisory_data(advisory, cve_id)

        except GitHubAPIException:
            raise
        except Exception as e:
            logger.exception("github_advisory_scrape_failed", cve_id=cve_id, error=str(e))
            raise GitHubAPIException(
                f"Failed to scrape GitHub advisory for {cve_id}",
                details={"cve_id": cve_id, "error": str(e)},
            )

    async def _scrape_advisory_via_rest_api(self, cve_id: str) -> Optional[dict[str, Any]]:
        """
        Fallback method to search for advisories (including unreviewed) via REST API.

        The GraphQL securityAdvisories query only returns reviewed advisories.
        The REST API /advisories endpoint includes both reviewed and unreviewed advisories.

        Args:
            cve_id: CVE identifier

        Returns:
            Dictionary containing advisory data or None if not found

        Raises:
            GitHubAPIException: If API request fails
        """
        try:
            # Use REST API to search for advisory by CVE ID
            response = await self.get(
                f"{self.GITHUB_REST_API}/advisories",
                params={"cve_id": cve_id},
            )

            advisories = response.json()

            if not advisories:
                logger.info("no_github_advisory_found", cve_id=cve_id)
                return None

            # Take the first matching advisory
            advisory = advisories[0]
            logger.info(
                "github_advisory_fetched_via_rest",
                cve_id=cve_id,
                ghsa_id=advisory.get("ghsa_id"),
                reviewed=advisory.get("type") == "reviewed"
            )

            # Convert REST API response to GraphQL-like format for normalization
            return self._normalize_rest_advisory_data(advisory, cve_id)

        except Exception as e:
            # A 401/403 means we have no token or lack permissions — treat
            # as "advisory not found" rather than a fatal error so callers
            # that don't need auth still get None back gracefully.
            import httpx as _httpx
            from src.utils.exceptions import ScraperException as _ScraperEx
            status = None
            if isinstance(e, _httpx.HTTPStatusError):
                status = e.response.status_code
            elif isinstance(e, _ScraperEx):
                status = e.details.get("status_code")
            if status in (401, 403):
                logger.warning(
                    "github_rest_advisory_auth_required",
                    cve_id=cve_id,
                    status=status,
                )
                return None
            logger.exception("github_rest_advisory_scrape_failed", cve_id=cve_id, error=str(e))
            raise GitHubAPIException(
                f"Failed to scrape GitHub advisory via REST API for {cve_id}",
                details={"cve_id": cve_id, "error": str(e)},
            )

    def _normalize_rest_advisory_data(self, advisory: dict[str, Any], cve_id: str) -> dict[str, Any]:
        """
        Normalize REST API advisory data to match GraphQL format.

        The REST API returns different field names than GraphQL, so we map them here.
        """
        # Extract affected packages/vulnerabilities
        affected_packages = []
        for vuln in advisory.get("vulnerabilities", []):
            package = vuln.get("package", {})
            affected_packages.append({
                "name": package.get("name"),
                "ecosystem": package.get("ecosystem"),
                "vulnerable_range": vuln.get("vulnerable_version_range"),
                "patched_version": vuln.get("patched_versions"),
            })

        # Extract references
        # REST API returns references as a list of strings (URLs), not dicts
        raw_references = advisory.get("references", [])
        if raw_references and isinstance(raw_references[0], str):
            # Already a list of URLs
            references = raw_references
        else:
            # List of dicts with 'url' key (shouldn't happen in REST API)
            references = [ref.get("url") for ref in raw_references]

        return {
            "cve_id": cve_id,
            "ghsa_id": advisory.get("ghsa_id"),
            "summary": advisory.get("summary"),
            "description": advisory.get("description"),
            "severity": advisory.get("severity"),
            "published_at": advisory.get("published_at"),
            "updated_at": advisory.get("updated_at"),
            "withdrawn_at": advisory.get("withdrawn_at"),
            "affected_packages": affected_packages,
            "references": references,
            "raw_data": advisory,
        }

    def _normalize_advisory_data(self, advisory: dict[str, Any], cve_id: str) -> dict[str, Any]:
        """Normalize GitHub advisory data."""
        vulnerabilities = advisory.get("vulnerabilities", {}).get("nodes", [])

        # Extract affected packages
        affected_packages = []
        for vuln in vulnerabilities:
            package = vuln.get("package", {})
            patched_version = vuln.get("firstPatchedVersion")
            affected_packages.append({
                "name": package.get("name"),
                "ecosystem": package.get("ecosystem"),
                "vulnerable_range": vuln.get("vulnerableVersionRange"),
                "patched_version": patched_version.get("identifier") if patched_version else None,
            })

        # Extract references
        references = [ref.get("url") for ref in advisory.get("references", [])]

        return {
            "cve_id": cve_id,
            "ghsa_id": advisory.get("ghsaId"),
            "summary": advisory.get("summary"),
            "description": advisory.get("description"),
            "severity": advisory.get("severity"),
            "published_at": advisory.get("publishedAt"),
            "updated_at": advisory.get("updatedAt"),
            "withdrawn_at": advisory.get("withdrawnAt"),
            "affected_packages": affected_packages,
            "references": references,
            "raw_data": advisory,
        }

    async def scrape_repository_for_cve(
        self,
        repo_url: str,
        cve_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Scrape repository for vulnerability information.

        Args:
            repo_url: GitHub repository URL (e.g., https://github.com/owner/repo)
            cve_id: Optional CVE ID to filter security advisories

        Returns:
            Dictionary containing repository security data

        Raises:
            GitHubAPIException: If scraping fails
        """
        repo_url = validate_github_repo_url(repo_url)

        try:
            # Extract owner and repo name
            parts = repo_url.rstrip("/").split("/")
            owner = parts[-2]
            repo = parts[-1]

            # Fetch repository security advisories
            advisories = await self._fetch_repo_advisories(owner, repo)

            # Filter by CVE if specified
            if cve_id:
                advisories = [
                    adv for adv in advisories
                    if any(ident.get("value") == cve_id for ident in adv.get("identifiers", []))
                ]

            # Fetch repository info
            repo_info = await self._fetch_repo_info(owner, repo)

            return {
                "repository": {
                    "owner": owner,
                    "name": repo,
                    "url": repo_url,
                    "default_branch": repo_info.get("default_branch"),
                    "languages": repo_info.get("languages"),
                },
                "advisories": advisories,
                "source_files": [],  # Would need additional parsing
            }

        except Exception as e:
            logger.exception("github_repo_scrape_failed", repo_url=repo_url, error=str(e))
            raise GitHubAPIException(
                f"Failed to scrape repository: {repo_url}",
                details={"repo_url": repo_url, "error": str(e)},
            )

    async def _fetch_repo_advisories(self, owner: str, repo: str) -> list[dict[str, Any]]:
        """Fetch security advisories for a repository."""
        try:
            # Use REST API for repository advisories
            url = f"{self.GITHUB_REST_API}/repos/{owner}/{repo}/security-advisories"

            response = await self.get(url)
            advisories = response.json()

            logger.debug("repo_advisories_fetched", owner=owner, repo=repo, count=len(advisories))
            return advisories

        except Exception as e:
            logger.warning("repo_advisories_fetch_failed", owner=owner, repo=repo, error=str(e))
            return []

    async def _fetch_repo_info(self, owner: str, repo: str) -> dict[str, Any]:
        """Fetch basic repository information."""
        try:
            url = f"{self.GITHUB_REST_API}/repos/{owner}/{repo}"

            response = await self.get(url)
            data = response.json()

            # Fetch languages
            languages_url = data.get("languages_url", "")
            if languages_url:
                lang_response = await self.get(languages_url)
                languages = list(lang_response.json().keys())
            else:
                languages = []

            return {
                "default_branch": data.get("default_branch", "main"),
                "languages": languages,
                "description": data.get("description"),
                "stars": data.get("stargazers_count"),
            }

        except Exception as e:
            logger.warning("repo_info_fetch_failed", owner=owner, repo=repo, error=str(e))
            return {}

    async def fetch_file_content(
        self,
        repo_url: str,
        file_path: str,
        ref: str = "main",
    ) -> Optional[str]:
        """
        Fetch file content from repository.

        Args:
            repo_url: GitHub repository URL
            file_path: Path to file in repository
            ref: Git reference (branch, tag, or commit)

        Returns:
            File content as string or None if not found
        """
        try:
            repo_url = validate_github_repo_url(repo_url)
            parts = repo_url.rstrip("/").split("/")
            owner = parts[-2]
            repo = parts[-1]

            # Fetch file content using REST API
            url = f"{self.GITHUB_REST_API}/repos/{owner}/{repo}/contents/{file_path}"

            response = await self.get(url, params={"ref": ref})
            data = response.json()

            # GitHub returns base64-encoded content
            import base64
            content = base64.b64decode(data.get("content", "")).decode("utf-8")

            logger.debug("file_content_fetched", owner=owner, repo=repo, file=file_path)
            return content

        except Exception as e:
            logger.warning("file_content_fetch_failed", file=file_path, error=str(e))
            return None

    async def fetch_commit_diff(
        self,
        repo_url: str,
        commit_sha: str,
    ) -> Optional[str]:
        """
        Fetch diff for a specific commit (useful for patch analysis).

        Args:
            repo_url: GitHub repository URL
            commit_sha: Commit SHA hash

        Returns:
            Diff as string or None if not found
        """
        try:
            repo_url = validate_github_repo_url(repo_url)
            parts = repo_url.rstrip("/").split("/")
            owner = parts[-2]
            repo = parts[-1]

            # Fetch commit with diff
            url = f"{self.GITHUB_REST_API}/repos/{owner}/{repo}/commits/{commit_sha}"

            response = await self.get(
                url,
                headers={"Accept": "application/vnd.github.diff"},
            )

            diff = response.text

            logger.debug("commit_diff_fetched", owner=owner, repo=repo, commit=commit_sha)
            return diff

        except Exception as e:
            logger.warning("commit_diff_fetch_failed", commit=commit_sha, error=str(e))
            return None

    async def scrape(self, target: str, target_type: str = "cve") -> dict[str, Any]:
        """
        Main scrape method (implements BaseScraper interface).

        Args:
            target: CVE ID or GitHub repository URL
            target_type: Type of target ("cve" or "repository")

        Returns:
            Scraped data
        """
        if target_type == "cve":
            result = await self.scrape_advisory_by_cve(target)
            if result is None:
                raise GitHubAPIException(
                    f"No GitHub advisory found for {target}",
                    details={"cve_id": target},
                )
            return result
        elif target_type == "repository":
            return await self.scrape_repository_for_cve(target)
        else:
            raise ValueError(f"Invalid target_type: {target_type}")


# Example usage
async def example_usage() -> None:
    """Example usage of GitHubScraper."""
    async with GitHubScraper() as scraper:
        # Scrape advisory by CVE
        advisory = await scraper.scrape_advisory_by_cve("CVE-2023-12345")
        if advisory:
            print(f"Found advisory: {advisory['ghsa_id']}")
            print(f"Severity: {advisory['severity']}")

        # Scrape repository
        repo_data = await scraper.scrape_repository_for_cve(
            "https://github.com/owner/repo",
            cve_id="CVE-2023-12345",
        )
        print(f"Advisories found: {len(repo_data['advisories'])}")

        # Fetch file content
        content = await scraper.fetch_file_content(
            "https://github.com/owner/repo",
            "src/vulnerable_file.py",
        )
        if content:
            print(f"File content: {content[:200]}...")
