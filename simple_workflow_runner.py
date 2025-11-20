#!/usr/bin/env python3
"""
Simple PoC Generator Workflow Runner (No LLM Required)

Demonstrates complete exploit generation workflow using:
- Template-based exploit generation (no LLM)
- Environment builder (no LLM)
- Validator (no LLM)
- Reporter (no LLM)

This script shows the entire PoC generation pipeline working end-to-end
without requiring any API keys or LLM access.

Usage:
  python simple_workflow_runner.py --cve CVE-2024-TEST --type sqli
  python simple_workflow_runner.py --cve CVE-2024-TEST --type xss
  python simple_workflow_runner.py --cve CVE-2024-TEST --type rce
  python simple_workflow_runner.py --cve CVE-2024-TEST --type postgresql
  python simple_workflow_runner.py --cve CVE-2024-TEST --type redis

  # Load from database
  python simple_workflow_runner.py --cve CVE-2016-0751 --from-db

  # Interactive mode
  python simple_workflow_runner.py --interactive
"""

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.agents.generator_agent import GeneratorAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.reporting_agent import ReportingAgent
from src.data_ingestion.knowledge_module.database import Database
from src.data_ingestion.knowledge_module.repository import VulnerabilityRepository
from src.utils.logging import get_logger

logger = get_logger(__name__)


class SimpleWorkflowRunner:
    """
    Simple workflow runner that doesn't require LLMs.

    Demonstrates the complete PoC generation pipeline:
    1. Load/create vulnerability data
    2. Generate exploit using templates
    3. Create isolated environment
    4. Validate exploit
    5. Generate comprehensive report
    """

    def __init__(self):
        """Initialize the workflow runner."""
        self.env_builder = None
        self.generator = None
        self.validator = None
        self.reporter = None
        self.database = None

    async def initialize(self):
        """Initialize all components."""
        print("\n" + "="*80)
        print("INITIALIZING POC GENERATOR COMPONENTS (NO LLM REQUIRED)")
        print("="*80 + "\n")

        # Initialize environment builder
        print("[1/4] Initializing Environment Builder...")
        self.env_builder = EnvironmentBuilder()
        await self.env_builder.initialize()
        print(f"      ✓ Loaded {len(self.env_builder.templates)} templates")

        # Initialize generator
        print("[2/4] Initializing Generator Agent...")
        self.generator = GeneratorAgent()
        # Note: We don't call start() to avoid LLM initialization
        print("      ✓ Template-based exploit generation ready")

        # Initialize validator (with database disabled to avoid conflicts)
        print("[3/4] Initializing Validator Agent...")
        self.validator = ValidatorAgent(database=None)
        # Initialize Docker only, skip database
        try:
            import docker
            self.validator.docker_client = docker.from_env()
            self.validator.docker_client.ping()
            print("      ✓ Docker validation environment ready")
        except Exception as e:
            raise Exception(f"Failed to initialize Docker: {e}")

        # Initialize reporter (with database disabled to avoid conflicts)
        print("[4/4] Initializing Reporting Agent...")
        self.reporter = ReportingAgent(database=None)
        # Just ensure reports directory exists
        self.reporter.reports_dir.mkdir(exist_ok=True)
        print("      ✓ Report generation ready")

        # Initialize database (optional)
        try:
            self.database = Database()
            await self.database.init_async_db()
            print("\n      ✓ Database connection established")
        except Exception as e:
            print(f"\n      ! Database connection failed (continuing without): {e}")
            self.database = None

        print("\n" + "="*80)
        print("ALL COMPONENTS INITIALIZED SUCCESSFULLY")
        print("="*80 + "\n")

    async def cleanup(self):
        """Cleanup all resources."""
        print("\n[*] Cleaning up resources...")

        if self.env_builder:
            await self.env_builder.cleanup_all()

        if self.validator and self.validator.docker_client:
            try:
                # Cleanup any running containers
                containers = self.validator.docker_client.containers.list(
                    filters={"label": f"poc-generator.agent={self.validator.agent_id}"}
                )
                for container in containers:
                    container.stop(timeout=5)
                    container.remove()
            except Exception as e:
                print(f"      ! Container cleanup warning: {e}")

            self.validator.docker_client.close()

        # Reporter doesn't need special cleanup

        if self.database:
            await self.database.close_async()

        print("[✓] Cleanup complete\n")

    async def load_cve_from_database(self, cve_id: str) -> Optional[dict]:
        """Load CVE data from database."""
        if not self.database:
            print(f"[!] Database not available")
            return None

        try:
            async with self.database.get_async_session() as session:
                vuln_repo = VulnerabilityRepository(session)
                vulnerability = await vuln_repo.get_by_cve_id(cve_id)

                if not vulnerability:
                    print(f"[!] CVE {cve_id} not found in database")
                    return None

                # Convert to dict
                return {
                    "cve_id": vulnerability.cve_id,
                    "description": vulnerability.description,
                    "vulnerability_type": vulnerability.vulnerability_type or "Unknown",
                    "severity": vulnerability.severity,
                    "cvss_score": float(vulnerability.cvss_score) if vulnerability.cvss_score else 0.0,
                    "cvss_vector": vulnerability.cvss_vector,
                    "cwe_id": vulnerability.cwe_id,
                    "cwe_name": vulnerability.cwe_name,
                    "affected_product": vulnerability.affected_product,
                    "affected_vendor": vulnerability.affected_vendor,
                    "affected_versions": vulnerability.affected_versions,
                    "published_date": str(vulnerability.published_date) if vulnerability.published_date else None,
                    "references": vulnerability.references or [],
                }

        except Exception as e:
            logger.error("failed_to_load_cve", cve_id=cve_id, error=str(e))
            print(f"[!] Error loading CVE: {e}")
            return None

    def create_mock_cve_data(self, cve_id: str, vuln_type: str) -> dict:
        """Create mock CVE data for testing."""
        mock_data = {
            "sqli": {
                "description": "SQL injection vulnerability in login form allows authentication bypass through crafted username parameter",
                "vulnerability_type": "SQL Injection",
                "severity": "HIGH",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "affected_product": "Example Web Application",
                "affected_vendor": "Example Corp",
                "affected_versions": ["1.0", "1.1", "1.2"],
            },
            "xss": {
                "description": "Cross-site scripting (XSS) vulnerability in comment field allows arbitrary JavaScript execution",
                "vulnerability_type": "Cross-Site Scripting (XSS)",
                "severity": "MEDIUM",
                "cvss_score": 6.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "cwe_id": "CWE-79",
                "cwe_name": "Cross-site Scripting",
                "affected_product": "Example Blog Platform",
                "affected_vendor": "Example Corp",
                "affected_versions": ["2.0", "2.1"],
            },
            "rce": {
                "description": "Remote code execution vulnerability via command injection in file upload handler",
                "vulnerability_type": "Remote Code Execution",
                "severity": "CRITICAL",
                "cvss_score": 10.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cwe_id": "CWE-78",
                "cwe_name": "OS Command Injection",
                "affected_product": "Example File Manager",
                "affected_vendor": "Example Corp",
                "affected_versions": ["3.0", "3.1", "3.2"],
            },
            "postgresql": {
                "description": "SQL injection in PostgreSQL database query allows data extraction and manipulation",
                "vulnerability_type": "PostgreSQL SQL Injection",
                "severity": "HIGH",
                "cvss_score": 9.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "affected_product": "Example PostgreSQL App",
                "affected_vendor": "Example Corp",
                "affected_versions": ["4.0"],
            },
            "redis": {
                "description": "Unauthorized access to Redis server with no authentication allows data manipulation",
                "vulnerability_type": "Redis Unauthorized Access",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cwe_id": "CWE-306",
                "cwe_name": "Missing Authentication",
                "affected_product": "Example Redis Cache",
                "affected_vendor": "Example Corp",
                "affected_versions": ["5.0"],
            },
            "directory_traversal": {
                "description": "Directory traversal vulnerability allows reading arbitrary files on the server",
                "vulnerability_type": "Directory Traversal",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cwe_id": "CWE-22",
                "cwe_name": "Path Traversal",
                "affected_product": "Example File Server",
                "affected_vendor": "Example Corp",
                "affected_versions": ["6.0", "6.1"],
            },
            "ssrf": {
                "description": "Server-side request forgery allows attackers to make requests from the server",
                "vulnerability_type": "Server-Side Request Forgery",
                "severity": "HIGH",
                "cvss_score": 8.6,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                "cwe_id": "CWE-918",
                "cwe_name": "Server-Side Request Forgery (SSRF)",
                "affected_product": "Example API Gateway",
                "affected_vendor": "Example Corp",
                "affected_versions": ["7.0"],
            },
            "deserialization": {
                "description": "Unsafe deserialization allows arbitrary code execution via malicious serialized objects",
                "vulnerability_type": "Deserialization",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cwe_id": "CWE-502",
                "cwe_name": "Deserialization of Untrusted Data",
                "affected_product": "Example Java Application",
                "affected_vendor": "Example Corp",
                "affected_versions": ["8.0", "8.1", "8.2"],
            },
        }

        base_data = mock_data.get(vuln_type.lower(), mock_data["sqli"])

        return {
            "cve_id": cve_id,
            **base_data,
            "published_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "references": [
                {"url": "https://nvd.nist.gov/vuln/detail/" + cve_id},
            ],
        }

    async def run_workflow(
        self,
        cve_id: str,
        vuln_type: str,
        from_database: bool = False,
    ) -> dict:
        """
        Run complete PoC generation workflow.

        Args:
            cve_id: CVE identifier
            vuln_type: Vulnerability type (sqli, xss, rce, postgresql, redis)
            from_database: Load CVE from database

        Returns:
            Workflow results including exploit, validation, and report
        """
        workflow_start = datetime.now(timezone.utc)

        print("\n" + "="*80)
        print(f"STARTING POC GENERATION WORKFLOW FOR {cve_id}")
        print("="*80 + "\n")

        results = {
            "cve_id": cve_id,
            "workflow_id": f"workflow-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "status": "started",
            "start_time": workflow_start.isoformat(),
        }

        try:
            # STEP 1: Load/Create Vulnerability Data
            print("[STEP 1/6] Loading vulnerability data...")
            print("-" * 80)

            if from_database:
                cve_data = await self.load_cve_from_database(cve_id)
                if not cve_data:
                    print("[!] Falling back to mock data")
                    cve_data = self.create_mock_cve_data(cve_id, vuln_type)
            else:
                cve_data = self.create_mock_cve_data(cve_id, vuln_type)

            print(f"✓ CVE ID: {cve_data['cve_id']}")
            print(f"✓ Type: {cve_data['vulnerability_type']}")
            print(f"✓ Severity: {cve_data['severity']} (CVSS: {cve_data['cvss_score']})")
            print(f"✓ Description: {cve_data['description'][:100]}...")

            results["vulnerability_data"] = cve_data

            # STEP 2: Generate Exploit (Template-Based, No LLM)
            print("\n[STEP 2/6] Generating exploit code (template-based)...")
            print("-" * 80)

            # Create mock analysis (normally from analyzer agent)
            analysis = {
                "vulnerability_type": cve_data["vulnerability_type"],
                "severity_assessment": cve_data["severity"],
                "exploit_strategy": f"Exploit {cve_data['vulnerability_type']} vulnerability",
                "attack_vectors": [cve_data["vulnerability_type"]],
                "confidence_score": 0.9,
            }

            # Generate exploit using templates (no LLM)
            exploit = await self._generate_exploit_template_based(
                cve_id,
                cve_data,
                analysis,
            )

            print(f"✓ Exploit Type: {exploit['type']}")
            print(f"✓ Language: {exploit['language']}")
            print(f"✓ Code Size: {len(exploit['code'])} bytes")
            print(f"✓ Dependencies: {', '.join(exploit.get('dependencies', [])) or 'None'}")

            results["analysis"] = analysis
            results["exploit"] = exploit

            # STEP 3: Create Environment
            print("\n[STEP 3/6] Creating isolated testing environment...")
            print("-" * 80)

            template = self.env_builder.get_template_for_type(vuln_type)
            if not template:
                raise Exception(f"No template found for type: {vuln_type}")

            env = await self.env_builder.create_environment(
                template=template,
                cve_id=cve_id,
                custom_config={
                    "workflow_id": results["workflow_id"],
                    "vulnerability_type": vuln_type,
                },
            )

            print(f"✓ Environment ID: {env.environment_id}")
            print(f"✓ Template: {template.name}")
            print(f"✓ Containers: {len(env.containers)}")
            print(f"✓ Networks: {len(env.networks)}")

            # STEP 4: Wait for Environment Ready
            print("\n[STEP 4/6] Waiting for environment to be ready...")
            print("-" * 80)

            is_ready = await self.env_builder.wait_until_ready(
                env.environment_id,
                timeout=120,
            )

            if not is_ready:
                raise Exception("Environment not ready within timeout")

            print("✓ Environment is ready and healthy")

            # Get connection info
            conn_info = self.env_builder.get_connection_info(env.environment_id)
            print(f"✓ Connection info retrieved for {len(conn_info)} container(s)")

            results["environment_id"] = env.environment_id
            results["connection_info"] = conn_info

            # STEP 5: Validate Exploit
            print("\n[STEP 5/6] Validating exploit in isolated environment...")
            print("-" * 80)

            validation_result = await self._validate_exploit(
                env,
                exploit,
                cve_id,
            )

            success = validation_result.get("success", False)
            print(f"{'✓' if success else '✗'} Validation: {'SUCCESS' if success else 'FAILED'}")
            print(f"✓ Exit Code: {validation_result.get('evidence', {}).get('exit_code', 'N/A')}")
            print(f"✓ Execution Time: {validation_result.get('execution_time', 'N/A')} seconds")

            if validation_result.get("success_indicators"):
                indicators = validation_result["success_indicators"]
                print(f"✓ Success Indicators: {len(indicators.get('keywords_found', []))} found")

            results["validation_result"] = validation_result

            # STEP 6: Generate Report
            print("\n[STEP 6/6] Generating comprehensive security report...")
            print("-" * 80)

            workflow_end = datetime.now(timezone.utc)
            results["end_time"] = workflow_end.isoformat()
            results["execution_time"] = (workflow_end - workflow_start).total_seconds()
            results["status"] = "completed"

            report_path = await self._generate_report(cve_id, results)

            print(f"✓ Report generated: {report_path}")
            print(f"✓ Report size: {Path(report_path).stat().st_size} bytes")

            results["report_path"] = str(report_path)

            # Cleanup environment
            print("\n[CLEANUP] Removing environment...")
            print("-" * 80)
            await self.env_builder.cleanup_environment(env.environment_id)
            print("✓ Environment cleaned up")

            # Final Summary
            print("\n" + "="*80)
            print("WORKFLOW COMPLETED SUCCESSFULLY")
            print("="*80)
            print(f"\n📊 Summary:")
            print(f"   CVE: {cve_id}")
            print(f"   Type: {cve_data['vulnerability_type']}")
            print(f"   Validation: {'✓ SUCCESS' if success else '✗ FAILED'}")
            print(f"   Execution Time: {results['execution_time']:.2f} seconds")
            print(f"   Report: {report_path}")
            print("\n" + "="*80 + "\n")

            return results

        except Exception as e:
            logger.exception("workflow_failed", cve_id=cve_id, error=str(e))
            print(f"\n❌ WORKFLOW FAILED: {e}\n")
            results["status"] = "failed"
            results["error"] = str(e)
            return results

    async def _generate_exploit_template_based(
        self,
        cve_id: str,
        cve_data: dict,
        analysis: dict,
    ) -> dict:
        """Generate exploit using templates (no LLM)."""
        vuln_type = cve_data.get("vulnerability_type", "").lower()
        target_url = "http://localhost:8080"

        # Use generator's template methods directly
        if "sqli" in vuln_type or "sql injection" in vuln_type:
            return self.generator._generate_sqli_exploit(cve_id, analysis, target_url)
        elif "xss" in vuln_type or "cross-site scripting" in vuln_type:
            return self.generator._generate_xss_exploit(cve_id, analysis, target_url)
        elif "rce" in vuln_type or "remote code execution" in vuln_type:
            return self.generator._generate_rce_exploit(cve_id, analysis, target_url)
        elif "directory traversal" in vuln_type or "path traversal" in vuln_type:
            return self.generator._generate_directory_traversal_exploit(cve_id, analysis, target_url)
        elif "ssrf" in vuln_type or "server-side request forgery" in vuln_type:
            return self.generator._generate_ssrf_exploit(cve_id, analysis, target_url)
        elif "deserialization" in vuln_type:
            return self.generator._generate_deserialization_exploit(cve_id, analysis, target_url)
        else:
            # Default to RCE for unknown types
            return self.generator._generate_rce_exploit(cve_id, analysis, target_url)

    async def _validate_exploit(self, env, exploit: dict, cve_id: str) -> dict:
        """Validate exploit in environment."""
        import time

        start_time = time.time()

        try:
            # Get first container
            container_name = list(env.containers.keys())[0]
            container = env.containers[container_name]

            # Use validator's execution method
            result = await self.validator._execute_exploit(
                container,
                exploit,
                cve_id,
            )

            result["execution_time"] = time.time() - start_time

            return result

        except Exception as e:
            logger.error("validation_failed", error=str(e))
            return {
                "success": False,
                "error": str(e),
                "execution_time": time.time() - start_time,
            }

    async def _generate_report(self, cve_id: str, workflow_data: dict) -> str:
        """Generate report using reporter."""
        report_content = self.reporter._generate_markdown_report(cve_id, workflow_data)

        # Save report
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"{cve_id}_{timestamp}.md"
        report_path = self.reporter.reports_dir / filename

        with open(report_path, 'w') as f:
            f.write(report_content)

        return str(report_path)


async def interactive_mode():
    """Run in interactive mode."""
    print("\n" + "="*80)
    print("INTERACTIVE MODE - POC GENERATOR (NO LLM REQUIRED)")
    print("="*80 + "\n")

    print("Available vulnerability types:")
    print("  1. sqli                - SQL Injection")
    print("  2. xss                 - Cross-Site Scripting")
    print("  3. rce                 - Remote Code Execution")
    print("  4. postgresql          - PostgreSQL SQL Injection")
    print("  5. redis               - Redis Unauthorized Access")
    print("  6. directory_traversal - Directory/Path Traversal")
    print("  7. ssrf                - Server-Side Request Forgery")
    print("  8. deserialization     - Unsafe Deserialization")

    print("\nExamples:")
    print("  CVE ID: CVE-2024-TEST-001")
    print("  Type: sqli")

    cve_id = input("\nEnter CVE ID: ").strip()
    if not cve_id:
        cve_id = "CVE-2024-TEST-001"

    vuln_type = input("Enter vulnerability type: ").strip().lower()
    if not vuln_type:
        vuln_type = "sqli"

    from_db = input("Load from database? (y/n): ").strip().lower() == "y"

    runner = SimpleWorkflowRunner()

    try:
        await runner.initialize()
        results = await runner.run_workflow(cve_id, vuln_type, from_db)

        if results.get("status") == "completed":
            print(f"\n✅ Workflow completed successfully!")
            print(f"📄 Report available at: {results['report_path']}")
        else:
            print(f"\n❌ Workflow failed: {results.get('error')}")

    finally:
        await runner.cleanup()


async def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Simple PoC Generator Workflow Runner (No LLM Required)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate SQLi exploit
  python simple_workflow_runner.py --cve CVE-2024-TEST-001 --type sqli

  # Generate XSS exploit
  python simple_workflow_runner.py --cve CVE-2024-TEST-002 --type xss

  # Generate RCE exploit
  python simple_workflow_runner.py --cve CVE-2024-TEST-003 --type rce

  # Load from database
  python simple_workflow_runner.py --cve CVE-2016-0751 --type sqli --from-db

  # Interactive mode
  python simple_workflow_runner.py --interactive

Supported Types:
  sqli                - SQL Injection
  xss                 - Cross-Site Scripting
  rce                 - Remote Code Execution
  postgresql          - PostgreSQL SQL Injection
  redis               - Redis Unauthorized Access
  directory_traversal - Directory/Path Traversal
  ssrf                - Server-Side Request Forgery
  deserialization     - Unsafe Deserialization
        """,
    )

    parser.add_argument(
        "--cve",
        type=str,
        help="CVE identifier (e.g., CVE-2024-TEST-001)",
    )

    parser.add_argument(
        "--type",
        type=str,
        choices=["sqli", "xss", "rce", "postgresql", "redis", "directory_traversal", "ssrf", "deserialization"],
        help="Vulnerability type",
    )

    parser.add_argument(
        "--from-db",
        action="store_true",
        help="Load CVE data from database instead of using mock data",
    )

    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Run in interactive mode",
    )

    args = parser.parse_args()

    # Interactive mode
    if args.interactive:
        await interactive_mode()
        return 0

    # Validate arguments
    if not args.cve or not args.type:
        parser.print_help()
        print("\n❌ Error: --cve and --type are required (or use --interactive)")
        return 1

    # Run workflow
    runner = SimpleWorkflowRunner()

    try:
        await runner.initialize()

        results = await runner.run_workflow(
            cve_id=args.cve,
            vuln_type=args.type,
            from_database=args.from_db,
        )

        if results.get("status") == "completed":
            print(f"\n✅ Workflow completed successfully!")
            print(f"📄 Report available at: {results['report_path']}")
            return 0
        else:
            print(f"\n❌ Workflow failed: {results.get('error')}")
            return 1

    except KeyboardInterrupt:
        print("\n\n⚠️  Workflow interrupted by user")
        return 130
    except Exception as e:
        logger.exception("fatal_error", error=str(e))
        print(f"\n❌ Fatal error: {e}")
        return 1
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print("\n\n⚠️  Interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        logger.exception("main_fatal_error")
        sys.exit(1)
