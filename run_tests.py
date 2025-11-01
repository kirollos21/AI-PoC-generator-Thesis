#!/usr/bin/env python3
"""
AI Agentic PoC Generator - Automated Testing Script
====================================================

This script performs comprehensive automated testing of all components
and generates a detailed report in test_report.txt

Usage:
    python run_tests.py
    # or
    poetry run python run_tests.py

Requirements:
    - Poetry dependencies installed
    - Docker running (optional - some tests will skip if not available)
    - PostgreSQL and Redis containers (optional - will skip if not available)
"""

import asyncio
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple


class TestReport:
    """Generates formatted test reports"""

    def __init__(self):
        self.results: List[Dict[str, Any]] = []
        self.start_time = time.time()

    def add_result(
        self, category: str, test_name: str, status: str, message: str = "", duration: float = 0
    ):
        """Add a test result"""
        self.results.append(
            {
                "category": category,
                "test_name": test_name,
                "status": status,
                "message": message,
                "duration": duration,
            }
        )

    def generate_report(self, filepath: str = "test_report.txt"):
        """Generate detailed text report"""
        total_duration = time.time() - self.start_time

        # Count results
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        failed = sum(1 for r in self.results if r["status"] == "FAIL")
        skipped = sum(1 for r in self.results if r["status"] == "SKIP")
        total = len(self.results)

        # Group by category
        categories: Dict[str, List[Dict[str, Any]]] = {}
        for result in self.results:
            cat = result["category"]
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(result)

        # Generate report
        lines = []
        lines.append("=" * 80)
        lines.append("AI AGENTIC POC GENERATOR - AUTOMATED TEST REPORT")
        lines.append("=" * 80)
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Total Duration: {total_duration:.2f}s")
        lines.append("")
        lines.append("=" * 80)
        lines.append("SUMMARY")
        lines.append("=" * 80)
        lines.append(f"Total Tests:   {total}")
        lines.append(f"✅ Passed:     {passed} ({passed/total*100 if total > 0 else 0:.1f}%)")
        lines.append(f"❌ Failed:     {failed} ({failed/total*100 if total > 0 else 0:.1f}%)")
        lines.append(f"⏭️  Skipped:    {skipped} ({skipped/total*100 if total > 0 else 0:.1f}%)")
        lines.append("")

        # Detailed results by category
        for category, tests in categories.items():
            cat_passed = sum(1 for t in tests if t["status"] == "PASS")
            cat_failed = sum(1 for t in tests if t["status"] == "FAIL")
            cat_skipped = sum(1 for t in tests if t["status"] == "SKIP")

            lines.append("=" * 80)
            lines.append(f"{category.upper()}")
            lines.append("=" * 80)
            lines.append(
                f"Passed: {cat_passed}, Failed: {cat_failed}, Skipped: {cat_skipped}"
            )
            lines.append("-" * 80)

            for test in tests:
                status_symbol = {
                    "PASS": "✅",
                    "FAIL": "❌",
                    "SKIP": "⏭️ ",
                }[test["status"]]

                lines.append(
                    f"{status_symbol} {test['test_name']:<50} [{test['duration']:.3f}s]"
                )
                if test["message"]:
                    # Indent message
                    for line in test["message"].split("\n"):
                        lines.append(f"   {line}")
                lines.append("")

        # Recommendations
        lines.append("=" * 80)
        lines.append("RECOMMENDATIONS")
        lines.append("=" * 80)

        if failed > 0:
            lines.append("⚠️  Some tests failed. Review the failures above and:")
            lines.append("   1. Ensure Docker is running: docker ps")
            lines.append("   2. Ensure services are up: docker-compose up -d")
            lines.append("   3. Check .env configuration")
            lines.append("   4. Review error messages for specific issues")
        elif skipped > 0 and passed > 0:
            lines.append("✅ All enabled tests passed!")
            lines.append(
                "ℹ️  Some tests were skipped (usually due to missing API keys or Docker)."
            )
            lines.append("   This is normal - see TESTING_GUIDE.md for details.")
        elif passed == total:
            lines.append("🎉 Perfect! All tests passed!")
            lines.append("   Your AI Agentic PoC Generator is fully operational.")
        else:
            lines.append("ℹ️  All tests were skipped. This usually means:")
            lines.append("   1. Docker is not running")
            lines.append("   2. Dependencies not fully installed")
            lines.append("   3. .env file not configured")

        lines.append("")
        lines.append("For more information, see:")
        lines.append("  - SETUP_GUIDE.md - Complete setup instructions")
        lines.append("  - TESTING_GUIDE.md - Comprehensive testing guide")
        lines.append("  - COMPREHENSIVE_DOCUMENTATION.md - Full technical documentation")
        lines.append("")
        lines.append("=" * 80)

        # Write to file
        report_text = "\n".join(lines)
        Path(filepath).write_text(report_text)

        # Also print to console
        print(report_text)

        return filepath


class AutomatedTester:
    """Runs automated tests on all components"""

    def __init__(self):
        self.report = TestReport()

    async def run_all_tests(self):
        """Run all test categories"""
        print("🚀 Starting Automated Testing...")
        print("=" * 80)

        # Test categories
        await self.test_imports()
        await self.test_configuration()
        await self.test_docker()
        await self.test_database()
        await self.test_redis()
        await self.test_templates()
        await self.test_utilities()

        # Generate report
        report_file = self.report.generate_report()
        print(f"\n📄 Full report saved to: {report_file}")

    async def test_imports(self):
        """Test that all core modules can be imported"""
        category = "Module Imports"
        print(f"\n{category}...")

        imports_to_test = [
            ("Configuration", "from src.config.settings import get_settings"),
            ("Database Models", "from src.data_ingestion.knowledge_module.models import Vulnerability"),
            ("Repository", "from src.data_ingestion.knowledge_module.repository import VulnerabilityRepository"),
            ("Message Broker", "from src.communication.message_broker import MessageBroker"),
            ("Protocol", "from src.communication.protocol import Message, MessageType"),
            ("NVD Scraper", "from src.data_ingestion.scrapers.nvd_scraper import NVDScraper"),
            ("GitHub Scraper", "from src.data_ingestion.scrapers.github_scraper import GitHubScraper"),
            ("Orchestrator", "from src.orchestration.orchestrator import Orchestrator"),
            ("Scraper Agent", "from src.agents.scraper_agent import ScraperAgent"),
            ("Analyzer Agent", "from src.agents.analyzer_agent import AnalyzerAgent"),
            ("Generator Agent", "from src.agents.generator_agent import GeneratorAgent"),
            ("Validator Agent", "from src.agents.validator_agent import ValidatorAgent"),
            ("Reporting Agent", "from src.agents.reporting_agent import ReportingAgent"),
            ("Environment Builder", "from src.agents.environment_builder.builder import EnvironmentBuilder"),
            ("Environment Cache", "from src.agents.environment_builder.cache import EnvironmentCache"),
            ("SQLi Template", "from src.agents.environment_builder.templates.sqli_template import SQLiTemplate"),
            ("Prometheus Metrics", "from src.monitoring.prometheus_metrics import PrometheusMetrics"),
        ]

        for test_name, import_statement in imports_to_test:
            start = time.time()
            try:
                exec(import_statement)
                duration = time.time() - start
                self.report.add_result(
                    category, f"Import {test_name}", "PASS", "", duration
                )
                print(f"  ✅ {test_name}")
            except Exception as e:
                duration = time.time() - start
                self.report.add_result(
                    category,
                    f"Import {test_name}",
                    "FAIL",
                    f"Error: {str(e)}\n{traceback.format_exc()}",
                    duration,
                )
                print(f"  ❌ {test_name}: {e}")

    async def test_configuration(self):
        """Test configuration loading"""
        category = "Configuration"
        print(f"\n{category}...")

        # Test 1: Load settings
        start = time.time()
        try:
            from src.config.settings import get_settings

            settings = get_settings()
            duration = time.time() - start

            # Verify key settings
            assert settings.database.host, "Database host not configured"
            assert settings.redis.host, "Redis host not configured"

            msg = f"Database: {settings.database.host}:{settings.database.port}\n"
            msg += f"Redis: {settings.redis.host}:{settings.redis.port}"

            self.report.add_result(category, "Load Settings", "PASS", msg, duration)
            print(f"  ✅ Load Settings")
        except Exception as e:
            duration = time.time() - start
            self.report.add_result(
                category,
                "Load Settings",
                "FAIL",
                f"Error: {str(e)}\n{traceback.format_exc()}",
                duration,
            )
            print(f"  ❌ Load Settings: {e}")

        # Test 2: Validate .env file exists
        start = time.time()
        try:
            env_file = Path(".env")
            if env_file.exists():
                duration = time.time() - start
                self.report.add_result(
                    category, "Check .env File", "PASS", ".env file found", duration
                )
                print(f"  ✅ Check .env File")
            else:
                duration = time.time() - start
                self.report.add_result(
                    category,
                    "Check .env File",
                    "SKIP",
                    ".env file not found - using defaults",
                    duration,
                )
                print(f"  ⏭️  Check .env File (not found)")
        except Exception as e:
            duration = time.time() - start
            self.report.add_result(
                category,
                "Check .env File",
                "FAIL",
                f"Error: {str(e)}",
                duration,
            )
            print(f"  ❌ Check .env File: {e}")

    async def test_docker(self):
        """Test Docker connectivity"""
        category = "Docker"
        print(f"\n{category}...")

        start = time.time()
        try:
            import docker

            client = docker.from_env()
            version = client.version()
            duration = time.time() - start

            msg = f"Docker Version: {version.get('Version', 'unknown')}\n"
            msg += f"API Version: {version.get('ApiVersion', 'unknown')}"

            self.report.add_result(
                category, "Docker Connection", "PASS", msg, duration
            )
            print(f"  ✅ Docker Connection")

            # Test list containers
            start = time.time()
            containers = client.containers.list()
            duration = time.time() - start
            msg = f"Running containers: {len(containers)}"
            self.report.add_result(
                category, "List Containers", "PASS", msg, duration
            )
            print(f"  ✅ List Containers ({len(containers)} found)")

        except Exception as e:
            duration = time.time() - start
            self.report.add_result(
                category,
                "Docker Connection",
                "FAIL",
                f"Error: {str(e)}\nIs Docker running? Try: docker ps",
                duration,
            )
            print(f"  ❌ Docker Connection: {e}")

    async def test_database(self):
        """Test database connectivity"""
        category = "Database"
        print(f"\n{category}...")

        start = time.time()
        try:
            from sqlalchemy import create_engine, text
            from src.config.settings import get_settings

            settings = get_settings()
            engine = create_engine(settings.database.url)

            with engine.connect() as conn:
                result = conn.execute(text("SELECT version();"))
                version = result.fetchone()[0]
                duration = time.time() - start

                msg = f"PostgreSQL Version: {version[:50]}..."
                self.report.add_result(
                    category, "Database Connection", "PASS", msg, duration
                )
                print(f"  ✅ Database Connection")

            # Test pgvector extension
            start = time.time()
            with engine.connect() as conn:
                result = conn.execute(
                    text("SELECT * FROM pg_extension WHERE extname = 'vector';")
                )
                has_pgvector = result.fetchone() is not None
                duration = time.time() - start

                if has_pgvector:
                    self.report.add_result(
                        category, "pgvector Extension", "PASS", "pgvector is installed", duration
                    )
                    print(f"  ✅ pgvector Extension")
                else:
                    self.report.add_result(
                        category,
                        "pgvector Extension",
                        "SKIP",
                        "pgvector not installed - run: docker-compose up -d",
                        duration,
                    )
                    print(f"  ⏭️  pgvector Extension (not installed)")

        except Exception as e:
            duration = time.time() - start
            msg = f"Error: {str(e)}\n"
            msg += "Is PostgreSQL running? Try: docker-compose up -d"
            self.report.add_result(
                category, "Database Connection", "FAIL", msg, duration
            )
            print(f"  ❌ Database Connection: {e}")

    async def test_redis(self):
        """Test Redis connectivity"""
        category = "Redis"
        print(f"\n{category}...")

        start = time.time()
        try:
            from redis.asyncio import Redis
            from src.config.settings import get_settings

            settings = get_settings()
            redis = Redis.from_url(settings.redis.url)

            # Test ping
            await redis.ping()
            duration = time.time() - start

            self.report.add_result(
                category, "Redis Connection", "PASS", "Redis PING successful", duration
            )
            print(f"  ✅ Redis Connection")

            # Test set/get
            start = time.time()
            test_key = "test:automated_test"
            test_value = "test_value_123"

            await redis.set(test_key, test_value, ex=60)
            retrieved = await redis.get(test_key)
            await redis.delete(test_key)
            duration = time.time() - start

            if retrieved.decode() == test_value:
                self.report.add_result(
                    category, "Redis Set/Get", "PASS", "Set and Get operations work", duration
                )
                print(f"  ✅ Redis Set/Get")
            else:
                self.report.add_result(
                    category,
                    "Redis Set/Get",
                    "FAIL",
                    f"Retrieved value doesn't match: {retrieved}",
                    duration,
                )
                print(f"  ❌ Redis Set/Get")

            await redis.close()

        except Exception as e:
            duration = time.time() - start
            msg = f"Error: {str(e)}\n"
            msg += "Is Redis running? Try: docker-compose up -d"
            self.report.add_result(category, "Redis Connection", "FAIL", msg, duration)
            print(f"  ❌ Redis Connection: {e}")

    async def test_templates(self):
        """Test exploit templates"""
        category = "Exploit Templates"
        print(f"\n{category}...")

        templates = [
            ("SQLi Template", "from src.agents.environment_builder.templates.sqli_template import SQLiTemplate", "SQLiTemplate"),
            ("XSS Template", "from src.agents.environment_builder.templates.xss_template import XSSTemplate", "XSSTemplate"),
            ("RCE Template", "from src.agents.environment_builder.templates.rce_template import RCETemplate", "RCETemplate"),
        ]

        for test_name, import_stmt, class_name in templates:
            start = time.time()
            try:
                # Import the template
                exec(import_stmt)
                template_class = eval(class_name)
                template = template_class()

                duration = time.time() - start

                msg = f"Template Name: {template.name}\n"
                msg += f"Containers: {len(template.containers)}\n"
                msg += f"Ports: {template.ports}"

                self.report.add_result(
                    category, f"Load {test_name}", "PASS", msg, duration
                )
                print(f"  ✅ Load {test_name}")

            except Exception as e:
                duration = time.time() - start
                self.report.add_result(
                    category,
                    f"Load {test_name}",
                    "FAIL",
                    f"Error: {str(e)}\n{traceback.format_exc()}",
                    duration,
                )
                print(f"  ❌ Load {test_name}: {e}")

    async def test_utilities(self):
        """Test utility functions"""
        category = "Utilities"
        print(f"\n{category}...")

        # Test 1: Prometheus metrics
        start = time.time()
        try:
            from src.monitoring.prometheus_metrics import PrometheusMetrics

            metrics = PrometheusMetrics()

            # Record some test metrics
            metrics.record_request("GET", "/test", 200)
            metrics.record_workflow_transition("analyzing")
            metrics.record_cache_hit()

            duration = time.time() - start

            self.report.add_result(
                category, "Prometheus Metrics", "PASS", "Metrics recorded successfully", duration
            )
            print(f"  ✅ Prometheus Metrics")

        except Exception as e:
            duration = time.time() - start
            self.report.add_result(
                category,
                "Prometheus Metrics",
                "FAIL",
                f"Error: {str(e)}\n{traceback.format_exc()}",
                duration,
            )
            print(f"  ❌ Prometheus Metrics: {e}")

        # Test 2: Check Python version
        start = time.time()
        try:
            version = sys.version_info
            duration = time.time() - start

            if version.major == 3 and version.minor >= 11:
                msg = f"Python {version.major}.{version.minor}.{version.micro}"
                self.report.add_result(
                    category, "Python Version", "PASS", msg, duration
                )
                print(f"  ✅ Python Version ({msg})")
            else:
                msg = f"Python {version.major}.{version.minor}.{version.micro} - Requires 3.11+"
                self.report.add_result(
                    category, "Python Version", "FAIL", msg, duration
                )
                print(f"  ❌ Python Version ({msg})")

        except Exception as e:
            duration = time.time() - start
            self.report.add_result(
                category, "Python Version", "FAIL", f"Error: {str(e)}", duration
            )
            print(f"  ❌ Python Version: {e}")


async def main():
    """Main entry point"""
    print("\n" + "=" * 80)
    print("AI AGENTIC POC GENERATOR - AUTOMATED TEST SUITE")
    print("=" * 80)
    print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 80)

    tester = AutomatedTester()
    await tester.run_all_tests()

    print("\n" + "=" * 80)
    print("Testing Complete!")
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(main())
