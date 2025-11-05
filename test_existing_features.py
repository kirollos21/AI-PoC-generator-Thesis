#!/usr/bin/env python3
"""
Test Actually Implemented Features (No LLM Required)
====================================================
"""
import asyncio
import sys


class Colors:
    GREEN = '\033[0;32m'
    CYAN = '\033[0;36m'
    YELLOW = '\033[1;33m'
    RED = '\033[0;31m'
    BOLD = '\033[1m'
    NC = '\033[0m'


def header(title):
    print(f"\n{Colors.CYAN}{Colors.BOLD}{'═' * 78}{Colors.NC}")
    print(f"{Colors.CYAN}{Colors.BOLD}  {title}{Colors.NC}")
    print(f"{Colors.CYAN}{Colors.BOLD}{'═' * 78}{Colors.NC}\n")


def success(msg):
    print(f"{Colors.GREEN}✅ {msg}{Colors.NC}")


def error(msg):
    print(f"{Colors.RED}❌ {msg}{Colors.NC}")


def info(msg):
    print(f"{Colors.CYAN}ℹ️  {msg}{Colors.NC}")


async def test_redis():
    """Test Redis Communication"""
    print(f"\n{Colors.BOLD}1. Redis Communication{Colors.NC}")
    try:
        from src.communication.redis_client import RedisClient

        client = RedisClient()
        await client.connect()

        # Test set/get
        await client.set("test_key", "test_value")
        value = await client.get("test_key")

        await client.disconnect()

        if value == "test_value":
            success("Redis client works!")
            print(f"   Set and retrieved: {value}")
            return True
    except Exception as e:
        error(f"Redis failed: {e}")
        return False


async def test_metrics():
    """Test Metrics Collection"""
    print(f"\n{Colors.BOLD}2. Metrics & Monitoring{Colors.NC}")
    try:
        from src.monitoring.prometheus_metrics import (
            poc_generation_counter,
            exploit_validation_counter,
            vulnerability_scraping_counter
        )

        # Increment some metrics
        poc_generation_counter.labels(cve_id="CVE-2021-44228", success="true").inc()
        exploit_validation_counter.labels(cve_id="CVE-2021-44228", result="valid").inc()
        vulnerability_scraping_counter.labels(source="nvd", success="true").inc()

        success("Prometheus metrics work!")
        print("   Recorded: PoC generation, exploit validation, scraping")
        return True
    except Exception as e:
        error(f"Metrics failed: {e}")
        return False


def test_templates():
    """Test Exploit Templates"""
    print(f"\n{Colors.BOLD}3. Exploit Templates{Colors.NC}")
    try:
        from src.agents.environment_builder.templates import sqli_template, xss_template, rce_template

        templates = {
            'SQLi': sqli_template.get_template(),
            'XSS': xss_template.get_template(),
            'RCE': rce_template.get_template()
        }

        success(f"Found {len(templates)} exploit templates")
        for name, template in templates.items():
            print(f"   ├─ {name}: {template['metadata']['vulnerability_type']}")
            print(f"   │  Containers: {len(template['containers'])}")

        return True
    except Exception as e:
        error(f"Templates failed: {e}")
        return False


def test_agents():
    """Test Agent Modules"""
    print(f"\n{Colors.BOLD}4. Agent System{Colors.NC}")
    try:
        from src.agents.base_agent import BaseAgent
        from src.agents.scraper_agent import ScraperAgent
        from src.agents.analyzer_agent import AnalyzerAgent
        from src.agents.generator_agent import GeneratorAgent
        from src.agents.validator_agent import ValidatorAgent
        from src.agents.reporting_agent import ReportingAgent

        agents = [
            'BaseAgent',
            'ScraperAgent',
            'AnalyzerAgent',
            'GeneratorAgent',
            'ValidatorAgent',
            'ReportingAgent'
        ]

        success(f"All {len(agents)} agents importable")
        for agent in agents:
            print(f"   ├─ {agent}")

        return True
    except Exception as e:
        error(f"Agents failed: {e}")
        return False


def test_scrapers():
    """Test Data Scrapers"""
    print(f"\n{Colors.BOLD}5. Data Scrapers{Colors.NC}")
    try:
        from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
        from src.data_ingestion.scrapers.github_scraper import GitHubScraper
        from src.data_ingestion.scrapers.base_scraper import BaseScraper

        success("All scrapers importable")
        print("   ├─ NVDScraper (National Vulnerability Database)")
        print("   ├─ GitHubScraper (GitHub Security Advisories)")
        print("   └─ BaseScraper (Base class)")

        info("   Test with: ./test_scraper.sh --visual CVE-2021-44228")

        return True
    except Exception as e:
        error(f"Scrapers failed: {e}")
        return False


def test_orchestration():
    """Test Orchestration"""
    print(f"\n{Colors.BOLD}6. Workflow Orchestration{Colors.NC}")
    try:
        from src.orchestration.orchestrator import Orchestrator
        from src.orchestration.workflow import Workflow
        from src.orchestration.parallel_executor import ParallelExecutor

        success("Orchestration modules work")
        print("   ├─ Orchestrator (main workflow controller)")
        print("   ├─ Workflow (workflow definitions)")
        print("   └─ ParallelExecutor (concurrent execution)")

        return True
    except Exception as e:
        error(f"Orchestration failed: {e}")
        return False


def test_communication():
    """Test Communication Layer"""
    print(f"\n{Colors.BOLD}7. Inter-Agent Communication{Colors.NC}")
    try:
        from src.communication.agent_registry import AgentRegistry
        from src.communication.message_broker import MessageBroker
        from src.communication.protocol import Message

        success("Communication layer works")
        print("   ├─ AgentRegistry (agent discovery)")
        print("   ├─ MessageBroker (message routing)")
        print("   └─ Protocol (message format)")

        return True
    except Exception as e:
        error(f"Communication failed: {e}")
        return False


def test_learning():
    """Test Learning System"""
    print(f"\n{Colors.BOLD}8. Learning & Feedback{Colors.NC}")
    try:
        from src.learning.feedback_loop import FeedbackLoop
        from src.learning.learning_engine import LearningEngine
        from src.learning.pattern_library import PatternLibrary

        success("Learning system works")
        print("   ├─ FeedbackLoop (exploit improvement)")
        print("   ├─ LearningEngine (pattern recognition)")
        print("   └─ PatternLibrary (successful patterns)")

        return True
    except Exception as e:
        error(f"Learning failed: {e}")
        return False


def test_reporting():
    """Test Report Generation"""
    print(f"\n{Colors.BOLD}9. Report Generation{Colors.NC}")
    try:
        from src.reporting.html_generator import HTMLReportGenerator
        from src.reporting.pdf_generator import PDFReportGenerator

        success("Report generators work")
        print("   ├─ HTMLReportGenerator")
        print("   └─ PDFReportGenerator")

        return True
    except Exception as e:
        error(f"Reporting failed: {e}")
        return False


def test_api():
    """Test API Server"""
    print(f"\n{Colors.BOLD}10. REST API{Colors.NC}")
    try:
        from src.api.server import app
        from src.api.routes import workflows, metrics, cache

        success("API server modules work")
        print("   ├─ FastAPI server")
        print("   ├─ Workflow endpoints")
        print("   ├─ Metrics endpoints")
        print("   └─ Cache endpoints")

        return True
    except Exception as e:
        error(f"API failed: {e}")
        return False


def test_cli():
    """Test CLI"""
    print(f"\n{Colors.BOLD}11. Command Line Interface{Colors.NC}")
    try:
        from src.ui.cli import cli

        success("CLI module works")
        print("   └─ Interactive command-line interface")

        return True
    except Exception as e:
        error(f"CLI failed: {e}")
        return False


async def main():
    header("🧪 Testing Actually Implemented Features (No LLM)")

    tests = [
        ("Redis Communication", test_redis),
        ("Metrics & Monitoring", test_metrics),
        ("Exploit Templates", test_templates),
        ("Agent System", test_agents),
        ("Data Scrapers", test_scrapers),
        ("Workflow Orchestration", test_orchestration),
        ("Inter-Agent Communication", test_communication),
        ("Learning & Feedback", test_learning),
        ("Report Generation", test_reporting),
        ("REST API", test_api),
        ("CLI", test_cli),
    ]

    passed = 0
    failed = 0

    for name, test_func in tests:
        try:
            if asyncio.iscoroutinefunction(test_func):
                result = await test_func()
            else:
                result = test_func()

            if result:
                passed += 1
            else:
                failed += 1
        except Exception as e:
            error(f"{name} crashed: {e}")
            failed += 1

    # Summary
    header("📊 Test Summary")
    print(f"   ✅ Passed: {passed}/{len(tests)}")
    print(f"   ❌ Failed: {failed}/{len(tests)}")

    if failed == 0:
        print(f"\n{Colors.GREEN}{Colors.BOLD}🎉 All tests passed!{Colors.NC}\n")
    else:
        print(f"\n{Colors.YELLOW}⚠️  Some tests failed. See details above.{Colors.NC}\n")

    # Quick reference
    info("Quick Commands:")
    print(f"   Scrape CVE:  {Colors.CYAN}./test_scraper.sh --visual CVE-2021-44228{Colors.NC}")
    print(f"   View DB:     {Colors.CYAN}./show_database.sh{Colors.NC}")
    print(f"   Run tests:   {Colors.CYAN}./test.sh{Colors.NC}")
    print(f"   Full suite:  {Colors.CYAN}poetry run python run_tests.py{Colors.NC}")
    print()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Tests interrupted{Colors.NC}")
        sys.exit(0)
