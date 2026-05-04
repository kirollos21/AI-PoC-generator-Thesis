#!/usr/bin/env python3
"""
Autonomous CVE-to-Report Pipeline

This script provides a fully autonomous pipeline that takes a CVE ID as input
and automatically generates a complete security report including:
- CVE data scraping
- Vulnerability analysis (with VFFinder if source code available)
- Exploit generation (with LLM-powered agents)
- Exploit validation (in isolated Docker environment)
- Comprehensive security report

The pipeline runs end-to-end without manual intervention.
"""

import asyncio
import argparse
import logging
import os
import sys
import time
from pathlib import Path
from datetime import datetime, timezone

import structlog

from src.orchestration.orchestrator import Orchestrator
from src.agents.scraper_agent import ScraperAgent
from src.agents.analyzer_agent import AnalyzerAgent
from src.agents.generator_agent import GeneratorAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.reporting_agent import ReportingAgent
from src.agents.environment.agent import EnvironmentAgent
from src.config.settings import settings as app_settings
from src.agents.exploit_wrapper import ExploitWrapper
from src.communication.redis_client import RedisClient
from src.communication.message_broker import MessageBroker
from src.communication.agent_registry import AgentRegistry
from src.data_ingestion.knowledge_module.database import Database

logger = structlog.get_logger()


class AutonomousPipeline:
    """
    Autonomous CVE-to-Report Pipeline Orchestrator.

    Coordinates all agents to provide a fully autonomous workflow from CVE ID to final report.
    """

    def __init__(
        self,
        enable_feedback_loop: bool = True,
        llm_provider: str = "anthropic",
        skip_validation: bool = False,
        target_url: str = "http://localhost:8080",
        github_token: str = None,
    ):
        """
        Initialize autonomous pipeline.

        Args:
            enable_feedback_loop: Use iterative feedback loop for exploit refinement
            llm_provider: LLM provider ("anthropic" or "openai")
            skip_validation: Skip validation phase (useful for testing)
            target_url: Default target URL for exploits
            github_token: GitHub API token for scraping GitHub advisories
        """
        self.enable_feedback_loop = enable_feedback_loop
        self.llm_provider = llm_provider
        self.skip_validation = skip_validation
        self.target_url = target_url
        self.github_token = github_token
        self.current_workflow_id: str | None = None  # set once run() starts

        # Components
        self.redis_client = None
        self.message_broker = None
        self.agent_registry = None
        self.scraper = None
        self.analyzer = None
        self.generator = None
        self.orchestrator = None
        self.validator = None
        self.reporter = None
        self.database = None
        self.environment_agent = None

        self.logger = logger.bind(component="autonomous_pipeline")

    async def initialize(self):
        """Initialize all pipeline components."""
        self.logger.info(
            "initializing_autonomous_pipeline",
            feedback_loop=self.enable_feedback_loop,
            llm_provider=self.llm_provider,
        )

        try:
            # Initialize Redis
            self.redis_client = RedisClient()
            await self.redis_client.init_async()
            self.logger.info("redis_initialized")

            # Initialize message broker
            self.message_broker = MessageBroker(self.redis_client)
            await self.message_broker.initialize()
            self.logger.info("message_broker_initialized")

            # Initialize agent registry
            self.agent_registry = AgentRegistry(self.redis_client)
            self.logger.info("agent_registry_initialized")

            # Initialize database
            self.database = Database()
            await self.database.init_async_db()
            self.logger.info("database_initialized")

            # Initialize scraper agent (will create its own MessageBroker with unique consumer name)
            self.scraper = ScraperAgent(
                agent_id="scraper-autonomous",
                github_token=self.github_token,
                database=self.database,
                redis_client=self.redis_client,
                agent_registry=self.agent_registry,
            )
            await self.scraper.start()
            self.logger.info("scraper_initialized")

            # Initialize analyzer agent
            self.analyzer = AnalyzerAgent(
                agent_id="analyzer-autonomous",
                redis_client=self.redis_client,
                agent_registry=self.agent_registry,
            )
            await self.analyzer.start()
            self.logger.info("analyzer_initialized")

            # Initialize generator agent
            self.generator = GeneratorAgent(
                agent_id="generator-autonomous",
                redis_client=self.redis_client,
                agent_registry=self.agent_registry,
            )
            await self.generator.start()
            self.logger.info("generator_initialized")

            # Initialize orchestrator (will create its own MessageBroker with unique consumer name)
            self.orchestrator = Orchestrator(
                agent_id="orchestrator-autonomous",
                redis_client=self.redis_client,
                agent_registry=self.agent_registry,
                enable_feedback_loop=self.enable_feedback_loop,
                llm_provider=self.llm_provider,
            )
            await self.orchestrator.start()
            self.logger.info("orchestrator_initialized")

            # Initialize validator (if not skipped)
            if not self.skip_validation:
                self.validator = ValidatorAgent(
                    agent_id="validator-autonomous",
                    database=self.database,
                    redis_client=self.redis_client,
                    agent_registry=self.agent_registry,
                )
                await self.validator.start()
                self.logger.info("validator_initialized")

            # Initialize reporter
            self.reporter = ReportingAgent(
                agent_id="reporter-autonomous",
                database=self.database,
                redis_client=self.redis_client,
                agent_registry=self.agent_registry,
            )
            await self.reporter.start()
            self.logger.info("reporter_initialized")

            # Initialize environment agent (LLM-driven per-CVE provisioner)
            if app_settings.env_provisioning.enabled:
                self.environment_agent = EnvironmentAgent(
                    agent_id="environment-autonomous",
                    redis_client=self.redis_client,
                    agent_registry=self.agent_registry,
                )
                await self.environment_agent.start()
                self.logger.info("environment_agent_initialized")
            else:
                self.logger.info("environment_agent_disabled_by_settings")

            # Wait for all agents to complete initialization
            await asyncio.sleep(1)
            self.logger.info("agents_initialization_complete")

            self.logger.info("autonomous_pipeline_ready")

        except Exception as e:
            self.logger.error("initialization_failed", error=str(e))
            raise

    async def shutdown(self):
        """Shutdown all pipeline components."""
        self.logger.info("shutting_down_autonomous_pipeline")

        try:
            # Flush any pipeline traces so they are never lost (e.g. on timeout or early exit)
            from src.utils.pipeline_trace import flush_all
            trace_paths = flush_all()
            for p in trace_paths:
                self.logger.info("pipeline_trace_flushed_on_shutdown", path=str(p))
                print(f"\nPipeline trace written: {p}")

            # Tear down Docker containers for the current workflow.  The
            # orchestrator does this when its own state machine reaches a
            # terminal state, but on timeout or external cancellation the
            # poll loop exits before that happens, leaving containers running.
            # Re-running teardown on an already-cleaned workflow is a no-op.
            if self.current_workflow_id and self.orchestrator:
                try:
                    self.orchestrator._teardown_env(self.current_workflow_id)
                except Exception as _te:
                    self.logger.warning("shutdown_teardown_failed", error=str(_te))

            if self.orchestrator:
                await self.orchestrator.stop()

            if self.scraper:
                await self.scraper.stop()

            if self.analyzer:
                await self.analyzer.stop()

            if self.generator:
                await self.generator.stop()

            if self.validator:
                await self.validator.stop()

            if self.reporter:
                await self.reporter.stop()

            if self.environment_agent:
                await self.environment_agent.stop()

            if self.message_broker:
                await self.message_broker.stop()

            if self.database:
                await self.database.close_async()

            if self.redis_client:
                await self.redis_client.close_async()

            self.logger.info("autonomous_pipeline_shutdown_complete")

        except Exception as e:
            self.logger.error("shutdown_error", error=str(e))

    async def _wait_for_agents_ready(self, max_wait: int = 5) -> None:
        """
        Wait for all agents to reach READY status.

        Args:
            max_wait: Maximum time to wait in seconds
        """
        from src.communication.agent_registry import AgentStatus

        start_time = time.time()
        expected_agents = []

        if self.scraper:
            expected_agents.append(self.scraper.agent_id)
        if self.analyzer:
            expected_agents.append(self.analyzer.agent_id)
        if self.generator:
            expected_agents.append(self.generator.agent_id)
        if self.orchestrator:
            expected_agents.append(self.orchestrator.agent_id)
        if self.validator:
            expected_agents.append(self.validator.agent_id)
        if self.reporter:
            expected_agents.append(self.reporter.agent_id)

        self.logger.info(
            "waiting_for_agents_ready",
            expected_agents=expected_agents,
        )

        while (time.time() - start_time) < max_wait:
            all_ready = True

            for agent_id in expected_agents:
                agent_info = await self.agent_registry.get_agent(agent_id)
                if not agent_info or agent_info.status not in [AgentStatus.READY, AgentStatus.IDLE]:
                    all_ready = False
                    break

            if all_ready:
                self.logger.info(
                    "all_agents_ready",
                    elapsed=round(time.time() - start_time, 2),
                )
                return

            await asyncio.sleep(0.1)

        self.logger.warning(
            "agents_ready_timeout",
            elapsed=max_wait,
            expected_agents=expected_agents,
        )

    async def _check_validation_health(self) -> dict:
        """Check if validation system is healthy."""
        health = {
            "validator_available": False,
            "docker_available": False,
            "network_configured": False,
            "issues": [],
        }

        # Check validator agent exists
        if self.validator:
            health["validator_available"] = True

            # Check Docker
            try:
                if self.validator.docker_client:
                    self.validator.docker_client.ping()
                    health["docker_available"] = True
            except Exception as e:
                health["issues"].append(f"Docker not accessible: {e}")
        else:
            health["issues"].append("ValidatorAgent not initialized")

        # Check network configuration
        from src.config.settings import settings
        if settings.validation.network_mode in ["bridge", "host"]:
            health["network_configured"] = True
        else:
            health["issues"].append(
                f"Network mode '{settings.validation.network_mode}' may prevent exploitation"
            )

        return health

    async def run(self, cve_id: str, timeout: int = 600, gui_run_id: str = None) -> dict:
        """
        Run the autonomous pipeline for a CVE.

        Args:
            cve_id: CVE identifier (e.g., CVE-2024-12345)
            timeout: Maximum time to wait for completion (seconds)

        Returns:
            dict: Pipeline results including workflow status and report path
        """
        self.logger.info(
            "starting_autonomous_pipeline",
            cve_id=cve_id,
            timeout=timeout,
        )

        start_time = datetime.now(timezone.utc)

        # Check validation health before starting
        if not self.skip_validation:
            health = await self._check_validation_health()

            self.logger.info("validation_health_check", **health)

            if not health["validator_available"] or not health["docker_available"]:
                self.logger.error("validation_system_unhealthy", issues=health["issues"])
                print("\n❌ VALIDATION SYSTEM HEALTH CHECK FAILED:")
                for issue in health["issues"]:
                    print(f"  - {issue}")
                print("\nRecommendations:")
                print("  1. Ensure Docker is running: docker ps")
                print("  2. Check ValidatorAgent logs")
                print("  3. Verify settings.validation configuration")
                print()

                # If mandatory validation, fail early
                from src.config.settings import settings
                if settings.validation.mandatory_validation:
                    issues_str = "; ".join(health["issues"])
                    raise RuntimeError(
                        f"Validation system unavailable ({issues_str}). "
                        "Ensure Docker is running, or set skip_validation=True."
                    )

        try:
            # Start workflow
            from src.communication.protocol import create_request, ActionType, Priority

            metadata: dict = {
                "target_url": self.target_url,
                "autonomous": True,
                "start_time": start_time.isoformat(),
            }
            if gui_run_id:
                metadata["gui_run_id"] = gui_run_id

            start_request = create_request(
                sender="autonomous_pipeline",
                recipient=self.orchestrator.agent_id,
                action=ActionType.START_WORKFLOW,
                payload={
                    "cve_id": cve_id,
                    "metadata": metadata,
                },
                priority=Priority.HIGH,
            )

            response = await self.orchestrator.handle_message(start_request)

            if response.error:
                raise Exception(f"Workflow start failed: {response.error}")

            workflow_id = response.payload.get("workflow_id")
            self.current_workflow_id = workflow_id  # exposed for run_manager

            self.logger.info(
                "workflow_started",
                workflow_id=workflow_id,
                cve_id=cve_id,
            )

            # Monitor workflow progress
            elapsed = 0
            check_interval = 5  # seconds

            while elapsed < timeout:
                await asyncio.sleep(check_interval)
                elapsed += check_interval

                # Get workflow status
                status = await self.orchestrator.get_workflow_status(workflow_id)

                if not status:
                    raise Exception(f"Workflow {workflow_id} not found")

                state = status.get("current_state")
                progress = status.get("progress", 0)

                self.logger.info(
                    "workflow_progress",
                    workflow_id=workflow_id,
                    state=state,
                    progress=f"{progress}%",
                    elapsed=elapsed,
                )

                # Check if completed
                if state == "completed":
                    end_time = datetime.now(timezone.utc)
                    total_time = (end_time - start_time).total_seconds()

                    self.logger.info(
                        "workflow_completed",
                        workflow_id=workflow_id,
                        total_time=total_time,
                    )

                    return {
                        "success": True,
                        "workflow_id": workflow_id,
                        "cve_id": cve_id,
                        "state": state,
                        "total_time": total_time,
                        "status": status,
                    }

                # Check if failed
                elif state == "failed" or state == "cancelled":
                    raise Exception(f"Workflow {state}: {status.get('error', 'Unknown error')}")

            # Timeout reached
            raise TimeoutError(f"Workflow did not complete within {timeout} seconds")

        except Exception as e:
            self.logger.error(
                "pipeline_failed",
                cve_id=cve_id,
                error=str(e),
            )
            return {
                "success": False,
                "cve_id": cve_id,
                "error": str(e),
            }


async def main():
    """Main entry point for autonomous pipeline."""
    parser = argparse.ArgumentParser(
        description="Autonomous CVE-to-Report Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with all features enabled
  python autonomous_pipeline.py CVE-2024-12345

  # Skip validation phase
  python autonomous_pipeline.py CVE-2024-12345 --skip-validation

  # Use OpenAI instead of Anthropic
  python autonomous_pipeline.py CVE-2024-12345 --llm-provider openai

  # Set custom target URL
  python autonomous_pipeline.py CVE-2024-12345 --target http://target.com:8080
        """,
    )

    parser.add_argument(
        "cve_id",
        help="CVE identifier (e.g., CVE-2024-12345)",
    )

    parser.add_argument(
        "--target",
        default="http://localhost:8080",
        help="Target URL for exploits (default: http://localhost:8080)",
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Maximum workflow timeout in seconds (default: 600)",
    )

    parser.add_argument(
        "--llm-provider",
        choices=["anthropic", "openai"],
        default="anthropic",
        help="LLM provider to use (default: anthropic)",
    )


    parser.add_argument(
        "--no-feedback-loop",
        action="store_true",
        help="Disable iterative feedback loop",
    )

    parser.add_argument(
        "--skip-validation",
        action="store_true",
        help="Skip exploit validation phase",
    )

    parser.add_argument(
        "--github-token",
        help="GitHub API token for scraping GitHub Security Advisories (optional)",
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )

    args = parser.parse_args()

    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
    )

    # Get GitHub token from args or environment
    github_token = args.github_token or os.environ.get("GITHUB_TOKEN")

    # Create pipeline
    pipeline = AutonomousPipeline(
        enable_feedback_loop=not args.no_feedback_loop,
        llm_provider=args.llm_provider,
        skip_validation=args.skip_validation,
        target_url=args.target,
        github_token=github_token,
    )

    try:
        # Initialize
        print(f"\n{'='*60}")
        print("Autonomous CVE-to-Report Pipeline")
        print(f"{'='*60}")
        print(f"CVE ID: {args.cve_id}")
        print(f"Target: {args.target}")
        print(f"LLM Provider: {args.llm_provider}")
        print(f"Feedback Loop: {'Enabled' if not args.no_feedback_loop else 'Disabled'}")
        print(f"Validation: {'Enabled' if not args.skip_validation else 'Skipped'}")
        print(f"{'='*60}\n")

        await pipeline.initialize()

        # Run pipeline
        print("Starting autonomous workflow...\n")
        result = await pipeline.run(args.cve_id, timeout=args.timeout)

        # Display results
        print(f"\n{'='*60}")
        print("Pipeline Results")
        print(f"{'='*60}")

        if result["success"]:
            print(f"✓ Status: SUCCESS")
            print(f"✓ Workflow ID: {result['workflow_id']}")
            print(f"✓ Total Time: {result['total_time']:.2f} seconds")
            print(f"\nWorkflow completed all phases:")
            print(f"  1. Scraping - ✓")
            print(f"  2. Analysis - ✓")
            print(f"  3. Generation - ✓")
            print(f"  4. Validation - {'✓' if not args.skip_validation else '⊝ (skipped)'}")
            print(f"  5. Reporting - ✓")

            # Check for report path and pipeline trace
            status = result.get("status", {})
            if status:
                print(f"\nCheck the 'reports/' directory for the generated security report.")
                metadata = status.get("metadata", {})
                trace_path = metadata.get("pipeline_trace_path")
                if trace_path:
                    print(f"Pipeline trace (agentic tool calls, refinement loops): {trace_path}")

        else:
            print(f"✗ Status: FAILED")
            print(f"✗ Error: {result.get('error', 'Unknown error')}")
            sys.exit(1)

        print(f"{'='*60}\n")

    except KeyboardInterrupt:
        print("\n\nPipeline interrupted by user")
        sys.exit(130)

    except Exception as e:
        print(f"\n\nPipeline failed: {e}")
        import traceback
        if args.verbose:
            traceback.print_exc()
        sys.exit(1)

    finally:
        # Shutdown
        await pipeline.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
