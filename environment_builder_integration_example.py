#!/usr/bin/env python3
"""
Environment Builder Integration Example

Demonstrates how the Environment Builder integrates with the PoC Generator
workflow to automatically create vulnerable environments, execute exploits,
and validate results.

This shows the complete flow:
1. Analyze CVE to determine vulnerability type
2. Create appropriate environment using Environment Builder
3. Generate exploit code targeting the environment
4. Execute exploit in isolated environment
5. Collect validation results and evidence
6. Cleanup environment
"""

import asyncio
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.agents.generator_agent import GeneratorAgent
from src.utils.logging import get_logger

logger = get_logger(__name__)


class IntegratedPoC Generator:
    """
    Integrated PoC Generator using Environment Builder.

    This class shows how to combine:
    - Environment Builder: Creates isolated vulnerable environments
    - Generator Agent: Creates exploit code
    - Validator: Executes and validates exploits
    """

    def __init__(self):
        self.env_builder = EnvironmentBuilder()
        self.generator = GeneratorAgent()

    async def initialize(self):
        """Initialize all components."""
        print("[*] Initializing components...")

        # Initialize environment builder
        await self.env_builder.initialize()
        print(f"[✓] Environment Builder ready ({len(self.env_builder.templates)} templates)")

        # Initialize generator
        await self.generator.start()
        print("[✓] Generator Agent ready")

    async def generate_and_validate_exploit(
        self,
        cve_id: str,
        vulnerability_analysis: dict,
    ) -> dict:
        """
        Complete exploit generation and validation workflow.

        Args:
            cve_id: CVE identifier
            vulnerability_analysis: Analysis results from analyzer agent

        Returns:
            Results including exploit code, validation status, and evidence
        """
        print(f"\n{'='*80}")
        print(f"GENERATING AND VALIDATING EXPLOIT FOR {cve_id}")
        print(f"{'='*80}\n")

        env = None

        try:
            # STEP 1: Determine vulnerability type and select template
            print("[STEP 1] Selecting environment template...")
            vuln_type = vulnerability_analysis.get("vulnerability_type", "")

            template = self.env_builder.get_template_for_type(vuln_type)

            if not template:
                print(f"[!] No template found for vulnerability type: {vuln_type}")
                print(f"[!] Available templates: {self.env_builder.list_templates()}")
                return {
                    "success": False,
                    "error": f"No template for {vuln_type}",
                }

            print(f"[✓] Selected template: {template.name}")
            print(f"    Description: {template.description}")

            # STEP 2: Create vulnerable environment
            print("\n[STEP 2] Creating vulnerable environment...")

            env = await self.env_builder.create_environment(
                template=template,
                cve_id=cve_id,
                custom_config={
                    "vulnerability_type": vuln_type,
                    "created_by": "integrated_poc_generator",
                },
            )

            print(f"[✓] Environment created: {env.environment_id}")
            print(f"    Containers: {list(env.containers.keys())}")
            print(f"    Networks: {list(env.networks.keys())}")

            # STEP 3: Wait for environment to be ready
            print("\n[STEP 3] Waiting for environment to be ready...")

            is_ready = await self.env_builder.wait_until_ready(
                env.environment_id,
                timeout=120,
            )

            if not is_ready:
                print("[!] Environment not ready within timeout")
                return {
                    "success": False,
                    "error": "Environment startup timeout",
                }

            print("[✓] Environment is ready")

            # STEP 4: Get connection information
            print("\n[STEP 4] Getting connection information...")

            conn_info = self.env_builder.get_connection_info(env.environment_id)

            # Extract target information
            target_info = self._extract_target_info(conn_info, template)

            print(f"[✓] Target information:")
            for key, value in target_info.items():
                print(f"    {key}: {value}")

            # STEP 5: Generate exploit code
            print("\n[STEP 5] Generating exploit code...")

            # Create message for generator
            from src.communication.protocol import Message, ActionType

            generate_message = Message(
                message_id=f"gen-{cve_id}",
                source="integration_example",
                target=self.generator.agent_id,
                action=ActionType.GENERATE_EXPLOIT,
                payload={
                    "cve_id": cve_id,
                    "analysis": vulnerability_analysis,
                    "target_url": target_info.get("target_url", "http://localhost:8080"),
                },
            )

            response = await self.generator.handle_message(generate_message)

            if response.error:
                print(f"[!] Exploit generation failed: {response.error}")
                return {
                    "success": False,
                    "error": response.error,
                }

            exploit = response.payload["exploit"]

            print(f"[✓] Exploit generated:")
            print(f"    Type: {exploit['type']}")
            print(f"    Language: {exploit['language']}")
            print(f"    Size: {len(exploit['code'])} bytes")

            # STEP 6: Execute exploit in environment
            print("\n[STEP 6] Executing exploit in environment...")

            validation_result = await self._execute_exploit_in_environment(
                env,
                exploit,
                target_info,
            )

            if validation_result["success"]:
                print("[✓] EXPLOIT SUCCESSFUL!")
                print(f"    Evidence: {validation_result.get('evidence', {})}")
            else:
                print("[!] Exploit execution failed or inconclusive")
                print(f"    Logs: {validation_result.get('logs', '')[:200]}")

            # STEP 7: Return results
            return {
                "success": True,
                "cve_id": cve_id,
                "environment_id": env.environment_id,
                "template": template.name,
                "target_info": target_info,
                "exploit": exploit,
                "validation": validation_result,
            }

        except Exception as e:
            logger.exception("exploit_generation_failed", cve_id=cve_id, error=str(e))
            print(f"\n[ERROR] {e}")

            return {
                "success": False,
                "error": str(e),
            }

        finally:
            # STEP 8: Cleanup environment
            if env:
                print(f"\n[STEP 8] Cleaning up environment {env.environment_id}...")
                await self.env_builder.cleanup_environment(env.environment_id)
                print("[✓] Environment cleaned up")

    def _extract_target_info(self, conn_info: dict, template) -> dict:
        """Extract target connection information from environment."""
        target_info = {}

        # Get primary container (usually first one)
        if conn_info:
            first_container = list(conn_info.values())[0]

            # Get IP address
            if first_container.get("ip_addresses"):
                first_ip = list(first_container["ip_addresses"].values())[0]
                target_info["target_ip"] = first_ip

            # Get ports
            if first_container.get("ports"):
                ports = first_container["ports"]
                # Extract first exposed port
                if ports:
                    port_key = list(ports.keys())[0]
                    port_num = port_key.split("/")[0]
                    target_info["target_port"] = port_num

                    # Build target URL
                    target_info["target_url"] = f"http://{target_info.get('target_ip', 'localhost')}:{port_num}"

        # Add template metadata
        if hasattr(template, 'metadata'):
            target_info.update(template.metadata)

        return target_info

    async def _execute_exploit_in_environment(
        self,
        env,
        exploit: dict,
        target_info: dict,
    ) -> dict:
        """Execute exploit inside the environment."""
        import tempfile
        import docker

        try:
            # Get the target container (first container in environment)
            target_container_name = list(env.containers.keys())[0]
            target_container = env.containers[target_container_name]

            # Refresh container state
            target_container.reload()

            if target_container.status != "running":
                return {
                    "success": False,
                    "error": "Target container not running",
                }

            # Write exploit to temp file
            exploit_code = exploit["code"]
            language = exploit.get("language", "python")

            with tempfile.NamedTemporaryFile(
                mode='w',
                suffix=f'.{language}',
                delete=False,
            ) as f:
                # Update target URL in exploit if needed
                if "TARGET_URL" in exploit_code:
                    exploit_code = exploit_code.replace(
                        'TARGET_URL = "http://localhost:8080"',
                        f'TARGET_URL = "{target_info.get("target_url", "http://localhost:8080")}"',
                    )

                f.write(exploit_code)
                exploit_file = Path(f.name)

            # For Python exploits, execute directly in container
            if language == "python":
                # Copy exploit to container
                import tarfile
                import io

                # Create tar archive
                tar_stream = io.BytesIO()
                with tarfile.open(fileobj=tar_stream, mode='w') as tar:
                    tar.add(exploit_file, arcname="exploit.py")
                tar_stream.seek(0)

                # Put archive in container
                target_container.put_archive("/tmp", tar_stream.read())

                # Execute exploit
                exec_result = target_container.exec_run(
                    "python /tmp/exploit.py",
                    demux=True,
                    timeout=30,
                )

                exit_code = exec_result.exit_code
                stdout = exec_result.output[0].decode() if exec_result.output[0] else ""
                stderr = exec_result.output[1].decode() if exec_result.output[1] else ""

                # Check for success indicators
                success = (
                    exit_code == 0 or
                    "SUCCESSFUL" in stdout.upper() or
                    "SUCCESS" in stdout.upper()
                )

                return {
                    "success": success,
                    "exit_code": exit_code,
                    "evidence": {
                        "stdout_length": len(stdout),
                        "stderr_length": len(stderr),
                        "exit_code": exit_code,
                    },
                    "logs": f"STDOUT:\n{stdout[:500]}\n\nSTDERR:\n{stderr[:500]}",
                }

            else:
                # For other languages, return as manual execution needed
                return {
                    "success": False,
                    "error": f"Automatic execution not supported for {language}",
                    "logs": "Manual execution required",
                }

        except Exception as e:
            logger.error("exploit_execution_failed", error=str(e))
            return {
                "success": False,
                "error": str(e),
                "logs": f"Execution error: {e}",
            }

    async def cleanup(self):
        """Cleanup all resources."""
        print("\n[*] Cleaning up all resources...")

        # Cleanup all environments
        await self.env_builder.cleanup_all()

        # Stop generator
        await self.generator.stop()

        print("[✓] Cleanup complete")


async def example_1_sqli_workflow():
    """Example 1: SQL Injection vulnerability workflow."""
    print("\n" + "="*80)
    print("EXAMPLE 1: SQL INJECTION VULNERABILITY WORKFLOW")
    print("="*80)

    # Simulated vulnerability analysis (normally from analyzer agent)
    vulnerability_analysis = {
        "cve_id": "CVE-2024-EXAMPLE-SQLI",
        "vulnerability_type": "SQL Injection",
        "description": "SQL injection in login form allowing authentication bypass",
        "cvss_score": 9.8,
        "exploit_strategy": "Use classic SQL injection to bypass authentication",
        "attack_vectors": [
            "Login form username parameter",
            "Boolean-based blind SQL injection",
        ],
    }

    # Initialize integrated generator
    poc_gen = IntegratedPoCGenerator()
    await poc_gen.initialize()

    # Run complete workflow
    result = await poc_gen.generate_and_validate_exploit(
        cve_id="CVE-2024-EXAMPLE-SQLI",
        vulnerability_analysis=vulnerability_analysis,
    )

    # Print summary
    print("\n" + "="*80)
    print("WORKFLOW SUMMARY")
    print("="*80)
    print(f"Success: {result.get('success')}")
    if result.get('success'):
        print(f"Environment: {result['environment_id']}")
        print(f"Template: {result['template']}")
        print(f"Validation: {result['validation']['success']}")
    else:
        print(f"Error: {result.get('error')}")

    # Cleanup
    await poc_gen.cleanup()


async def example_2_rce_workflow():
    """Example 2: Remote Code Execution vulnerability workflow."""
    print("\n" + "="*80)
    print("EXAMPLE 2: REMOTE CODE EXECUTION VULNERABILITY WORKFLOW")
    print("="*80)

    vulnerability_analysis = {
        "cve_id": "CVE-2024-EXAMPLE-RCE",
        "vulnerability_type": "Remote Code Execution",
        "description": "Command injection in file upload handler",
        "cvss_score": 10.0,
        "exploit_strategy": "Inject shell commands via filename parameter",
        "attack_vectors": [
            "File upload endpoint",
            "Command injection via filename",
        ],
    }

    poc_gen = IntegratedPoCGenerator()
    await poc_gen.initialize()

    result = await poc_gen.generate_and_validate_exploit(
        cve_id="CVE-2024-EXAMPLE-RCE",
        vulnerability_analysis=vulnerability_analysis,
    )

    print("\n" + "="*80)
    print("WORKFLOW SUMMARY")
    print("="*80)
    print(f"Success: {result.get('success')}")
    if result.get('success'):
        print(f"Environment: {result['environment_id']}")
        print(f"Template: {result['template']}")
        print(f"Exploit Type: {result['exploit']['type']}")
        print(f"Validation: {result['validation']['success']}")

    await poc_gen.cleanup()


async def example_3_postgresql_workflow():
    """Example 3: PostgreSQL-specific SQL injection workflow."""
    print("\n" + "="*80)
    print("EXAMPLE 3: POSTGRESQL SQL INJECTION WORKFLOW")
    print("="*80)

    vulnerability_analysis = {
        "cve_id": "CVE-2024-EXAMPLE-PG",
        "vulnerability_type": "PostgreSQL SQL Injection",
        "description": "SQL injection in PostgreSQL database query",
        "cvss_score": 9.1,
        "exploit_strategy": "PostgreSQL-specific injection techniques",
        "attack_vectors": [
            "Search parameter",
            "PostgreSQL stacked queries",
        ],
    }

    poc_gen = IntegratedPoCGenerator()
    await poc_gen.initialize()

    result = await poc_gen.generate_and_validate_exploit(
        cve_id="CVE-2024-EXAMPLE-PG",
        vulnerability_analysis=vulnerability_analysis,
    )

    print("\n" + "="*80)
    print("WORKFLOW SUMMARY")
    print("="*80)
    print(f"Success: {result.get('success')}")
    if result.get('success'):
        print(f"Template: {result['template']}")
        print(f"Database: {result['target_info'].get('database_name')}")
        print(f"Database User: {result['target_info'].get('database_user')}")
        print(f"Target: {result['target_info'].get('default_target')}")

    await poc_gen.cleanup()


async def example_4_redis_workflow():
    """Example 4: Redis unauthorized access workflow."""
    print("\n" + "="*80)
    print("EXAMPLE 4: REDIS UNAUTHORIZED ACCESS WORKFLOW")
    print("="*80)

    vulnerability_analysis = {
        "cve_id": "CVE-2024-EXAMPLE-REDIS",
        "vulnerability_type": "Redis Unauthorized Access",
        "description": "Redis server with no authentication",
        "cvss_score": 7.5,
        "exploit_strategy": "Direct access to unprotected Redis instance",
        "attack_vectors": [
            "Direct TCP connection",
            "Redis protocol commands",
        ],
    }

    poc_gen = IntegratedPoCGenerator()
    await poc_gen.initialize()

    result = await poc_gen.generate_and_validate_exploit(
        cve_id="CVE-2024-EXAMPLE-REDIS",
        vulnerability_analysis=vulnerability_analysis,
    )

    print("\n" + "="*80)
    print("WORKFLOW SUMMARY")
    print("="*80)
    print(f"Success: {result.get('success')}")
    if result.get('success'):
        print(f"Template: {result['template']}")
        print(f"Redis Port: {result['target_info'].get('redis_port')}")
        print(f"Target: {result['target_info'].get('default_target')}")
        print(f"Test Commands: {result['target_info'].get('test_commands')}")

    await poc_gen.cleanup()


async def main():
    """Main entry point."""
    print("""
╔════════════════════════════════════════════════════════════════════════════════╗
║                   ENVIRONMENT BUILDER INTEGRATION EXAMPLES                      ║
║                                                                                  ║
║  These examples demonstrate how the Environment Builder integrates with         ║
║  the PoC Generator workflow to automatically:                                   ║
║                                                                                  ║
║  1. Analyze CVE vulnerability types                                             ║
║  2. Select appropriate environment template                                     ║
║  3. Create isolated Docker environment                                          ║
║  4. Generate targeted exploit code                                              ║
║  5. Execute exploit in safe environment                                         ║
║  6. Validate results with evidence collection                                   ║
║  7. Cleanup all resources                                                       ║
║                                                                                  ║
╚════════════════════════════════════════════════════════════════════════════════╝
    """)

    examples = [
        ("1", "SQL Injection Workflow", example_1_sqli_workflow),
        ("2", "Remote Code Execution Workflow", example_2_rce_workflow),
        ("3", "PostgreSQL SQL Injection Workflow", example_3_postgresql_workflow),
        ("4", "Redis Unauthorized Access Workflow", example_4_redis_workflow),
    ]

    print("Available Examples:")
    for num, title, _ in examples:
        print(f"  {num}. {title}")
    print("  5. Run all examples")
    print("  q. Quit")

    choice = input("\nSelect example (1-5, q): ").strip()

    if choice == "q":
        print("Goodbye!")
        return 0

    if choice == "5":
        # Run all examples
        for num, title, func in examples:
            try:
                await func()
                await asyncio.sleep(2)
            except KeyboardInterrupt:
                print("\n\nInterrupted by user")
                return 130
            except Exception as e:
                print(f"\nExample {num} failed: {e}")
                logger.exception("example_failed", example=num)
    else:
        # Run selected example
        for num, title, func in examples:
            if choice == num:
                try:
                    await func()
                except KeyboardInterrupt:
                    print("\n\nInterrupted by user")
                    return 130
                except Exception as e:
                    print(f"\nExample failed: {e}")
                    logger.exception("example_failed")
                    return 1
                break
        else:
            print(f"Invalid choice: {choice}")
            return 1

    return 0


if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\nFatal error: {e}")
        logger.exception("fatal_error")
        sys.exit(1)
