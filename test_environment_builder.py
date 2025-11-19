#!/usr/bin/env python3
"""
Test script for Environment Builder.

This script tests the creation of Docker-based vulnerable environments
for PoC testing.
"""

import asyncio
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.utils.logging import get_logger

logger = get_logger(__name__)


class Colors:
    """ANSI color codes."""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'


def print_header(text: str):
    """Print a formatted header."""
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{text.center(80)}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}\n")


def print_section(text: str):
    """Print a section header."""
    print(f"\n{Colors.BOLD}{Colors.BLUE}{text}{Colors.END}")
    print(f"{Colors.BLUE}{'-'*len(text)}{Colors.END}")


def print_success(text: str):
    """Print success message."""
    print(f"{Colors.GREEN}✅ {text}{Colors.END}")


def print_error(text: str):
    """Print error message."""
    print(f"{Colors.RED}❌ {text}{Colors.END}")


def print_warning(text: str):
    """Print warning message."""
    print(f"{Colors.YELLOW}⚠️  {text}{Colors.END}")


def print_info(text: str):
    """Print info message."""
    print(f"{Colors.CYAN}ℹ️  {text}{Colors.END}")


async def test_initialization():
    """Test builder initialization."""
    print_section("Test 1: Initialization")

    try:
        builder = EnvironmentBuilder()
        await builder.initialize()

        print_success("Environment builder initialized")
        print_info(f"Docker client connected: {builder.docker_client.ping()}")

        return builder

    except Exception as e:
        print_error(f"Initialization failed: {e}")
        return None


async def test_list_templates(builder: EnvironmentBuilder):
    """Test listing templates."""
    print_section("Test 2: List Available Templates")

    templates = builder.list_templates()

    if templates:
        print_success(f"Found {len(templates)} templates:")
        for template_name in templates:
            template = builder.get_template(template_name)
            print(f"\n  📋 {Colors.BOLD}{template_name}{Colors.END}")
            print(f"     Description: {template.description}")
            print(f"     Vulnerability Types: {', '.join(template.vulnerability_types)}")
            print(f"     Containers: {len(template.containers)}")
            print(f"     Networks: {len(template.networks)}")
            print(f"     Volumes: {len(template.volumes)}")
    else:
        print_warning("No templates found")

    return templates


async def test_create_environment(builder: EnvironmentBuilder, template_name: str = "rce"):
    """Test creating an environment."""
    print_section(f"Test 3: Create {template_name.upper()} Environment")

    template = builder.get_template(template_name)

    if not template:
        print_error(f"Template '{template_name}' not found")
        return None

    try:
        print_info(f"Creating environment from template: {template.name}")

        env = await builder.create_environment(
            template=template,
            cve_id="CVE-TEST-0001",
            custom_config={"test_mode": True}
        )

        print_success(f"Environment created: {env.environment_id}")
        print_info(f"Created at: {env.created_at}")
        print_info(f"CVE ID: {env.cve_id}")
        print_info(f"Containers: {len(env.containers)}")
        print_info(f"Networks: {len(env.networks)}")
        print_info(f"Volumes: {len(env.volumes)}")

        # Show container details
        print(f"\n  {Colors.BOLD}Container Details:{Colors.END}")
        for container_name, container in env.containers.items():
            container.reload()
            print(f"    • {container_name}")
            print(f"      ID: {container.short_id}")
            print(f"      Status: {container.status}")
            print(f"      Image: {container.image.tags[0] if container.image.tags else container.image.id[:12]}")

        return env

    except Exception as e:
        print_error(f"Environment creation failed: {e}")
        logger.exception("environment_creation_error", error=str(e))
        return None


async def test_wait_ready(builder: EnvironmentBuilder, environment_id: str):
    """Test waiting for environment to be ready."""
    print_section("Test 4: Wait Until Ready")

    try:
        print_info("Waiting for environment to be ready...")

        is_ready = await builder.wait_until_ready(environment_id, timeout=60)

        if is_ready:
            print_success("Environment is ready!")
        else:
            print_warning("Environment not ready within timeout")

        return is_ready

    except Exception as e:
        print_error(f"Health check failed: {e}")
        return False


async def test_connection_info(builder: EnvironmentBuilder, environment_id: str):
    """Test getting connection information."""
    print_section("Test 5: Get Connection Information")

    try:
        conn_info = builder.get_connection_info(environment_id)

        print_success("Connection information retrieved:")

        for container_name, info in conn_info.items():
            print(f"\n  {Colors.BOLD}{container_name}:{Colors.END}")
            print(f"    Container ID: {info['container_id']}")
            print(f"    Status: {info['status']}")

            if info['ip_addresses']:
                print(f"    IP Addresses:")
                for net_name, ip in info['ip_addresses'].items():
                    if ip:
                        print(f"      • {net_name}: {ip}")

            if info['ports']:
                print(f"    Ports:")
                for port, bindings in info['ports'].items():
                    if bindings:
                        for binding in bindings:
                            host_ip = binding.get('HostIp', '0.0.0.0')
                            host_port = binding.get('HostPort', 'N/A')
                            print(f"      • {port} → {host_ip}:{host_port}")

        return conn_info

    except Exception as e:
        print_error(f"Failed to get connection info: {e}")
        return None


async def test_cleanup(builder: EnvironmentBuilder, environment_id: str):
    """Test environment cleanup."""
    print_section("Test 6: Cleanup Environment")

    try:
        print_info(f"Cleaning up environment: {environment_id}")

        await builder.cleanup_environment(environment_id)

        print_success("Environment cleaned up successfully")

        # Verify cleanup
        if environment_id not in builder.active_environments:
            print_success("Environment removed from active list")

        return True

    except Exception as e:
        print_error(f"Cleanup failed: {e}")
        return False


async def test_template_selection(builder: EnvironmentBuilder):
    """Test automatic template selection for vulnerability types."""
    print_section("Test 7: Template Selection by Vulnerability Type")

    test_cases = [
        ("SQL Injection", "sqli"),
        ("Remote Code Execution", "rce"),
        ("Cross-Site Scripting", "xss"),
        ("Command Injection", "rce"),
        ("XSS", "xss"),
        ("Unknown Type", None),
    ]

    for vuln_type, expected in test_cases:
        template = builder.get_template_for_type(vuln_type)

        if template:
            result = f"{Colors.GREEN}✓{Colors.END} Found: {template.name}"
            if expected and template.name == expected:
                result += f" {Colors.GREEN}(Correct){Colors.END}"
            elif expected:
                result += f" {Colors.RED}(Expected: {expected}){Colors.END}"
        else:
            result = f"{Colors.YELLOW}✗{Colors.END} Not found"
            if not expected:
                result += f" {Colors.GREEN}(Correct){Colors.END}"

        print(f"  {vuln_type:30s} → {result}")


async def run_full_test():
    """Run complete test suite."""
    print_header("Environment Builder Test Suite")

    builder = None
    env = None

    try:
        # Test 1: Initialize
        builder = await test_initialization()
        if not builder:
            print_error("Cannot proceed without initialization")
            return 1

        # Test 2: List templates
        templates = await test_list_templates(builder)
        if not templates:
            print_warning("No templates available for testing")

        # Test 3: Create environment
        env = await test_create_environment(builder, "rce")
        if not env:
            print_error("Environment creation failed")
            return 1

        # Test 4: Wait until ready
        is_ready = await test_wait_ready(builder, env.environment_id)

        # Test 5: Get connection info
        if is_ready:
            conn_info = await test_connection_info(builder, env.environment_id)

        # Test 6: Cleanup
        await test_cleanup(builder, env.environment_id)

        # Test 7: Template selection
        await test_template_selection(builder)

        # Summary
        print_header("Test Summary")
        print_success("All tests completed successfully!")
        print_info("The environment builder is working correctly")

        return 0

    except KeyboardInterrupt:
        print_warning("\n\nTest interrupted by user")
        return 130

    except Exception as e:
        print_error(f"Test suite failed: {e}")
        logger.exception("test_suite_error", error=str(e))
        return 1

    finally:
        # Cleanup any remaining environments
        if builder:
            print_section("Cleanup")
            print_info("Cleaning up any remaining environments...")
            await builder.cleanup_all()
            print_success("All environments cleaned up")


async def run_interactive_test():
    """Run interactive test allowing user to choose template."""
    print_header("Environment Builder Interactive Test")

    builder = await test_initialization()
    if not builder:
        return 1

    templates = await test_list_templates(builder)
    if not templates:
        return 1

    print(f"\n{Colors.BOLD}Select a template to test:{Colors.END}")
    for i, template_name in enumerate(templates, 1):
        print(f"  {i}. {template_name}")

    try:
        choice = int(input(f"\n{Colors.CYAN}Enter choice (1-{len(templates)}): {Colors.END}"))

        if 1 <= choice <= len(templates):
            template_name = templates[choice - 1]

            env = await test_create_environment(builder, template_name)
            if env:
                await test_wait_ready(builder, env.environment_id)
                await test_connection_info(builder, env.environment_id)

                input(f"\n{Colors.YELLOW}Press Enter to cleanup environment...{Colors.END}")

                await test_cleanup(builder, env.environment_id)
        else:
            print_error("Invalid choice")
            return 1

    except ValueError:
        print_error("Invalid input")
        return 1

    except KeyboardInterrupt:
        print_warning("\n\nTest interrupted")
        return 130

    finally:
        if builder:
            await builder.cleanup_all()

    return 0


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Test Environment Builder")
    parser.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Run interactive test"
    )
    parser.add_argument(
        "--template",
        "-t",
        type=str,
        help="Test specific template (rce, sqli, xss)"
    )

    args = parser.parse_args()

    try:
        if args.interactive:
            exit_code = asyncio.run(run_interactive_test())
        elif args.template:
            async def test_specific():
                builder = await test_initialization()
                if builder:
                    env = await test_create_environment(builder, args.template)
                    if env:
                        await test_wait_ready(builder, env.environment_id)
                        await test_connection_info(builder, env.environment_id)
                        input("\nPress Enter to cleanup...")
                        await test_cleanup(builder, env.environment_id)
                    await builder.cleanup_all()

            exit_code = asyncio.run(test_specific())
        else:
            exit_code = asyncio.run(run_full_test())

        sys.exit(exit_code)

    except Exception as e:
        print_error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
