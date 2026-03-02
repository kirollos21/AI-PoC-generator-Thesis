#!/usr/bin/env python3
"""
Test script to verify agent registry can find agents.
"""

import asyncio
from src.communication.redis_client import RedisClient
from src.communication.agent_registry import AgentRegistry
from src.agents.generator_agent import GeneratorAgent
from src.agents.reporting_agent import ReportingAgent
from src.data_ingestion.knowledge_module.database import Database
from src.communication.protocol import ActionType


async def test_agent_finding():
    """Test that orchestrator can find generator and reporter agents."""
    print("=" * 60)
    print("Testing Agent Finding")
    print("=" * 60)

    # Initialize infrastructure
    redis_client = RedisClient()
    await redis_client.init_async()

    agent_registry = AgentRegistry(redis_client)
    database = Database()
    await database.init_async_db()

    print("\n1. Starting generator and reporter agents...")

    # Start generator
    generator = GeneratorAgent(
        agent_id="generator-test",
        redis_client=redis_client,
        agent_registry=agent_registry,
    )
    await generator.start()
    print(f"   ✓ Generator started: {generator.agent_id}")

    # Start reporter
    reporter = ReportingAgent(
        agent_id="reporter-test",
        database=database,
        redis_client=redis_client,
        agent_registry=agent_registry,
    )
    await reporter.start()
    print(f"   ✓ Reporter started: {reporter.agent_id}")

    # Wait a moment for registration
    await asyncio.sleep(2)

    print("\n2. Checking agent registry...")
    all_agents = await agent_registry.list_agents()
    print(f"   Total agents registered: {len(all_agents)}")
    for agent in all_agents:
        print(f"   - {agent.agent_id} ({agent.agent_type}): {agent.status}")
        for cap in agent.capabilities:
            print(f"     * {cap.action}")

    print("\n3. Finding agents by capability...")

    # Find generator (REFINE_EXPLOIT)
    refine_agents = await agent_registry.find_agent_by_capability(
        ActionType.REFINE_EXPLOIT.value
    )
    print(f"   REFINE_EXPLOIT: Found {len(refine_agents)} agents")
    for agent in refine_agents:
        print(f"     - {agent.agent_id} ({agent.status})")

    # Find generator (GENERATE_EXPLOIT)
    generate_agents = await agent_registry.find_agent_by_capability(
        ActionType.GENERATE_EXPLOIT.value
    )
    print(f"   GENERATE_EXPLOIT: Found {len(generate_agents)} agents")
    for agent in generate_agents:
        print(f"     - {agent.agent_id} ({agent.status})")

    # Find reporter (GENERATE_REPORT)
    report_agents = await agent_registry.find_agent_by_capability(
        ActionType.GENERATE_REPORT.value
    )
    print(f"   GENERATE_REPORT: Found {len(report_agents)} agents")
    for agent in report_agents:
        print(f"     - {agent.agent_id} ({agent.status})")

    print("\n4. Cleanup...")
    await generator.stop()
    await reporter.stop()
    await database.close_async()
    await redis_client.close_async()

    print("\n" + "=" * 60)
    if len(refine_agents) > 0 and len(report_agents) > 0:
        print("✓ SUCCESS: Both agents found correctly!")
    else:
        print("✗ FAILED: Agents not found!")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(test_agent_finding())
