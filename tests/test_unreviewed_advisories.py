"""Test if GitHub GraphQL API can query unreviewed advisories."""

import asyncio
import httpx
import os
from dotenv import load_dotenv
import json

load_dotenv()

async def test_unreviewed_query():
    """Test different GraphQL queries for unreviewed advisories."""
    token = os.getenv('SCRAPER_GITHUB_TOKEN')
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': 'application/vnd.github+json'
    }

    print("Testing different GraphQL queries for CVE-2025-21077...\n")

    async with httpx.AsyncClient() as client:
        # Test 1: Standard securityAdvisories query
        print("1. Standard securityAdvisories query (current implementation):")
        query1 = """
        query($cveId: String!) {
          securityAdvisories(first: 5, identifier: {type: CVE, value: $cveId}) {
            nodes {
              ghsaId
              summary
              severity
            }
          }
        }
        """
        response = await client.post(
            'https://api.github.com/graphql',
            headers=headers,
            json={'query': query1, 'variables': {'cveId': 'CVE-2025-21077'}}
        )
        data = response.json()
        advisories = data.get('data', {}).get('securityAdvisories', {}).get('nodes', [])
        print(f"   Result: {len(advisories)} advisories found")
        if advisories:
            print(f"   {json.dumps(advisories, indent=2)}")
        print()

        # Test 2: Try REST API for advisory database
        print("2. REST API - Get advisory by GHSA ID (GHSA-r4jr-4jcc-p7qg):")
        response = await client.get(
            'https://api.github.com/advisories/GHSA-r4jr-4jcc-p7qg',
            headers=headers
        )
        if response.status_code == 200:
            advisory = response.json()
            print(f"   Found: {advisory.get('ghsa_id')}")
            print(f"   CVE: {advisory.get('cve_id')}")
            print(f"   Severity: {advisory.get('severity')}")
            print(f"   Summary: {advisory.get('summary')[:100]}...")
        else:
            print(f"   Status: {response.status_code}")
            print(f"   Response: {response.text[:200]}")
        print()

        # Test 3: Search via REST API
        print("3. REST API - Search for CVE-2025-21077:")
        response = await client.get(
            'https://api.github.com/advisories',
            headers=headers,
            params={'cve_id': 'CVE-2025-21077'}
        )
        if response.status_code == 200:
            advisories = response.json()
            print(f"   Found: {len(advisories)} advisories")
            if advisories:
                for adv in advisories[:3]:
                    print(f"   - {adv.get('ghsa_id')}: {adv.get('summary', 'N/A')[:50]}")
        else:
            print(f"   Status: {response.status_code}")
        print()

asyncio.run(test_unreviewed_query())
