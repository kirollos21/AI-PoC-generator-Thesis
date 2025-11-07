import asyncio
import httpx
import os
from dotenv import load_dotenv

load_dotenv()

async def check_all_github_sources():
    token = os.getenv('SCRAPER_GITHUB_TOKEN')
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': 'application/vnd.github+json'
    }
    
    print("Checking different GitHub sources for CVE-2025-21077...\n")
    
    async with httpx.AsyncClient() as client:
        # 1. GitHub Security Advisories (GHSA)
        print("1. GitHub Security Advisories Database:")
        response = await client.post(
            'https://api.github.com/graphql',
            headers=headers,
            json={
                'query': '''
                query($cveId: String!) {
                  securityAdvisories(first: 5, identifier: {type: CVE, value: $cveId}) {
                    nodes { ghsaId summary }
                  }
                }
                ''',
                'variables': {'cveId': 'CVE-2025-21077'}
            }
        )
        data = response.json()
        advisories = data.get('data', {}).get('securityAdvisories', {}).get('nodes', [])
        print(f"   Found: {len(advisories)} advisories")
        print()
        
        # 2. GitHub Code Search
        print("2. GitHub Code Search:")
        response = await client.get(
            'https://api.github.com/search/code',
            headers=headers,
            params={'q': 'CVE-2025-21077', 'per_page': 5}
        )
        if response.status_code == 200:
            results = response.json()
            print(f"   Found: {results.get('total_count', 0)} code mentions")
            for item in results.get('items', [])[:3]:
                print(f"   - {item['repository']['full_name']}: {item['path']}")
        else:
            print(f"   Status: {response.status_code}")
        print()
        
        # 3. GitHub Issues Search
        print("3. GitHub Issues Search:")
        response = await client.get(
            'https://api.github.com/search/issues',
            headers=headers,
            params={'q': 'CVE-2025-21077', 'per_page': 5}
        )
        if response.status_code == 200:
            results = response.json()
            print(f"   Found: {results.get('total_count', 0)} issues/PRs")
            for item in results.get('items', [])[:3]:
                print(f"   - {item['repository_url'].split('/')[-2:]}: {item['title']}")
        else:
            print(f"   Status: {response.status_code}")
        print()
        
        # 4. Specific repos (exploitdb, etc)
        print("4. Checking exploit-database repo:")
        response = await client.get(
            'https://api.github.com/search/code',
            headers=headers,
            params={'q': 'CVE-2025-21077 repo:offensive-security/exploitdb'}
        )
        if response.status_code == 200:
            results = response.json()
            print(f"   Found: {results.get('total_count', 0)} in exploit-database")
        else:
            print(f"   Status: {response.status_code}")

asyncio.run(check_all_github_sources())
