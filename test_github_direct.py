#!/usr/bin/env python3
"""
Direct test of GitHubScraper class
"""
import asyncio
import os
from dotenv import load_dotenv

# Load .env first
load_dotenv()

print("Environment check:")
print(f"  SCRAPER_GITHUB_TOKEN: {os.getenv('SCRAPER_GITHUB_TOKEN')[:15] if os.getenv('SCRAPER_GITHUB_TOKEN') else 'NOT FOUND'}...")
print(f"  Current dir: {os.getcwd()}")
print()

async def main():
    from src.data_ingestion.scrapers.github_scraper import GitHubScraper

    print("Initializing GitHubScraper...")
    scraper = GitHubScraper()

    print(f"Token from scraper: {scraper.github_token[:15] if scraper.github_token else 'NOT FOUND'}...")

    await scraper.init()

    print(f"Client headers: {dict(scraper.client.headers)}")
    print()

    print("Attempting to scrape CVE-2021-44228...")
    try:
        data = await scraper.scrape_advisory_by_cve("CVE-2021-44228")
        print(f"✅ Success! Found: {data.get('ghsa_id')}")
    except Exception as e:
        print(f"❌ Failed: {e}")
        import traceback
        traceback.print_exc()
    finally:
        await scraper.close()

if __name__ == "__main__":
    asyncio.run(main())
