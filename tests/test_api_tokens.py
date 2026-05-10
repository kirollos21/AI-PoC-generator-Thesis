#!/usr/bin/env python3
"""
Test API tokens for NVD and GitHub
"""
import asyncio
import os
from pathlib import Path

# Load .env file
from dotenv import load_dotenv
load_dotenv()


# Color codes
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    BOLD = '\033[1m'
    NC = '\033[0m'


def print_colored(text, color=Colors.NC):
    print(f"{color}{text}{Colors.NC}")


async def test_nvd_api():
    """Test NVD API key"""
    print_colored("\n" + "━" * 78, Colors.BLUE)
    print_colored("  1️⃣  Testing NVD API Key", Colors.BOLD + Colors.BLUE)
    print_colored("━" * 78 + "\n", Colors.BLUE)

    nvd_key = os.getenv('SCRAPER_NVD_API_KEY') or os.getenv('NVD_API_KEY')

    if not nvd_key:
        print_colored("  ⚠️  NVD_API_KEY not set in .env file", Colors.YELLOW)
        print_colored("     You can still use NVD without a key (5 requests/30s)\n", Colors.YELLOW)
        return False

    print_colored(f"  ► NVD API Key found ({len(nvd_key)} characters)", Colors.CYAN)
    print_colored("  ► Testing with CVE-2021-44228 (Log4Shell)...\n", Colors.CYAN)

    try:
        from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
        import time

        scraper = NVDScraper(api_key=nvd_key)
        await scraper.init()

        start = time.time()
        data = await scraper.scrape_cve("CVE-2021-44228")
        duration = time.time() - start

        await scraper.close()

        print_colored("  ✅ NVD API Key is VALID!", Colors.GREEN)
        print_colored(f"     Response time: {duration:.2f}s", Colors.GREEN)
        print_colored(f"     Rate Limit: 50 requests per 30 seconds", Colors.GREEN)

        if data.get('description'):
            desc = data['description'][:80] + "..."
            print_colored(f"\n  📝 Sample Data Retrieved:", Colors.CYAN)
            print_colored(f"     {desc}\n", Colors.NC)

        return True

    except Exception as e:
        print_colored(f"  ❌ NVD API Test FAILED!", Colors.RED)
        print_colored(f"     Error: {str(e)}\n", Colors.RED)
        return False


async def test_github_token():
    """Test GitHub token"""
    print_colored("━" * 78, Colors.BLUE)
    print_colored("  2️⃣  Testing GitHub Token", Colors.BOLD + Colors.BLUE)
    print_colored("━" * 78 + "\n", Colors.BLUE)

    github_token = os.getenv('SCRAPER_GITHUB_TOKEN') or os.getenv('GITHUB_TOKEN')

    if not github_token:
        print_colored("  ⚠️  GITHUB_TOKEN not set in .env file", Colors.YELLOW)
        print_colored("     You can still use GitHub API without a token (60 requests/hour)\n", Colors.YELLOW)
        return False

    print_colored(f"  ► GitHub Token found ({len(github_token)} characters)", Colors.CYAN)
    print_colored("  ► Testing authentication...\n", Colors.CYAN)

    try:
        from src.data_ingestion.scrapers.github_scraper import GitHubScraper
        import time

        scraper = GitHubScraper(github_token=github_token)
        await scraper.init()

        start = time.time()
        data = await scraper.scrape_advisory_by_cve("CVE-2021-44228")
        duration = time.time() - start

        await scraper.close()

        if data:
            print_colored("  ✅ GitHub Token is VALID!", Colors.GREEN)
            print_colored(f"     Response time: {duration:.2f}s", Colors.GREEN)
            print_colored(f"     Rate Limit: 5000 requests per hour", Colors.GREEN)

            if data.get('ghsa_id'):
                print_colored(f"\n  📝 Advisory Found:", Colors.CYAN)
                print_colored(f"     GHSA ID: {data.get('ghsa_id')}", Colors.NC)
                print_colored(f"     Severity: {data.get('severity')}\n", Colors.NC)

            return True
        else:
            print_colored("  ✅ GitHub Token is VALID!", Colors.GREEN)
            print_colored("     (No advisory found for this CVE - this is normal)\n", Colors.YELLOW)
            return True

    except Exception as e:
        error_msg = str(e)
        if "401" in error_msg or "Unauthorized" in error_msg:
            print_colored(f"  ❌ GitHub Token is INVALID!", Colors.RED)
            print_colored(f"     Status: 401 Unauthorized", Colors.RED)
            print_colored(f"     Please check your token at: https://github.com/settings/tokens\n", Colors.YELLOW)
        else:
            print_colored(f"  ❌ GitHub API Test FAILED!", Colors.RED)
            print_colored(f"     Error: {error_msg}\n", Colors.RED)
        return False


async def main():
    print_colored("\n" + "═" * 78, Colors.CYAN)
    print_colored("  🔑 Testing API Tokens", Colors.BOLD + Colors.CYAN)
    print_colored("═" * 78, Colors.CYAN)

    # Test both APIs
    nvd_valid = await test_nvd_api()
    github_valid = await test_github_token()

    # Summary
    print_colored("═" * 78, Colors.CYAN)
    print_colored("  📊 Summary", Colors.BOLD + Colors.CYAN)
    print_colored("═" * 78 + "\n", Colors.CYAN)

    if nvd_valid:
        print_colored("  ✅ NVD API Key:    Valid & Working", Colors.GREEN)
    else:
        print_colored("  ❌ NVD API Key:    Not set or invalid", Colors.YELLOW)

    if github_valid:
        print_colored("  ✅ GitHub Token:   Valid & Working", Colors.GREEN)
    else:
        print_colored("  ❌ GitHub Token:   Not set or invalid", Colors.YELLOW)

    print()


if __name__ == "__main__":
    asyncio.run(main())
