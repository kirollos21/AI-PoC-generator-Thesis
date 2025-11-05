#!/usr/bin/env python3
"""
Check GitHub API rate limit status
"""
import asyncio
import os
from datetime import datetime
from dotenv import load_dotenv
import httpx

load_dotenv()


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


async def check_rate_limits():
    """Check current GitHub API rate limit status"""
    print_colored("\n" + "═" * 78, Colors.CYAN)
    print_colored("  📊 GitHub API Rate Limit Status", Colors.BOLD + Colors.CYAN)
    print_colored("═" * 78 + "\n", Colors.CYAN)

    github_token = os.getenv('SCRAPER_GITHUB_TOKEN') or os.getenv('GITHUB_TOKEN')

    if not github_token:
        print_colored("  ❌ No GitHub token found in .env file", Colors.RED)
        return

    print_colored(f"  ► Checking rate limits for token: {github_token[:10]}...", Colors.CYAN)
    print()

    try:
        async with httpx.AsyncClient() as client:
            # Check REST API rate limit
            response = await client.get(
                "https://api.github.com/rate_limit",
                headers={
                    "Authorization": f"Bearer {github_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28"
                }
            )

            if response.status_code != 200:
                print_colored(f"  ❌ Failed to check rate limits: {response.status_code}", Colors.RED)
                print_colored(f"     Response: {response.text[:200]}", Colors.RED)
                return

            data = response.json()

            # Core API (REST)
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
            print_colored("  REST API (Core)", Colors.BOLD + Colors.BLUE)
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

            core = data['resources']['core']
            remaining = core['remaining']
            limit = core['limit']
            reset_time = datetime.fromtimestamp(core['reset'])

            if remaining == 0:
                print_colored(f"  ❌ RATE LIMIT EXCEEDED!", Colors.RED)
            elif remaining < limit * 0.1:
                print_colored(f"  ⚠️  Rate limit almost exhausted", Colors.YELLOW)
            else:
                print_colored(f"  ✅ Rate limit OK", Colors.GREEN)

            print_colored(f"     Remaining: {remaining:,} / {limit:,} requests", Colors.CYAN)
            print_colored(f"     Resets at: {reset_time.strftime('%Y-%m-%d %H:%M:%S')}", Colors.CYAN)

            if remaining == 0:
                time_until_reset = (reset_time - datetime.now()).total_seconds()
                minutes = int(time_until_reset // 60)
                seconds = int(time_until_reset % 60)
                print_colored(f"     Wait time: {minutes}m {seconds}s", Colors.YELLOW)

            print()

            # GraphQL API
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
            print_colored("  GraphQL API", Colors.BOLD + Colors.BLUE)
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

            graphql = data['resources']['graphql']
            remaining_gql = graphql['remaining']
            limit_gql = graphql['limit']
            reset_time_gql = datetime.fromtimestamp(graphql['reset'])

            if remaining_gql == 0:
                print_colored(f"  ❌ RATE LIMIT EXCEEDED!", Colors.RED)
            elif remaining_gql < limit_gql * 0.1:
                print_colored(f"  ⚠️  Rate limit almost exhausted", Colors.YELLOW)
            else:
                print_colored(f"  ✅ Rate limit OK", Colors.GREEN)

            print_colored(f"     Remaining: {remaining_gql:,} / {limit_gql:,} points", Colors.CYAN)
            print_colored(f"     Resets at: {reset_time_gql.strftime('%Y-%m-%d %H:%M:%S')}", Colors.CYAN)

            if remaining_gql == 0:
                time_until_reset = (reset_time_gql - datetime.now()).total_seconds()
                minutes = int(time_until_reset // 60)
                seconds = int(time_until_reset % 60)
                print_colored(f"     Wait time: {minutes}m {seconds}s", Colors.YELLOW)

            print()

            # Search API
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
            print_colored("  Search API", Colors.BOLD + Colors.BLUE)
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

            search = data['resources']['search']
            remaining_search = search['remaining']
            limit_search = search['limit']
            reset_time_search = datetime.fromtimestamp(search['reset'])

            if remaining_search == 0:
                print_colored(f"  ❌ RATE LIMIT EXCEEDED!", Colors.RED)
            elif remaining_search < limit_search * 0.1:
                print_colored(f"  ⚠️  Rate limit almost exhausted", Colors.YELLOW)
            else:
                print_colored(f"  ✅ Rate limit OK", Colors.GREEN)

            print_colored(f"     Remaining: {remaining_search} / {limit_search} requests", Colors.CYAN)
            print_colored(f"     Resets at: {reset_time_search.strftime('%Y-%m-%d %H:%M:%S')}", Colors.CYAN)

            if remaining_search == 0:
                time_until_reset = (reset_time_search - datetime.now()).total_seconds()
                minutes = int(time_until_reset // 60)
                seconds = int(time_until_reset % 60)
                print_colored(f"     Wait time: {minutes}m {seconds}s", Colors.YELLOW)

            print()

            # Summary and recommendations
            print_colored("═" * 78, Colors.CYAN)
            print_colored("  💡 Recommendations", Colors.BOLD + Colors.CYAN)
            print_colored("═" * 78 + "\n", Colors.CYAN)

            any_exceeded = remaining == 0 or remaining_gql == 0 or remaining_search == 0

            if any_exceeded:
                print_colored("  ⚠️  Some rate limits are exceeded. Options:", Colors.YELLOW)
                print_colored("     1. Wait for the rate limit to reset (times shown above)", Colors.NC)
                print_colored("     2. Use a different GitHub token", Colors.NC)
                print_colored("     3. Check if token has correct scopes at:", Colors.NC)
                print_colored("        https://github.com/settings/tokens", Colors.CYAN)
            else:
                print_colored("  ✅ All rate limits are healthy!", Colors.GREEN)
                print_colored("     You should be able to make API requests without issues.", Colors.NC)

            print()

    except Exception as e:
        print_colored(f"  ❌ Error checking rate limits: {str(e)}", Colors.RED)
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    asyncio.run(check_rate_limits())
