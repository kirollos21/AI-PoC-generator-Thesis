#!/usr/bin/env python3
"""
Check GitHub token scopes and permissions
"""
import asyncio
import os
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


async def check_token_scopes():
    """Check GitHub token scopes"""
    print_colored("\n" + "═" * 78, Colors.CYAN)
    print_colored("  🔐 GitHub Token Scopes & Permissions", Colors.BOLD + Colors.CYAN)
    print_colored("═" * 78 + "\n", Colors.CYAN)

    github_token = os.getenv('SCRAPER_GITHUB_TOKEN') or os.getenv('GITHUB_TOKEN')

    if not github_token:
        print_colored("  ❌ No GitHub token found in .env file", Colors.RED)
        return

    try:
        async with httpx.AsyncClient() as client:
            # Make a simple request to get scopes from headers
            response = await client.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {github_token}",
                    "Accept": "application/vnd.github+json",
                }
            )

            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
            print_colored("  Token Information", Colors.BOLD + Colors.BLUE)
            print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

            if response.status_code == 200:
                user_data = response.json()
                print_colored(f"  ✅ Token is valid", Colors.GREEN)
                print_colored(f"     User: {user_data.get('login', 'N/A')}", Colors.CYAN)
                print_colored(f"     Name: {user_data.get('name', 'N/A')}", Colors.CYAN)

                # Get scopes from headers
                scopes_header = response.headers.get('x-oauth-scopes', '')
                scopes = [s.strip() for s in scopes_header.split(',') if s.strip()]

                print()
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
                print_colored("  Current Token Scopes", Colors.BOLD + Colors.BLUE)
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

                if scopes:
                    for scope in scopes:
                        print_colored(f"  • {scope}", Colors.CYAN)
                else:
                    print_colored("  ⚠️  No scopes detected", Colors.YELLOW)
                    print_colored("     This might be a fine-grained token (check below)", Colors.NC)

                print()

                # Test GraphQL access to security advisories
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
                print_colored("  Testing Security Advisories Access", Colors.BOLD + Colors.BLUE)
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

                # Try the actual GraphQL query used by the scraper
                test_query = """
                query($cveId: String!) {
                  securityAdvisories(first: 1, identifier: {type: CVE, value: $cveId}) {
                    nodes {
                      ghsaId
                      summary
                      severity
                    }
                  }
                }
                """

                graphql_response = await client.post(
                    "https://api.github.com/graphql",
                    headers={
                        "Authorization": f"Bearer {github_token}",
                        "Accept": "application/vnd.github+json",
                    },
                    json={
                        "query": test_query,
                        "variables": {"cveId": "CVE-2021-44228"}
                    }
                )

                print_colored(f"  ► Testing query for CVE-2021-44228...", Colors.CYAN)
                print()

                if graphql_response.status_code == 200:
                    gql_data = graphql_response.json()

                    if "errors" in gql_data:
                        error_msg = gql_data["errors"][0]["message"]
                        error_type = gql_data["errors"][0].get("type", "Unknown")

                        print_colored(f"  ❌ GraphQL Error: {error_type}", Colors.RED)
                        print_colored(f"     Message: {error_msg}", Colors.RED)

                        if "field" in gql_data["errors"][0]:
                            field = gql_data["errors"][0]["field"]
                            print_colored(f"     Field: {field}", Colors.RED)
                    else:
                        print_colored(f"  ✅ Security Advisories query successful!", Colors.GREEN)
                        advisories = gql_data.get("data", {}).get("securityAdvisories", {}).get("nodes", [])
                        if advisories:
                            print_colored(f"     Found advisory: {advisories[0].get('ghsaId')}", Colors.CYAN)
                        else:
                            print_colored(f"     No advisory found (normal for some CVEs)", Colors.YELLOW)

                elif graphql_response.status_code == 403:
                    print_colored(f"  ❌ Access Forbidden (403)", Colors.RED)
                    print_colored(f"     Your token lacks required permissions", Colors.RED)
                else:
                    print_colored(f"  ❌ HTTP {graphql_response.status_code}", Colors.RED)
                    print_colored(f"     Response: {graphql_response.text[:200]}", Colors.RED)

                print()
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", Colors.BLUE)
                print_colored("  Required Scopes for This Project", Colors.BOLD + Colors.BLUE)
                print_colored("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n", Colors.BLUE)

                print_colored("  For accessing Security Advisories, your token needs:", Colors.NC)
                print_colored("  • public_repo (or repo for private repos)", Colors.CYAN)
                print_colored("  • security_events (optional but recommended)", Colors.CYAN)
                print()
                print_colored("  📝 How to update token scopes:", Colors.YELLOW)
                print_colored("     1. Go to: https://github.com/settings/tokens", Colors.NC)
                print_colored("     2. Click on your token or create a new one", Colors.NC)
                print_colored("     3. Select these scopes:", Colors.NC)
                print_colored("        ☑ public_repo", Colors.CYAN)
                print_colored("        ☑ security_events", Colors.CYAN)
                print_colored("     4. Update token and replace in .env file", Colors.NC)
                print()

            else:
                print_colored(f"  ❌ Token validation failed: {response.status_code}", Colors.RED)
                print_colored(f"     Response: {response.text[:200]}", Colors.RED)

    except Exception as e:
        print_colored(f"  ❌ Error checking token: {str(e)}", Colors.RED)
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    asyncio.run(check_token_scopes())
