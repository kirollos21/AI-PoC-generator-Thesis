#!/bin/bash
#
# AI Agentic PoC Generator - Data Scraper Test Script
# =====================================================
#
# This script tests the data scraping functionality and visualizes results
#
# Usage:
#   ./test_scraper.sh              # Test both scrapers
#   ./test_scraper.sh --nvd-only   # Test NVD scraper only
#   ./test_scraper.sh --github-only # Test GitHub scraper only
#   ./test_scraper.sh --help       # Show help
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# Print colored message
print_msg() {
    local color=$1
    shift
    echo -e "${color}$@${NC}"
}

# Show help
show_help() {
    cat << EOF
${BOLD}AI Agentic PoC Generator - Data Scraper Test Script${NC}

${BOLD}Usage:${NC}
  ./test_scraper.sh [OPTIONS] [CVE_ID]

${BOLD}Options:${NC}
  --nvd-only       Test NVD scraper only
  --github-only    Test GitHub scraper only
  --visual         Enhanced visual output
  --save           Save results to file
  --help           Show this help message

${BOLD}Examples:${NC}
  ./test_scraper.sh                        # Test both scrapers with default CVE
  ./test_scraper.sh CVE-2024-1234         # Test specific CVE
  ./test_scraper.sh --nvd-only            # Test NVD only
  ./test_scraper.sh --visual --save       # Visual mode + save results

${BOLD}Sample CVEs for Testing:${NC}
  CVE-2021-44228  - Log4Shell (famous vulnerability)
  CVE-2023-23397  - Microsoft Outlook
  CVE-2024-3094   - XZ Utils backdoor
  CVE-2017-5638   - Apache Struts 2 (Equifax breach)

${BOLD}Environment Variables:${NC}
  NVD_API_KEY      - NVD API key (optional, higher rate limit)
  GITHUB_TOKEN     - GitHub token (optional, for GitHub scraper)

${BOLD}Note:${NC}
  • Scrapers work ${GREEN}without API keys${NC} but with lower rate limits
  • NVD: 5 requests/30s (no key) vs 50 requests/30s (with key)
  • GitHub: Limited functionality without token

EOF
    exit 0
}

# Main script
main() {
    cd "$(dirname "$0")"

    # Default values
    TEST_TYPE="both"
    CVE_ID="CVE-2021-44228"  # Log4Shell - famous vulnerability
    VISUAL_MODE="False"
    SAVE_RESULTS="False"

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --help|-h)
                show_help
                ;;
            --nvd-only)
                TEST_TYPE="nvd"
                shift
                ;;
            --github-only)
                TEST_TYPE="github"
                shift
                ;;
            --visual)
                VISUAL_MODE="True"
                shift
                ;;
            --save)
                SAVE_RESULTS="True"
                shift
                ;;
            CVE-*)
                CVE_ID="$1"
                shift
                ;;
            *)
                echo "Unknown option: $1"
                show_help
                ;;
        esac
    done

    # Check if running as root
    if [ "$EUID" -eq 0 ]; then
        print_msg "$YELLOW" "⚠️  Running as root - using root's Poetry environment"
    fi

    # Run test directly with poetry
    sudo poetry run python -c "
import asyncio
import json
import sys
from datetime import datetime
from typing import Any, Dict, Optional

# Test parameters
TEST_TYPE = '$TEST_TYPE'
CVE_ID = '$CVE_ID'
VISUAL = $VISUAL_MODE
SAVE_RESULTS = $SAVE_RESULTS

# Color codes
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    MAGENTA = '\033[0;35m'
    BOLD = '\033[1m'
    NC = '\033[0m'

def print_colored(text: str, color: str = Colors.NC):
    print(f'{color}{text}{Colors.NC}')

def print_box(title: str, content: Dict[str, Any], color: str = Colors.CYAN):
    width = 76
    print_colored(f'╔{\"═\" * width}╗', color)
    title_padding = (width - len(title) - 2) // 2
    print_colored(f'║{\" \" * title_padding} {title} {\" \" * (width - title_padding - len(title) - 1)}║', color)
    print_colored(f'╠{\"═\" * width}╣', color)
    for key, value in content.items():
        if value is None:
            value = 'N/A'
        value_str = str(value)
        if len(value_str) > 60:
            value_str = value_str[:57] + '...'
        line = f'  {key}: {value_str}'
        padding = width - len(line)
        print_colored(f'║{line}{\" \" * padding}║', Colors.NC)
    print_colored(f'╚{\"═\" * width}╝', color)

async def test_nvd_scraper(cve_id: str, visual: bool = False):
    try:
        from src.data_ingestion.scrapers.nvd_scraper import NVDScraper

        print_colored(f'\n{\"─\" * 78}', Colors.BLUE)
        print_colored('🔍 Testing NVD Scraper', Colors.BOLD + Colors.BLUE)
        print_colored(f'{\"─\" * 78}\n', Colors.BLUE)

        print_colored(f'  ► Initializing NVD scraper...', Colors.CYAN)
        scraper = NVDScraper()
        await scraper.init()

        print_colored(f'  ► Fetching CVE: {cve_id}', Colors.CYAN)
        print_colored(f'  ► Rate limit: {scraper.rate_limiter.requests_per_second:.2f} req/s', Colors.YELLOW)

        start_time = datetime.now()
        data = await scraper.scrape_cve(cve_id)
        duration = (datetime.now() - start_time).total_seconds()

        await scraper.close()

        print_colored(f'\n  ✅ Success! (took {duration:.2f}s)\n', Colors.GREEN)

        if visual:
            summary_data = {
                'CVE ID': data.get('cve_id'),
                'Type': data.get('vulnerability_type'),
                'Severity': data.get('severity'),
                'CVSS': f\"{data.get('cvss_score')} ({data.get('cvss_version')})\",
                'CWE': data.get('cwe_id'),
                'Product': data.get('affected_product'),
                'Vendor': data.get('affected_vendor'),
                'Published': str(data.get('published_date', 'N/A'))[:10],
            }
            print_box('NVD DATA SUMMARY', summary_data, Colors.CYAN)

            if data.get('description'):
                print()
                print_colored('  📝 Description:', Colors.BOLD + Colors.BLUE)
                desc = data.get('description', '')
                if len(desc) > 400:
                    desc = desc[:397] + '...'
                for line in desc.split('. '):
                    if line.strip():
                        print_colored(f'     {line.strip()}.', Colors.NC)
        else:
            print_colored('  📊 Key Information:', Colors.BOLD + Colors.CYAN)
            print_colored(f\"     CVE ID:    {data.get('cve_id')}\", Colors.NC)
            print_colored(f\"     Type:      {data.get('vulnerability_type')}\", Colors.NC)
            print_colored(f\"     Severity:  {data.get('severity')} (CVSS: {data.get('cvss_score')})\", Colors.YELLOW)
            print_colored(f\"     CWE:       {data.get('cwe_id')}\", Colors.NC)
            print_colored(f\"     Product:   {data.get('affected_product')}\", Colors.NC)

        return data

    except Exception as e:
        print_colored(f'\n  ❌ Error: {str(e)}\n', Colors.RED)
        import traceback
        print_colored(traceback.format_exc(), Colors.RED)
        return None

async def test_github_scraper(cve_id: str, visual: bool = False):
    try:
        from src.data_ingestion.scrapers.github_scraper import GitHubScraper

        print_colored(f'\n{\"─\" * 78}', Colors.MAGENTA)
        print_colored('🐙 Testing GitHub Scraper', Colors.BOLD + Colors.MAGENTA)
        print_colored(f'{\"─\" * 78}\n', Colors.MAGENTA)

        print_colored(f'  ► Initializing GitHub scraper...', Colors.CYAN)
        scraper = GitHubScraper()
        await scraper.init()

        print_colored(f'  ► Searching for advisory: {cve_id}', Colors.CYAN)

        start_time = datetime.now()
        data = await scraper.scrape_advisory_by_cve(cve_id)
        duration = (datetime.now() - start_time).total_seconds()

        await scraper.close()

        if data:
            print_colored(f'\n  ✅ Advisory found! (took {duration:.2f}s)\n', Colors.GREEN)

            if visual:
                summary_data = {
                    'GHSA ID': data.get('ghsa_id'),
                    'Severity': data.get('severity'),
                    'Published': str(data.get('published_at', 'N/A'))[:10],
                    'Packages': str(len(data.get('vulnerable_packages', []))),
                }
                print_box('GITHUB ADVISORY SUMMARY', summary_data, Colors.MAGENTA)

                if data.get('summary'):
                    print()
                    print_colored('  📝 Summary:', Colors.BOLD + Colors.BLUE)
                    print_colored(f\"     {data.get('summary')}\", Colors.NC)
        else:
            print_colored(f'\n  ⚠️  No GitHub advisory found for {cve_id} (took {duration:.2f}s)', Colors.YELLOW)
            print_colored(f'     This is normal - not all CVEs have GitHub advisories\n', Colors.YELLOW)

        return data

    except Exception as e:
        print_colored(f'\n  ❌ Error: {str(e)}\n', Colors.RED)
        import traceback
        print_colored(traceback.format_exc(), Colors.RED)
        return None

async def main():
    print_colored('\n' + '═' * 78, Colors.CYAN)
    print_colored('  🔬 AI Agentic PoC Generator - Data Scraper Test', Colors.BOLD + Colors.CYAN)
    print_colored('═' * 78 + '\n', Colors.CYAN)

    print_colored(f'  Testing CVE: {Colors.BOLD}{CVE_ID}{Colors.NC}', Colors.BLUE)
    print_colored(f'  Visual Mode: {Colors.BOLD}{\"Enabled\" if VISUAL else \"Disabled\"}{Colors.NC}\n', Colors.BLUE)

    results = {}

    if TEST_TYPE in ['both', 'nvd']:
        results['nvd'] = await test_nvd_scraper(CVE_ID, VISUAL)

    if TEST_TYPE in ['both', 'github']:
        results['github'] = await test_github_scraper(CVE_ID, VISUAL)

    if SAVE_RESULTS and any(results.values()):
        filename = f'scraper_results_{CVE_ID}_{datetime.now().strftime(\"%Y%m%d_%H%M%S\")}.json'
        with open(filename, 'w') as f:
            def serialize(obj):
                if isinstance(obj, datetime):
                    return obj.isoformat()
                return obj
            json.dump(results, f, indent=2, default=serialize)
        print_colored(f'\n  💾 Results saved to: {filename}\n', Colors.GREEN)

    print_colored('\n' + '═' * 78, Colors.CYAN)
    print_colored('  📊 Test Summary', Colors.BOLD + Colors.CYAN)
    print_colored('═' * 78 + '\n', Colors.CYAN)

    if results.get('nvd'):
        print_colored('  ✅ NVD Scraper:    Success', Colors.GREEN)
    elif TEST_TYPE in ['both', 'nvd']:
        print_colored('  ❌ NVD Scraper:    Failed', Colors.RED)

    if results.get('github'):
        print_colored('  ✅ GitHub Scraper: Success (Advisory found)', Colors.GREEN)
    elif TEST_TYPE in ['both', 'github'] and results.get('github') is None:
        print_colored('  ❌ GitHub Scraper: Failed', Colors.RED)
    elif TEST_TYPE in ['both', 'github']:
        print_colored('  ⚠️  GitHub Scraper: No advisory found (normal)', Colors.YELLOW)

    print()

asyncio.run(main())
"
}

# Run main
main "$@"
