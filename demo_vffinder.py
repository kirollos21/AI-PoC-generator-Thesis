#!/usr/bin/env python3
"""
VFFinder Analyzer Demonstration

This script demonstrates the VFFinder-based vulnerability analysis capabilities,
showing how it extracts entities from CVE descriptions and matches them with
source code to identify vulnerable functions.

VFFinder uses LLM-powered entity extraction to provide more precise analysis
compared to simple keyword matching.

Usage:
    python demo_vffinder.py                    # Analyze CVE-2019-5418 (Rails path traversal)
    python demo_vffinder.py --cve CVE-2024-XXX # Analyze a different CVE
    python demo_vffinder.py --no-source        # Analyze without source code
"""

import argparse
import os
import sys
from pathlib import Path

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

# Load environment
env_path = Path(__file__).parent / ".env"
if env_path.exists():
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                if '#' in value and not value.startswith('"'):
                    value = value.split('#')[0].strip()
                value = value.strip().strip('"').strip("'")
                os.environ[key] = value


# ANSI Colors
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    END = '\033[0m'


def print_header():
    """Print demo header."""
    print(f"""
{Colors.BOLD}{Colors.CYAN}╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║         VFFinder Analyzer Demonstration                          ║
║                                                                  ║
║    LLM-Powered Vulnerability Function Identification             ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝{Colors.END}
""")


# Sample CVE database
CVE_DATABASE = {
    "CVE-2019-5418": {
        "cve_id": "CVE-2019-5418",
        "description": """File Content Disclosure vulnerability in Action View in Ruby on Rails
allows remote attackers to read arbitrary files on the target server by crafting
a specially crafted Accept header in combination with calls to render file:.

The vulnerability exploits how Rails handles the Accept HTTP header when rendering
files. An attacker can inject path traversal sequences into the Accept header to
read sensitive files like /etc/passwd, database.yml, or secrets.yml.""",
        "vulnerability_type": "Path Traversal",
        "github_repo": "https://github.com/rails/rails",
        "vulnerable_file": "actionview/lib/action_view/template/resolver.rb",
    },
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "description": """Apache Log4j2 <=2.14.1 JNDI features used in configuration, log messages,
and parameters do not protect against attacker controlled LDAP and other JNDI related
endpoints. An attacker who can control log messages or log message parameters can execute
arbitrary code loaded from LDAP servers when message lookup substitution is enabled.""",
        "vulnerability_type": "Remote Code Execution",
        "github_repo": "https://github.com/apache/logging-log4j2",
        "vulnerable_file": "log4j-core/src/main/java/org/apache/logging/log4j/core/lookup/JndiLookup.java",
    },
}


def demo_vffinder_analysis(cve_id: str, include_source: bool = True):
    """Demonstrate VFFinder analysis (deprecated — use autonomous_pipeline.py instead)."""
    print(f"{Colors.RED}VFFinderAnalyzer has been removed. Use autonomous_pipeline.py for analysis.{Colors.END}")
    return
    # Dead code below kept for reference
    from src.agents.specialized_exploits.source_code_fetcher import SourceCodeFetcher

    # Get CVE data
    cve_data = CVE_DATABASE.get(cve_id)
    if not cve_data:
        print(f"{Colors.RED}✗ CVE {cve_id} not found in database{Colors.END}")
        return

    print(f"{Colors.BOLD}Analyzing: {Colors.CYAN}{cve_id}{Colors.END}")
    print(f"{Colors.DIM}Type: {cve_data['vulnerability_type']}{Colors.END}\n")

    # Initialize VFFinder analyzer
    print(f"{Colors.YELLOW}► Initializing VFFinder Analyzer...{Colors.END}")
    analyzer = VFFinderAnalyzer(llm_provider="anthropic")

    if not analyzer.client:
        print(f"{Colors.RED}✗ LLM not configured. Set LLM_ANTHROPIC_API_KEY in .env{Colors.END}")
        return

    print(f"{Colors.GREEN}✓ VFFinder ready (using {analyzer.model}){Colors.END}\n")

    # Fetch source code if requested
    source_code = None
    language = None

    if include_source and cve_data.get('github_repo') and cve_data.get('vulnerable_file'):
        print(f"{Colors.YELLOW}► Fetching source code from GitHub...{Colors.END}")
        try:
            fetcher = SourceCodeFetcher()
            result = fetcher.fetch_with_context(
                repo_url=cve_data['github_repo'],
                file_path=cve_data['vulnerable_file'],
                context_lines=30,
            )

            if result:
                source_code = result.get("snippet", "")
                language = result.get("language", "unknown")
                print(f"{Colors.GREEN}✓ Fetched {len(source_code)} chars of {language} code{Colors.END}\n")
            else:
                print(f"{Colors.YELLOW}⚠ Could not fetch source code{Colors.END}\n")
        except Exception as e:
            print(f"{Colors.YELLOW}⚠ Source fetch failed: {e}{Colors.END}\n")

    # Run VFFinder analysis
    print(f"{Colors.BOLD}{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}")
    print(f"{Colors.BOLD}PHASE 1: CVE Entity Extraction{Colors.END}")
    print(f"{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}\n")

    print(f"{Colors.YELLOW}► Extracting entities from CVE description...{Colors.END}")
    print(f"{Colors.DIM}  - Attack Vector (AV): How vulnerability is triggered{Colors.END}")
    print(f"{Colors.DIM}  - Root Cause (RC): Underlying security issue{Colors.END}")
    print(f"{Colors.DIM}  - Impact (IM): Exploitation consequences{Colors.END}")
    print(f"{Colors.DIM}  - Components: Vulnerable functions/classes{Colors.END}\n")

    result = analyzer.analyze(
        cve_id=cve_id,
        description=cve_data['description'],
        source_code=source_code,
        language=language,
        vulnerability_type=cve_data.get('vulnerability_type'),
    )

    # Display results
    print(f"{Colors.BOLD}{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}")
    print(f"{Colors.BOLD}ANALYSIS RESULTS{Colors.END}")
    print(f"{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}\n")

    # Basic info
    print(f"{Colors.BOLD}📊 Classification:{Colors.END}")
    print(f"   Type:       {Colors.CYAN}{result.get('vulnerability_type', 'N/A')}{Colors.END}")
    print(f"   Severity:   {result.get('severity_assessment', 'N/A')}")
    print(f"   Confidence: {Colors.GREEN}{result.get('confidence_score', 0):.0%}{Colors.END}\n")

    # VFFinder entities
    print(f"{Colors.BOLD}🎯 Attack Vector:{Colors.END}")
    attack_vector = result.get('attack_vector', 'N/A')
    for line in attack_vector.split('\n'):
        print(f"   {line}")
    print()

    print(f"{Colors.BOLD}🔍 Root Cause:{Colors.END}")
    root_cause = result.get('root_cause', 'N/A')
    for line in root_cause.split('\n'):
        print(f"   {line}")
    print()

    print(f"{Colors.BOLD}💥 Impact:{Colors.END}")
    impact = result.get('impact', 'N/A')
    for line in impact.split('\n'):
        print(f"   {line}")
    print()

    # Vulnerable components
    components = result.get('vulnerable_components', [])
    if components:
        print(f"{Colors.BOLD}🔧 Vulnerable Components:{Colors.END}")
        for comp in components[:5]:
            print(f"   • {comp}")
        print()

    # Matched functions (if source code was analyzed)
    matched_functions = result.get('matched_functions', [])
    if matched_functions:
        print(f"{Colors.BOLD}{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}")
        print(f"{Colors.BOLD}PHASE 2: Function Matching{Colors.END}")
        print(f"{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}\n")

        print(f"{Colors.BOLD}⚠️  Identified Vulnerable Functions:{Colors.END}")
        for i, func in enumerate(matched_functions[:5], 1):
            print(f"   {Colors.YELLOW}{i}.{Colors.END} {func}")
        print()

    # Exploit strategy
    print(f"{Colors.BOLD}{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}")
    print(f"{Colors.BOLD}EXPLOITATION STRATEGY{Colors.END}")
    print(f"{Colors.BLUE}═══════════════════════════════════════════════════════════{Colors.END}\n")

    strategy = result.get('exploit_strategy', 'N/A')
    for line in strategy.split('\n'):
        print(f"   {line}")
    print()

    # Input validation gaps
    gaps = result.get('input_validation_gaps', [])
    if gaps:
        print(f"{Colors.BOLD}🚨 Input Validation Gaps:{Colors.END}")
        for gap in gaps:
            print(f"   • {gap}")
        print()

    print(f"{Colors.BOLD}{Colors.GREEN}═══════════════════════════════════════════════════════════")
    print(f"✓ VFFinder Analysis Complete")
    print(f"═══════════════════════════════════════════════════════════{Colors.END}\n")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="VFFinder Analyzer Demonstration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--cve",
        default="CVE-2019-5418",
        choices=list(CVE_DATABASE.keys()),
        help="CVE ID to analyze"
    )
    parser.add_argument(
        "--no-source",
        action="store_true",
        help="Skip source code fetching (CVE description only)"
    )
    args = parser.parse_args()

    try:
        print_header()
        demo_vffinder_analysis(
            cve_id=args.cve,
            include_source=not args.no_source
        )
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}⚠ Demonstration interrupted{Colors.END}\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Colors.RED}✗ Error: {e}{Colors.END}\n")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
