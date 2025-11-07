#!/usr/bin/env python3
"""
View scraped vulnerability data in a human-readable format.
Usage: python view_scraped_data.py <json_file>
"""

import json
import sys
from pathlib import Path


class Colors:
    """ANSI color codes for terminal output."""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'


def print_header(text: str, color: str = Colors.CYAN):
    """Print a section header."""
    print(f"\n{color}{Colors.BOLD}{'='*80}{Colors.END}")
    print(f"{color}{Colors.BOLD}{text.center(80)}{Colors.END}")
    print(f"{color}{Colors.BOLD}{'='*80}{Colors.END}\n")


def print_subheader(text: str):
    """Print a subsection header."""
    print(f"\n{Colors.BLUE}{Colors.BOLD}{text}{Colors.END}")
    print(f"{Colors.BLUE}{'-'*len(text)}{Colors.END}")


def print_field(label: str, value: any, indent: int = 0):
    """Print a labeled field."""
    spacing = "  " * indent
    if value is None or value == "" or value == []:
        value_str = f"{Colors.YELLOW}N/A{Colors.END}"
    elif isinstance(value, bool):
        value_str = f"{Colors.GREEN if value else Colors.RED}{value}{Colors.END}"
    elif isinstance(value, (int, float)):
        value_str = f"{Colors.CYAN}{value}{Colors.END}"
    else:
        value_str = str(value)

    print(f"{spacing}{Colors.BOLD}{label}:{Colors.END} {value_str}")


def display_nvd_data(data: dict):
    """Display NVD scraper data."""
    print_header("NVD DATA", Colors.BLUE)

    # Basic Information
    print_subheader("Basic Information")
    print_field("CVE ID", data.get('cve_id'))
    print_field("Description", data.get('description', 'N/A')[:200] + "..." if len(data.get('description', '')) > 200 else data.get('description'))
    print_field("Published", data.get('published_date'))
    print_field("Last Modified", data.get('last_modified_date'))

    # CVSS Scores
    print_subheader("CVSS Scores")

    # Handle both old and new data formats
    cvss_score = data.get('cvss_score')
    cvss_vector = data.get('cvss_vector')
    severity = data.get('severity')

    if cvss_score and severity:
        # Color code by severity
        if severity in ['CRITICAL', 'HIGH']:
            color = Colors.RED
        elif severity == 'MEDIUM':
            color = Colors.YELLOW
        else:
            color = Colors.GREEN

        print_field("CVSS Score", f"{color}{cvss_score} ({severity}){Colors.END}")
        if cvss_vector:
            print_field("  Vector String", cvss_vector)

    # Weaknesses (CWEs)
    print_subheader("Weaknesses (CWE)")
    cwe_id = data.get('cwe_id')
    cwe_name = data.get('cwe_name')
    if cwe_id:
        print_field("  CWE ID", cwe_id)
        print_field("  CWE Name", cwe_name)
    else:
        print_field("  CWE", "N/A")

    # Affected Product/Vendor
    print_subheader("Affected Product/Vendor")
    affected_product = data.get('affected_product')
    affected_vendor = data.get('affected_vendor')
    affected_versions = data.get('affected_versions')

    if affected_product or affected_vendor:
        if affected_vendor:
            print_field("  Vendor", affected_vendor)
        if affected_product:
            print_field("  Product", affected_product)
        if affected_versions:
            print_field("  Versions", affected_versions)
    else:
        print_field("  Affected Products", "N/A")

    # References
    print_subheader("References")
    references = data.get('references', {})

    if references:
        # References can be a dict with categories or a list
        if isinstance(references, dict):
            # Count total references
            total = sum(len(refs) for refs in references.values())
            print(f"  {Colors.CYAN}Total References: {total}{Colors.END}")

            # Show by category
            for category, urls in references.items():
                if urls:  # Only show non-empty categories
                    print(f"\n  {Colors.BOLD}{category.upper()}:{Colors.END} ({len(urls)})")
                    # Show first 5 from each category
                    for i, url in enumerate(urls[:5]):
                        print(f"    {i+1}. {url}")
                    if len(urls) > 5:
                        print(f"    {Colors.YELLOW}... and {len(urls) - 5} more{Colors.END}")
        else:
            # Old format: list of dicts
            print(f"  {Colors.CYAN}Total References: {len(references)}{Colors.END}")
            for i, ref in enumerate(references[:10]):
                url = ref.get('url', 'N/A') if isinstance(ref, dict) else ref
                print(f"  {i+1}. {url}")

            if len(references) > 10:
                print(f"  {Colors.YELLOW}... and {len(references) - 10} more references{Colors.END}")
    else:
        print_field("  References", "N/A")


def display_github_data(data: dict):
    """Display GitHub scraper data."""
    print_header("GITHUB ADVISORY DATA", Colors.HEADER)

    # Basic Information
    print_subheader("Advisory Information")
    print_field("CVE ID", data.get('cve_id'))
    print_field("GHSA ID", data.get('ghsa_id'))
    print_field("Summary", data.get('summary'))
    print_field("Severity", data.get('severity'))
    print_field("Published", data.get('published_at'))
    print_field("Updated", data.get('updated_at'))
    print_field("Withdrawn", data.get('withdrawn_at'))

    # Description
    if data.get('description'):
        print_subheader("Description")
        desc = data.get('description')
        if len(desc) > 500:
            print(f"  {desc[:500]}...")
        else:
            print(f"  {desc}")

    # Affected Packages
    print_subheader("Affected Packages")
    packages = data.get('affected_packages', [])
    if packages:
        for i, pkg in enumerate(packages):
            print(f"\n  {Colors.BOLD}Package {i+1}:{Colors.END}")
            print_field("    Name", pkg.get('name'), indent=0)
            print_field("    Ecosystem", pkg.get('ecosystem'), indent=0)
            print_field("    Vulnerable Range", pkg.get('vulnerable_range'), indent=0)
            print_field("    Patched Version", pkg.get('patched_version'), indent=0)
    else:
        print_field("  Packages", "N/A")

    # References
    print_subheader("References")
    references = data.get('references', [])
    if references:
        print(f"  {Colors.CYAN}Total References: {len(references)}{Colors.END}")
        for i, ref in enumerate(references[:10]):
            print(f"  {i+1}. {ref}")

        if len(references) > 10:
            print(f"  {Colors.YELLOW}... and {len(references) - 10} more references{Colors.END}")
    else:
        print_field("  References", "N/A")


def display_summary(data: dict):
    """Display a quick summary of the data."""
    print_header("SUMMARY", Colors.GREEN)

    nvd = data.get('nvd', {})
    github = data.get('github', {})

    cve_id = nvd.get('cve_id') or github.get('cve_id', 'N/A')
    print_field("CVE ID", cve_id)

    # Severity comparison
    nvd_severity = nvd.get('severity', 'N/A')
    nvd_score = nvd.get('cvss_score', 'N/A')
    github_severity = github.get('severity', 'N/A') if github else 'N/A'

    print_field("NVD Severity", f"{nvd_score} ({nvd_severity})")
    print_field("GitHub Severity", github_severity)

    # Data sources
    print_field("NVD Data Available", bool(nvd))
    print_field("GitHub Data Available", bool(github))

    if nvd:
        references = nvd.get('references', {})
        ref_count = sum(len(refs) for refs in references.values()) if isinstance(references, dict) else len(references)
        print_field("Total References (NVD)", ref_count)
        affected_product = nvd.get('affected_product', 'N/A')
        print_field("Affected Product (NVD)", affected_product)

    if github:
        print_field("GitHub Advisory ID", github.get('ghsa_id'))
        print_field("Affected Packages (GitHub)", len(github.get('affected_packages', [])))


def main():
    """Main function."""
    if len(sys.argv) < 2:
        # Find the most recent scraper result file
        result_files = sorted(Path('.').glob('scraper_results_*.json'),
                            key=lambda p: p.stat().st_mtime,
                            reverse=True)

        if not result_files:
            print(f"{Colors.RED}No scraper result files found.{Colors.END}")
            print(f"Usage: python {sys.argv[0]} <json_file>")
            print(f"   or: python {sys.argv[0]} scraper_results_CVE-2021-44228_*.json")
            sys.exit(1)

        json_file = result_files[0]
        print(f"{Colors.YELLOW}No file specified. Using most recent: {json_file}{Colors.END}")
    else:
        json_file = Path(sys.argv[1])

    if not json_file.exists():
        print(f"{Colors.RED}Error: File not found: {json_file}{Colors.END}")
        sys.exit(1)

    # Load the JSON data
    with open(json_file, 'r') as f:
        data = json.load(f)

    # Display the data
    display_summary(data)

    if data.get('nvd'):
        display_nvd_data(data['nvd'])

    if data.get('github'):
        display_github_data(data['github'])

    print(f"\n{Colors.GREEN}{Colors.BOLD}{'='*80}{Colors.END}")
    print(f"{Colors.GREEN}{Colors.BOLD}Data loaded from: {json_file}{Colors.END}")
    print(f"{Colors.GREEN}{Colors.BOLD}{'='*80}{Colors.END}\n")


if __name__ == '__main__':
    main()
