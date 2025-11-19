#!/usr/bin/env python3
"""
Import scraped vulnerability data from JSON files into the database.
"""

import json
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional

from sqlalchemy.exc import IntegrityError

from src.data_ingestion.knowledge_module.database import db
from src.data_ingestion.knowledge_module.models import Vulnerability
from src.utils.logging import get_logger

logger = get_logger(__name__)


class Colors:
    """ANSI color codes."""
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    END = '\033[0m'


def parse_datetime(date_str: Optional[str]) -> Optional[datetime]:
    """Parse datetime string in various formats."""
    if not date_str:
        return None

    try:
        # Try ISO format first
        return datetime.fromisoformat(date_str.replace('Z', '+00:00'))
    except:
        try:
            # Try other common formats
            return datetime.strptime(date_str, "%Y-%m-%dT%H:%M:%S.%f")
        except:
            try:
                return datetime.strptime(date_str, "%Y-%m-%d")
            except:
                return None


def import_vulnerability(data: dict) -> Optional[Vulnerability]:
    """
    Import vulnerability data from JSON into database.

    Args:
        data: Dictionary containing 'nvd' and optionally 'github' data

    Returns:
        Created Vulnerability object or None if failed
    """
    nvd_data = data.get('nvd', {})
    github_data = data.get('github', {})

    if not nvd_data:
        print(f"  {Colors.YELLOW}⚠️  No NVD data found{Colors.END}")
        return None

    cve_id = nvd_data.get('cve_id')
    if not cve_id:
        print(f"  {Colors.RED}❌ No CVE ID found{Colors.END}")
        return None

    # Create Vulnerability object
    vulnerability = Vulnerability(
        cve_id=cve_id,
        summary=nvd_data.get('summary'),
        description=nvd_data.get('description'),
        vulnerability_type=nvd_data.get('vulnerability_type'),
        cwe_id=nvd_data.get('cwe_id'),
        cwe_name=nvd_data.get('cwe_name'),
        cvss_version=nvd_data.get('cvss_version'),
        cvss_score=nvd_data.get('cvss_score'),
        cvss_vector=nvd_data.get('cvss_vector'),
        severity=nvd_data.get('severity'),
        affected_product=nvd_data.get('affected_product'),
        affected_vendor=nvd_data.get('affected_vendor'),
        affected_versions=nvd_data.get('affected_versions'),
        references=nvd_data.get('references'),
        nvd_data=nvd_data.get('nvd_data'),
        github_advisory_data=github_data if github_data else None,
        published_date=parse_datetime(nvd_data.get('published_date')),
        last_modified_date=parse_datetime(nvd_data.get('last_modified_date')),
        exploitation_status='not_attempted'
    )

    return vulnerability


def import_file(file_path: Path, session) -> bool:
    """
    Import a single JSON file into the database.

    Args:
        file_path: Path to JSON file
        session: Database session

    Returns:
        True if successful, False otherwise
    """
    try:
        # Load JSON data
        with open(file_path, 'r') as f:
            data = json.load(f)

        # Create vulnerability object
        vuln = import_vulnerability(data)
        if not vuln:
            return False

        # Add to database
        session.add(vuln)
        session.commit()

        print(f"  {Colors.GREEN}✅ Imported {vuln.cve_id}{Colors.END}")
        print(f"     Severity: {vuln.severity} (CVSS: {vuln.cvss_score})")
        print(f"     Product: {vuln.affected_product or 'N/A'}")
        return True

    except IntegrityError as e:
        session.rollback()
        # CVE already exists
        cve_id = data.get('nvd', {}).get('cve_id', 'Unknown')
        print(f"  {Colors.YELLOW}⚠️  {cve_id} already exists in database{Colors.END}")
        return False

    except Exception as e:
        session.rollback()
        print(f"  {Colors.RED}❌ Error importing {file_path.name}: {e}{Colors.END}")
        logger.exception("import_failed", file=str(file_path), error=str(e))
        return False


def main():
    """Main import function."""
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'Importing Scraped Data to Database'.center(80)}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}\n")

    # Find all scraped result files
    result_files = sorted(Path('.').glob('scraper_results_*.json'))

    if not result_files:
        print(f"{Colors.RED}❌ No scraper result files found.{Colors.END}")
        print(f"   Run: ./test_scraper.sh --save CVE-YYYY-XXXX")
        return 1

    print(f"📁 Found {len(result_files)} scraped result file(s)\n")

    # Initialize database
    try:
        print("🔧 Connecting to database...")
        db.init_db(echo=False)
        session = db.get_session()
    except Exception as e:
        print(f"{Colors.RED}❌ Database connection failed: {e}{Colors.END}")
        print(f"\n💡 Tip: Make sure PostgreSQL is running:")
        print(f"   docker ps | grep postgres")
        print(f"\n   If tables don't exist, run:")
        print(f"   python3 init_database.py")
        return 1

    # Import each file
    imported = 0
    skipped = 0

    for file_path in result_files:
        print(f"\n📄 Processing: {Colors.BOLD}{file_path.name}{Colors.END}")
        if import_file(file_path, session):
            imported += 1
        else:
            skipped += 1

    # Close connection
    session.close()
    db.close()

    # Summary
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'Import Summary'.center(80)}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'='*80}{Colors.END}\n")
    print(f"  {Colors.GREEN}✅ Imported: {imported}{Colors.END}")
    print(f"  {Colors.YELLOW}⚠️  Skipped:  {skipped}{Colors.END}")
    print(f"  📊 Total:    {imported + skipped}\n")

    return 0


if __name__ == "__main__":
    exit(main())
