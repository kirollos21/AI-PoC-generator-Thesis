#!/bin/bash
#
# AI Agentic PoC Generator - Database Viewer
# ===========================================
#
# This script shows PostgreSQL database contents with visualization
#
# Usage:
#   ./show_database.sh                  # Show overview
#   ./show_database.sh --tables         # List all tables
#   ./show_database.sh --vulnerabilities # Show vulnerabilities
#   ./show_database.sh --stats          # Show statistics
#   ./show_database.sh --recent         # Show recent entries
#   ./show_database.sh --search CVE-ID  # Search for specific CVE
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m'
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
${BOLD}AI Agentic PoC Generator - Database Viewer${NC}

${BOLD}Usage:${NC}
  ./show_database.sh [OPTIONS] [CVE_ID]

${BOLD}Options:${NC}
  --overview           Show database overview (default)
  --tables             List all tables with row counts
  --vulnerabilities    Show all vulnerabilities
  --stats              Show database statistics
  --recent             Show recent entries
  --search CVE-ID      Search for specific CVE
  --schema             Show table schemas
  --help               Show this help message

${BOLD}Examples:${NC}
  ./show_database.sh                        # Overview
  ./show_database.sh --vulnerabilities      # List all CVEs
  ./show_database.sh --recent               # Recent entries
  ./show_database.sh --search CVE-2021-44228  # Find specific CVE
  ./show_database.sh --stats                # Statistics

${BOLD}Database Info:${NC}
  Host: localhost
  Port: 5432
  Database: poc_generator
  Tables: vulnerabilities, source_code, exploit_attempts, reports, audit_logs

EOF
    exit 0
}

# Check if PostgreSQL is running
check_postgres() {
    if ! docker ps | grep -q poc-generator-postgres; then
        print_msg "$RED" "❌ PostgreSQL is not running!"
        print_msg "$YELLOW" "   Start it with: docker compose up -d"
        exit 1
    fi
}

# Execute SQL query
execute_sql() {
    local query=$1
    docker exec poc-generator-postgres psql -U postgres -d poc_generator -c "$query" 2>/dev/null || {
        print_msg "$RED" "❌ Failed to execute query"
        print_msg "$YELLOW" "   Make sure database is initialized"
        return 1
    }
}

# Show database overview
show_overview() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  📊 PostgreSQL Database Overview"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    # Database connection info
    print_msg "$BLUE" "📌 Database Information:"
    execute_sql "SELECT version();" | head -3 | tail -1

    echo ""
    print_msg "$BLUE" "📊 Table Statistics:"
    echo ""

    # Python script to show colored table stats
    sudo poetry run python -c "
import asyncio
from sqlalchemy import text
from src.data_ingestion.knowledge_module.database import get_async_session

async def show_stats():
    tables = [
        ('vulnerabilities', 'Vulnerability Records'),
        ('source_code', 'Source Code Samples'),
        ('exploit_attempts', 'Exploit Attempts'),
        ('reports', 'Generated Reports'),
        ('audit_logs', 'Audit Log Entries')
    ]

    async with get_async_session() as session:
        print(f'  {\"Table Name\":<25} {\"Description\":<25} {\"Count\":<10}')
        print(f'  {\"-\" * 70}')

        for table_name, description in tables:
            try:
                result = await session.execute(text(f'SELECT COUNT(*) FROM {table_name}'))
                count = result.scalar()
                status = '✅' if count > 0 else '⚪'
                print(f'  {status} {table_name:<23} {description:<25} {count:<10}')
            except Exception as e:
                print(f'  ❌ {table_name:<23} {description:<25} {\"N/A\":<10}')

asyncio.run(show_stats())
" 2>/dev/null || {
        print_msg "$YELLOW" "  ⚠️  Unable to fetch table statistics"
        print_msg "$YELLOW" "     Database might not be initialized yet"
    }

    echo ""
}

# List all tables
show_tables() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  📋 Database Tables"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    execute_sql "SELECT tablename, schemaname FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;" || return 1

    echo ""
}

# Show vulnerabilities
show_vulnerabilities() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  🔓 Vulnerabilities in Database"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    sudo poetry run python -c "
import asyncio
from sqlalchemy import select, desc
from src.data_ingestion.knowledge_module.database import get_async_session
from src.data_ingestion.knowledge_module.models import Vulnerability

async def show_vulns():
    async with get_async_session() as session:
        result = await session.execute(
            select(Vulnerability)
            .order_by(desc(Vulnerability.created_at))
            .limit(20)
        )
        vulns = result.scalars().all()

        if not vulns:
            print('  ⚠️  No vulnerabilities in database yet')
            print('     Run: sudo ./test_scraper.sh --save')
            return

        print(f'  {\"CVE ID\":<18} {\"Type\":<12} {\"Severity\":<10} {\"CVSS\":<6} {\"Product\":<20}')
        print(f'  {\"-\" * 78}')

        for v in vulns:
            severity_color = ''
            if v.severity == 'CRITICAL':
                severity_color = '\033[0;31m'  # Red
            elif v.severity == 'HIGH':
                severity_color = '\033[1;33m'  # Yellow
            elif v.severity == 'MEDIUM':
                severity_color = '\033[0;33m'  # Orange
            else:
                severity_color = '\033[0;32m'  # Green

            product = v.affected_product or 'N/A'
            if len(product) > 18:
                product = product[:15] + '...'

            vuln_type = v.vulnerability_type or 'N/A'
            if len(vuln_type) > 10:
                vuln_type = vuln_type[:10]

            print(f'  {v.cve_id:<18} {vuln_type:<12} {severity_color}{v.severity or \"N/A\":<10}\033[0m {v.cvss_score or 0.0:<6.1f} {product:<20}')

        print(f'\n  Total: {len(vulns)} vulnerabilities shown')

asyncio.run(show_vulns())
" 2>/dev/null || {
        print_msg "$YELLOW" "  ⚠️  Unable to fetch vulnerabilities"
    }

    echo ""
}

# Show statistics
show_stats() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  📈 Database Statistics"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    sudo poetry run python -c "
import asyncio
from sqlalchemy import select, func, text
from src.data_ingestion.knowledge_module.database import get_async_session
from src.data_ingestion.knowledge_module.models import Vulnerability

async def show_statistics():
    async with get_async_session() as session:
        # Total count
        result = await session.execute(select(func.count(Vulnerability.id)))
        total = result.scalar()

        print(f'  📊 Total Vulnerabilities: {total}')
        print()

        if total == 0:
            print('  ⚠️  No data in database yet')
            return

        # Severity breakdown
        print('  🎯 By Severity:')
        result = await session.execute(
            select(Vulnerability.severity, func.count(Vulnerability.id))
            .group_by(Vulnerability.severity)
            .order_by(func.count(Vulnerability.id).desc())
        )
        for severity, count in result:
            severity_name = severity or 'UNKNOWN'
            bar_length = int((count / total) * 30)
            bar = '█' * bar_length
            percentage = (count / total) * 100
            print(f'     {severity_name:<10} {bar:<30} {count:>4} ({percentage:>5.1f}%)')

        print()

        # Top CWE types
        print('  🔍 Top CWE Types:')
        result = await session.execute(
            select(Vulnerability.cwe_id, func.count(Vulnerability.id))
            .where(Vulnerability.cwe_id.isnot(None))
            .group_by(Vulnerability.cwe_id)
            .order_by(func.count(Vulnerability.id).desc())
            .limit(5)
        )
        for cwe, count in result:
            print(f'     {cwe:<15} {count:>4} vulnerabilities')

        print()

        # Top vendors
        print('  🏢 Top Vendors:')
        result = await session.execute(
            select(Vulnerability.affected_vendor, func.count(Vulnerability.id))
            .where(Vulnerability.affected_vendor.isnot(None))
            .group_by(Vulnerability.affected_vendor)
            .order_by(func.count(Vulnerability.id).desc())
            .limit(5)
        )
        for vendor, count in result:
            vendor_name = vendor or 'Unknown'
            if len(vendor_name) > 20:
                vendor_name = vendor_name[:17] + '...'
            print(f'     {vendor_name:<20} {count:>4} vulnerabilities')

asyncio.run(show_statistics())
" 2>/dev/null || {
        print_msg "$YELLOW" "  ⚠️  Unable to fetch statistics"
    }

    echo ""
}

# Show recent entries
show_recent() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  🕐 Recent Database Entries"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    sudo poetry run python -c "
import asyncio
from sqlalchemy import select, desc
from src.data_ingestion.knowledge_module.database import get_async_session
from src.data_ingestion.knowledge_module.models import Vulnerability

async def show_recent_entries():
    async with get_async_session() as session:
        result = await session.execute(
            select(Vulnerability)
            .order_by(desc(Vulnerability.created_at))
            .limit(10)
        )
        vulns = result.scalars().all()

        if not vulns:
            print('  ⚠️  No entries in database')
            return

        print('  Most Recent Entries:\n')

        for i, v in enumerate(vulns, 1):
            severity_icon = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': '🟢',
            }.get(v.severity, '⚪')

            print(f'  {i}. {severity_icon} {v.cve_id}')
            print(f'     Severity: {v.severity or \"N/A\"} (CVSS: {v.cvss_score or \"N/A\"})')
            print(f'     Product: {v.affected_product or \"N/A\"}')
            print(f'     Added: {v.created_at.strftime(\"%Y-%m-%d %H:%M:%S\") if v.created_at else \"N/A\"}')
            print()

asyncio.run(show_recent_entries())
" 2>/dev/null || {
        print_msg "$YELLOW" "  ⚠️  Unable to fetch recent entries"
    }

    echo ""
}

# Search for specific CVE
search_cve() {
    local cve_id=$1

    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  🔍 Search Results for: $cve_id"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    sudo poetry run python -c "
import asyncio
from sqlalchemy import select
from src.data_ingestion.knowledge_module.database import get_async_session
from src.data_ingestion.knowledge_module.models import Vulnerability

async def search_vulnerability():
    cve_id = '$cve_id'

    async with get_async_session() as session:
        result = await session.execute(
            select(Vulnerability).where(Vulnerability.cve_id == cve_id)
        )
        vuln = result.scalar_one_or_none()

        if not vuln:
            print(f'  ❌ CVE {cve_id} not found in database')
            print()
            print(f'  💡 To add it, run:')
            print(f'     sudo ./test_scraper.sh --save {cve_id}')
            return

        print(f'  ✅ Found: {vuln.cve_id}\n')

        # Display details in a nice box
        print('  ╔════════════════════════════════════════════════════════════════════╗')
        print(f'  ║  CVE ID:        {vuln.cve_id:<50} ║')
        print(f'  ║  Type:          {(vuln.vulnerability_type or \"N/A\"):<50} ║')
        print(f'  ║  Severity:      {(vuln.severity or \"N/A\"):<50} ║')
        print(f'  ║  CVSS Score:    {(str(vuln.cvss_score) if vuln.cvss_score else \"N/A\"):<50} ║')
        print(f'  ║  CWE:           {(vuln.cwe_id or \"N/A\"):<50} ║')
        print(f'  ║  Product:       {((vuln.affected_product or \"N/A\")[:50]):<50} ║')
        print(f'  ║  Vendor:        {((vuln.affected_vendor or \"N/A\")[:50]):<50} ║')
        print(f'  ║  Published:     {(str(vuln.published_date)[:10] if vuln.published_date else \"N/A\"):<50} ║')
        print('  ╚════════════════════════════════════════════════════════════════════╝')

        if vuln.summary:
            print(f'\n  📝 Summary:')
            summary = vuln.summary
            if len(summary) > 300:
                summary = summary[:297] + '...'
            # Word wrap at 70 characters
            words = summary.split()
            line = '     '
            for word in words:
                if len(line) + len(word) + 1 > 70:
                    print(line)
                    line = '     ' + word
                else:
                    line += ' ' + word if line != '     ' else word
            if line != '     ':
                print(line)

asyncio.run(search_vulnerability())
" 2>/dev/null || {
        print_msg "$YELLOW" "  ⚠️  Unable to search database"
    }

    echo ""
}

# Show table schema
show_schema() {
    print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
    print_msg "$BOLD$CYAN" "  📐 Table Schemas"
    print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

    print_msg "$BLUE" "Vulnerabilities Table:"
    execute_sql "\d vulnerabilities" | head -30

    echo ""
}

# Main script
main() {
    cd "$(dirname "$0")"

    # Check if PostgreSQL is running
    check_postgres

    # Parse arguments
    case "${1:-}" in
        --help|-h)
            show_help
            ;;
        --tables)
            show_tables
            ;;
        --vulnerabilities)
            show_vulnerabilities
            ;;
        --stats)
            show_stats
            ;;
        --recent)
            show_recent
            ;;
        --search)
            if [ -z "$2" ]; then
                print_msg "$RED" "❌ Please provide a CVE ID"
                echo "   Usage: ./show_database.sh --search CVE-2021-44228"
                exit 1
            fi
            search_cve "$2"
            ;;
        --schema)
            show_schema
            ;;
        --overview|"")
            show_overview
            ;;
        *)
            print_msg "$RED" "Unknown option: $1"
            show_help
            ;;
    esac
}

# Run main
main "$@"
