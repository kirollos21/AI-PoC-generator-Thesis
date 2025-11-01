#!/bin/bash
#
# AI Agentic PoC Generator - Test Runner
# =====================================
#
# This script runs automated tests and generates a report.
#
# Usage:
#   ./test.sh              # Run all tests
#   ./test.sh --quick      # Run quick tests only (no Docker/DB required)
#   ./test.sh --help       # Show help
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Print colored message
print_msg() {
    local color=$1
    shift
    echo -e "${color}$@${NC}"
}

# Print banner
print_banner() {
    echo "================================================================================"
    echo "$@"
    echo "================================================================================"
}

# Show help
show_help() {
    cat << EOF
AI Agentic PoC Generator - Test Runner

Usage:
  ./test.sh [OPTIONS]

Options:
  --quick      Run quick tests only (no Docker/DB required)
  --help       Show this help message

Examples:
  ./test.sh                # Run full test suite
  ./test.sh --quick        # Run quick import tests only

Output:
  - Console output with test results
  - Detailed report in test_report.txt

For more information, see TESTING_GUIDE.md
EOF
}

# Quick tests (imports only)
run_quick_tests() {
    print_banner "Running Quick Tests (Imports Only)"

    poetry run python -c "
import sys
print('Testing Python version...')
version = sys.version_info
print(f'  ✅ Python {version.major}.{version.minor}.{version.micro}')

print('\nTesting core imports...')
try:
    from src.config.settings import get_settings
    print('  ✅ Configuration')

    from src.data_ingestion.knowledge_module.models import Vulnerability
    print('  ✅ Database Models')

    from src.communication.message_broker import MessageBroker
    print('  ✅ Message Broker')

    from src.orchestration.orchestrator import Orchestrator
    print('  ✅ Orchestrator')

    from src.agents.generator_agent import GeneratorAgent
    print('  ✅ Generator Agent')

    print('\n✅ All quick tests passed!')
    print('\nFor full testing, run: ./test.sh')

except Exception as e:
    print(f'\n❌ Import failed: {e}')
    print('\nTroubleshooting:')
    print('  1. Run: poetry install --extras api')
    print('  2. Check that installation completed successfully')
    sys.exit(1)
"
}

# Full test suite
run_full_tests() {
    print_banner "Running Full Automated Test Suite"

    # Check if Docker is running
    if ! docker ps > /dev/null 2>&1; then
        print_msg "$YELLOW" "⚠️  Warning: Docker is not running"
        print_msg "$YELLOW" "   Some tests will be skipped"
        print_msg "$YELLOW" "   To enable all tests: docker-compose up -d"
        echo ""
    fi

    # Run the automated test suite
    print_msg "$BLUE" "Starting tests..."
    echo ""

    poetry run python run_tests.py

    # Check if report was generated
    if [ -f "test_report.txt" ]; then
        echo ""
        print_msg "$GREEN" "✅ Test report generated: test_report.txt"
        echo ""
        print_msg "$BLUE" "Quick summary:"
        grep -A 5 "^SUMMARY" test_report.txt || echo "Report format changed"
    else
        print_msg "$RED" "❌ Test report not generated"
        exit 1
    fi
}

# Main script logic
main() {
    # Change to script directory
    cd "$(dirname "$0")"

    # Parse arguments
    case "${1:-}" in
        --help|-h)
            show_help
            exit 0
            ;;
        --quick)
            run_quick_tests
            exit 0
            ;;
        "")
            run_full_tests
            exit 0
            ;;
        *)
            print_msg "$RED" "Unknown option: $1"
            echo ""
            show_help
            exit 1
            ;;
    esac
}

# Run main function
main "$@"
