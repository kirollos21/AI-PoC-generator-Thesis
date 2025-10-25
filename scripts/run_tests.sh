#!/bin/bash

# Test runner script for POC Generator
# Runs various test suites with different configurations

set -e

echo "========================================="
echo "POC Generator - Test Suite"
echo "========================================="
echo ""

# Parse arguments
TEST_TYPE="${1:-all}"
COVERAGE="${2:-true}"

run_unit_tests() {
    echo "Running unit tests..."
    if [ "$COVERAGE" = "true" ]; then
        poetry run pytest tests/unit -v --cov=src --cov-report=term-missing --cov-report=html
    else
        poetry run pytest tests/unit -v
    fi
}

run_integration_tests() {
    echo "Running integration tests..."
    poetry run pytest tests/integration -v
}

run_e2e_tests() {
    echo "Running end-to-end tests..."
    poetry run pytest tests/e2e -v --timeout=600
}

run_all_tests() {
    echo "Running all tests..."
    if [ "$COVERAGE" = "true" ]; then
        poetry run pytest -v --cov=src --cov-report=term-missing --cov-report=html
    else
        poetry run pytest -v
    fi
}

case $TEST_TYPE in
    unit)
        run_unit_tests
        ;;
    integration)
        run_integration_tests
        ;;
    e2e)
        run_e2e_tests
        ;;
    all)
        run_all_tests
        ;;
    *)
        echo "Usage: $0 [unit|integration|e2e|all] [true|false]"
        echo "  Test type: unit, integration, e2e, or all (default: all)"
        echo "  Coverage: true or false (default: true)"
        exit 1
        ;;
esac

echo ""
echo "✓ Tests complete!"
if [ "$COVERAGE" = "true" ]; then
    echo "Coverage report: htmlcov/index.html"
fi
echo ""
