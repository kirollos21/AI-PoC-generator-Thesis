# Automated Testing Suite

This directory includes automated testing scripts that comprehensively test all components of the AI Agentic PoC Generator and generate detailed reports.

---

## 🚀 Quick Start

### Option 1: Run Full Test Suite (Recommended)

```bash
# Make script executable (first time only)
chmod +x test.sh

# Run all tests
./test.sh
```

This will:
- Test all imports
- Test configuration
- Test Docker connectivity
- Test database connectivity
- Test Redis connectivity
- Test exploit templates
- Test utilities and metrics
- Generate `test_report.txt` with detailed results

### Option 2: Quick Tests (Imports Only)

```bash
# Fast test - just verify imports work
./test.sh --quick
```

This runs in ~5 seconds and tests:
- Python version
- Core module imports
- No Docker or database required

### Option 3: Python Script Directly

```bash
# Run the Python test script directly
poetry run python run_tests.py

# Or with regular Python
python run_tests.py
```

---

## 📋 Test Files

### `run_tests.py` - Main Test Script

Comprehensive Python script that tests all components:

**Test Categories:**
1. **Module Imports** (17 tests)
   - Configuration, models, agents, scrapers, etc.

2. **Configuration** (2 tests)
   - Settings loading
   - .env file validation

3. **Docker** (2 tests)
   - Docker connectivity
   - Container listing

4. **Database** (2 tests)
   - PostgreSQL connectivity
   - pgvector extension

5. **Redis** (2 tests)
   - Connection testing
   - Set/Get operations

6. **Exploit Templates** (3 tests)
   - SQLi template
   - XSS template
   - RCE template

7. **Utilities** (2 tests)
   - Prometheus metrics
   - Python version

**Total: ~30 automated tests**

### `test.sh` - Bash Wrapper

Convenient wrapper script with:
- Colored output
- Quick test mode
- Help documentation
- Docker status checking
- Error handling

### `test_report.txt` - Generated Report

Automatically generated after running tests. Contains:
- Summary statistics (passed/failed/skipped)
- Detailed results by category
- Execution times for each test
- Error messages and stack traces
- Recommendations for fixing issues

---

## 📊 Understanding Test Results

### Test Statuses

- **✅ PASS** - Test completed successfully
- **❌ FAIL** - Test failed (see error message)
- **⏭️ SKIP** - Test skipped (usually missing Docker/API keys)

### Example Report Section

```
================================================================================
DATABASE
================================================================================
Passed: 2, Failed: 0, Skipped: 0
--------------------------------------------------------------------------------
✅ Database Connection                                      [0.234s]
   PostgreSQL Version: PostgreSQL 15.3 on x86_64-pc-linux-gnu...

✅ pgvector Extension                                       [0.012s]
   pgvector is installed
```

---

## 🎯 What Gets Tested

### Without API Keys (Free Testing)

✅ **Module Imports** - All core modules load correctly
✅ **Configuration** - Settings load from .env
✅ **Docker Access** - Can connect to Docker daemon
✅ **Database** - PostgreSQL connectivity and pgvector
✅ **Redis** - Connection and basic operations
✅ **Templates** - SQLi, XSS, RCE templates load
✅ **Metrics** - Prometheus metrics recording
✅ **Python Version** - Correct version (3.11+)

### With API Keys (Optional)

These tests are NOT included in the automated suite (to avoid costs):
- ❌ LLM API calls (OpenAI/Anthropic)
- ❌ Embedding generation
- ❌ AI-powered analysis
- ❌ Full workflow execution

For testing with API keys, see `TESTING_GUIDE.md`.

---

## 🔧 Prerequisites

### Minimum (Quick Tests)

- Python 3.11+
- Poetry dependencies installed

### Full Tests

- Python 3.11+
- Poetry dependencies installed
- **Docker running**: `docker ps`
- **Services up**: `docker-compose up -d`
- **.env configured**: Copy from `.env.example`

---

## 📖 Usage Examples

### 1. First Time Setup Verification

After installing the project:

```bash
# Quick sanity check
./test.sh --quick

# Full verification
docker-compose up -d
./test.sh
```

### 2. After Code Changes

Before committing changes:

```bash
./test.sh
cat test_report.txt  # Review results
```

### 3. Continuous Integration

In CI/CD pipelines:

```bash
#!/bin/bash
set -e

# Install dependencies
poetry install --extras api

# Run tests
poetry run python run_tests.py

# Check results
if grep -q "❌ Failed:     0" test_report.txt; then
    echo "All tests passed!"
    exit 0
else
    echo "Tests failed!"
    cat test_report.txt
    exit 1
fi
```

### 4. Debugging Failed Tests

```bash
# Run tests with more details
./test.sh

# Read the report
less test_report.txt

# Find failures
grep "FAIL" test_report.txt

# Check specific category
grep -A 20 "DATABASE" test_report.txt
```

---

## 🐛 Troubleshooting

### Issue: All tests skip

**Cause**: Docker not running or dependencies not installed

**Solution**:
```bash
# Check Docker
docker ps

# Start services
docker-compose up -d

# Reinstall dependencies
poetry install --extras api
```

### Issue: Database connection fails

**Cause**: PostgreSQL container not running

**Solution**:
```bash
# Check if postgres container is running
docker-compose ps postgres

# Start it
docker-compose up -d postgres

# Check logs
docker-compose logs postgres
```

### Issue: Redis connection fails

**Cause**: Redis container not running

**Solution**:
```bash
# Start Redis
docker-compose up -d redis

# Test connection
docker-compose exec redis redis-cli ping
# Should return: PONG
```

### Issue: Import errors

**Cause**: Dependencies not fully installed

**Solution**:
```bash
# Clear cache and reinstall
poetry cache clear pypi --all
poetry install --extras api

# Verify
poetry run python -c "import src; print('OK')"
```

### Issue: Permission denied running test.sh

**Cause**: Script not executable

**Solution**:
```bash
chmod +x test.sh
./test.sh
```

---

## 📝 Customizing Tests

### Add New Tests

Edit `run_tests.py` and add to the appropriate category:

```python
async def test_my_component(self):
    """Test my new component"""
    category = "My Component"
    print(f"\n{category}...")

    start = time.time()
    try:
        from src.my_module import MyClass
        my_obj = MyClass()
        result = my_obj.do_something()

        duration = time.time() - start
        self.report.add_result(
            category,
            "My Test",
            "PASS",
            f"Result: {result}",
            duration
        )
        print(f"  ✅ My Test")
    except Exception as e:
        duration = time.time() - start
        self.report.add_result(
            category,
            "My Test",
            "FAIL",
            f"Error: {str(e)}",
            duration
        )
        print(f"  ❌ My Test: {e}")
```

Then call it in `run_all_tests()`:

```python
async def run_all_tests(self):
    # ... existing tests ...
    await self.test_my_component()  # Add this
    # ...
```

### Modify Report Format

Edit the `generate_report()` method in `TestReport` class to change:
- Report structure
- Output format
- Summary calculations
- Recommendations

---

## 🎨 Report Output Format

The generated `test_report.txt` includes:

```
================================================================================
AI AGENTIC POC GENERATOR - AUTOMATED TEST REPORT
================================================================================
Generated: 2025-11-01 12:34:56
Total Duration: 15.42s

================================================================================
SUMMARY
================================================================================
Total Tests:   30
✅ Passed:     28 (93.3%)
❌ Failed:     0 (0.0%)
⏭️  Skipped:    2 (6.7%)

================================================================================
MODULE IMPORTS
================================================================================
Passed: 17, Failed: 0, Skipped: 0
--------------------------------------------------------------------------------
✅ Import Configuration                                     [0.123s]

✅ Import Database Models                                   [0.089s]

... (detailed results for each test)

================================================================================
RECOMMENDATIONS
================================================================================
✅ All enabled tests passed!
ℹ️  Some tests were skipped (usually due to missing API keys or Docker).
   This is normal - see TESTING_GUIDE.md for details.

For more information, see:
  - SETUP_GUIDE.md - Complete setup instructions
  - TESTING_GUIDE.md - Comprehensive testing guide
  - COMPREHENSIVE_DOCUMENTATION.md - Full technical documentation

================================================================================
```

---

## 🔗 Related Documentation

- **[SETUP_GUIDE.md](SETUP_GUIDE.md)** - Complete setup instructions
- **[TESTING_GUIDE.md](TESTING_GUIDE.md)** - Comprehensive testing guide
- **[COMPREHENSIVE_DOCUMENTATION.md](COMPREHENSIVE_DOCUMENTATION.md)** - Full technical docs
- **[README.md](README.md)** - Project overview

---

## 📊 Expected Results

### Fresh Installation

After following `SETUP_GUIDE.md`:

```
Total Tests:   30
✅ Passed:     30 (100%)
❌ Failed:     0 (0.0%)
⏭️  Skipped:    0 (0.0%)
```

### Without Docker

```
Total Tests:   30
✅ Passed:     17 (56.7%)
❌ Failed:     0 (0.0%)
⏭️  Skipped:    13 (43.3%)
```

This is normal - Docker tests will skip.

### Minimal Setup

With only `poetry install`:

```
Total Tests:   30
✅ Passed:     17 (56.7%)
❌ Failed:     0 (0.0%)
⏭️  Skipped:    13 (43.3%)
```

Imports and basic tests pass, infrastructure tests skip.

---

## ⚡ Performance

- **Quick Tests**: ~5 seconds
- **Full Tests (all passing)**: ~15-30 seconds
- **Full Tests (with skips)**: ~5-10 seconds

Times may vary based on:
- Docker container startup
- Database query performance
- Network latency
- System resources

---

## 🎯 Integration with CI/CD

### GitHub Actions

```yaml
name: Automated Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest

    services:
      postgres:
        image: pgvector/pgvector:pg15
        ports:
          - 5432:5432

      redis:
        image: redis:7-alpine
        ports:
          - 6379:6379

    steps:
      - uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'

      - name: Install dependencies
        run: |
          pip install poetry
          poetry install --extras api

      - name: Run automated tests
        run: poetry run python run_tests.py

      - name: Upload test report
        uses: actions/upload-artifact@v3
        with:
          name: test-report
          path: test_report.txt
```

---

**Last Updated**: November 1, 2025
**Version**: 1.0.0
**Status**: ✅ Ready to use
