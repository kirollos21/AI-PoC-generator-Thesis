# Data Scraping Guide

## 📚 Table of Contents
- [Overview](#overview)
- [Architecture](#architecture)
- [How Scraping Works](#how-scraping-works)
- [Scrapers](#scrapers)
  - [NVD Scraper](#nvd-scraper)
  - [GitHub Scraper](#github-scraper)
- [Testing Scrapers](#testing-scrapers)
- [Rate Limiting](#rate-limiting)
- [Data Flow](#data-flow)
- [Examples](#examples)

---

## Overview

The AI Agentic PoC Generator uses a multi-source data scraping system to gather comprehensive vulnerability information. The scraping system is designed with:

- **Rate limiting** - Respects API limits automatically
- **Retry logic** - Handles temporary failures gracefully
- **Data normalization** - Converts different API formats to a unified structure
- **Asynchronous** - Efficient concurrent requests
- **Error handling** - Robust exception management

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                   Data Scraping Architecture                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────────┐              ┌─────────────────┐         │
│  │  NVD Scraper    │              │ GitHub Scraper  │         │
│  │                 │              │                 │         │
│  │ • CVE Data      │              │ • Advisories    │         │
│  │ • CVSS Scores   │              │ • Source Code   │         │
│  │ • CWE Info      │              │ • Patches       │         │
│  │ • Products      │              │ • Packages      │         │
│  └────────┬────────┘              └────────┬────────┘         │
│           │                                │                  │
│           └────────────┬───────────────────┘                  │
│                        ▼                                       │
│           ┌────────────────────────┐                          │
│           │    Base Scraper        │                          │
│           │                        │                          │
│           │  • Rate Limiter        │                          │
│           │  • Retry Logic         │                          │
│           │  • HTTP Client         │                          │
│           │  • Error Handling      │                          │
│           └───────────┬────────────┘                          │
│                       ▼                                        │
│           ┌───────────────────────┐                           │
│           │  External APIs        │                           │
│           │                       │                           │
│           │  • NVD API 2.0        │                           │
│           │  • GitHub GraphQL     │                           │
│           └───────────┬───────────┘                           │
│                       ▼                                        │
│           ┌───────────────────────┐                           │
│           │  Data Normalization   │                           │
│           │  & Storage            │                           │
│           │                       │                           │
│           │  PostgreSQL Database  │                           │
│           └───────────────────────┘                           │
└─────────────────────────────────────────────────────────────────┘
```

## How Scraping Works

### Step-by-Step Process

1. **Initialization**
   ```python
   scraper = NVDScraper(api_key="optional_key")
   await scraper.init()  # Creates HTTP client
   ```

2. **Rate Limiting**
   - Before each request, the rate limiter checks timing
   - Waits if necessary to stay within limits
   - Logs wait times for debugging

3. **HTTP Request**
   - Makes async HTTP request to API
   - Includes authentication headers (API keys/tokens)
   - Handles timeouts (default: 30s)

4. **Retry Logic**
   - Retries on failure (default: 3 attempts)
   - Exponential backoff between retries
   - Different handling for different error types

5. **Data Parsing**
   - Extracts relevant fields from API response
   - Normalizes to common data structure
   - Validates extracted data

6. **Error Handling**
   - Catches and logs all exceptions
   - Raises custom exceptions with context
   - Maintains detailed error information

7. **Cleanup**
   ```python
   await scraper.close()  # Closes HTTP client
   ```

### Code Example

```python
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper

async def scrape_vulnerability(cve_id: str):
    # Initialize scraper
    scraper = NVDScraper(api_key="YOUR_API_KEY")  # Optional
    await scraper.init()

    try:
        # Scrape CVE data
        data = await scraper.scrape_cve(cve_id)

        # Data contains:
        # - cve_id
        # - summary & description
        # - vulnerability_type
        # - cvss_score & severity
        # - affected_product & vendor
        # - references
        # - published_date

        return data

    finally:
        # Always cleanup
        await scraper.close()
```

---

## Scrapers

### NVD Scraper

**Purpose**: Fetches vulnerability data from the National Vulnerability Database

**API**: NVD API 2.0
**Documentation**: https://nvd.nist.gov/developers/vulnerabilities

#### Features

- ✅ CVE descriptions and summaries
- ✅ CVSS v2/v3.0/v3.1 scores
- ✅ CWE (Common Weakness Enumeration) classification
- ✅ Affected products and vendors
- ✅ Vulnerability references
- ✅ Publication and modification dates

#### Rate Limits

| Auth Type | Rate Limit | Recommended For |
|-----------|------------|-----------------|
| No API Key | 5 req/30s | Testing, development |
| With API Key | 50 req/30s | Production use |

#### Data Structure

```python
{
    "cve_id": "CVE-2021-44228",
    "summary": "Apache Log4j2 2.0-beta9 through 2.15.0...",
    "description": "Full detailed description...",
    "vulnerability_type": "CWE-20",
    "cwe_id": "CWE-20",
    "cwe_name": "Improper Input Validation",
    "cvss_version": "3.1",
    "cvss_score": 10.0,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "severity": "CRITICAL",
    "affected_product": "log4j",
    "affected_vendor": "apache",
    "affected_versions": ["2.0-beta9", "2.15.0"],
    "references": [
        {
            "url": "https://...",
            "source": "nvd@nist.gov"
        }
    ],
    "published_date": "2021-12-10T00:00:00",
    "last_modified_date": "2024-11-21T00:00:00"
}
```

#### Usage Example

```python
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper

scraper = NVDScraper()
await scraper.init()

# Fetch single CVE
data = await scraper.scrape_cve("CVE-2021-44228")

# Access specific fields
print(f"Severity: {data['severity']}")
print(f"CVSS Score: {data['cvss_score']}")
print(f"CWE: {data['cwe_id']}")

await scraper.close()
```

### GitHub Scraper

**Purpose**: Fetches security advisories and source code from GitHub

**API**: GitHub GraphQL API v4
**Documentation**: https://docs.github.com/en/graphql

#### Features

- ✅ Security advisory details by CVE
- ✅ GHSA (GitHub Security Advisory) IDs
- ✅ Vulnerable package information
- ✅ Affected ecosystems (npm, pip, etc.)
- ✅ Severity ratings
- ✅ Source code references

#### Rate Limits

| Auth Type | Rate Limit | Recommended For |
|-----------|------------|-----------------|
| No Token | ~60 req/hour | Very limited testing |
| With Token | 5000 req/hour | Normal use |

#### Data Structure

```python
{
    "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
    "cve_id": "CVE-2021-44228",
    "summary": "Remote code execution in log4j",
    "description": "Full advisory description...",
    "severity": "CRITICAL",
    "published_at": "2021-12-10T00:00:00Z",
    "updated_at": "2024-11-21T00:00:00Z",
    "withdrawn_at": null,
    "vulnerable_packages": [
        {
            "name": "log4j-core",
            "ecosystem": "MAVEN",
            "vulnerable_version_range": ">= 2.0-beta9, < 2.15.0"
        }
    ],
    "references": [
        {"url": "https://github.com/advisories/GHSA-..."}
    ]
}
```

#### Usage Example

```python
from src.data_ingestion.scrapers.github_scraper import GitHubScraper

scraper = GitHubScraper(github_token="YOUR_TOKEN")
await scraper.init()

# Search for advisory by CVE
advisory = await scraper.scrape_advisory_by_cve("CVE-2021-44228")

if advisory:
    print(f"GHSA ID: {advisory['ghsa_id']}")
    print(f"Packages: {len(advisory['vulnerable_packages'])}")

await scraper.close()
```

---

## Testing Scrapers

### Using the Test Script

We've created a comprehensive test script that demonstrates scraping functionality with beautiful visualization.

#### Basic Usage

```bash
# Test both scrapers with default CVE (Log4Shell)
sudo ./test_scraper.sh

# Test specific CVE
sudo ./test_scraper.sh CVE-2024-1234

# Test with enhanced visual output
sudo ./test_scraper.sh --visual

# Save results to JSON file
sudo ./test_scraper.sh --save
```

#### Advanced Options

```bash
# Test NVD scraper only
sudo ./test_scraper.sh --nvd-only

# Test GitHub scraper only
sudo ./test_scraper.sh --github-only

# Combine options
sudo ./test_scraper.sh --visual --save --nvd-only CVE-2021-44228

# Show help
./test_scraper.sh --help
```

### Sample CVEs for Testing

| CVE ID | Name | Severity | Description |
|--------|------|----------|-------------|
| CVE-2021-44228 | Log4Shell | CRITICAL | Apache Log4j RCE vulnerability |
| CVE-2024-3094 | XZ Backdoor | HIGH | XZ Utils supply chain attack |
| CVE-2023-23397 | Outlook | CRITICAL | Microsoft Outlook elevation of privilege |
| CVE-2017-5638 | Struts2 | HIGH | Apache Struts2 RCE (Equifax breach) |
| CVE-2014-0160 | Heartbleed | HIGH | OpenSSL information disclosure |

### Example Output

```
══════════════════════════════════════════════════════════════════════════════
  🔬 AI Agentic PoC Generator - Data Scraper Test
══════════════════════════════════════════════════════════════════════════════

  Testing CVE: CVE-2021-44228
  Visual Mode: Enabled

──────────────────────────────────────────────────────────────────────────────
🔍 Testing NVD Scraper
──────────────────────────────────────────────────────────────────────────────

  ► Initializing NVD scraper...
  ► Fetching CVE: CVE-2021-44228
  ► Rate limit: 0.17 req/s

  ✅ Success! (took 6.20s)

╔════════════════════════════════════════════════════════════════════════════╗
║                              NVD DATA SUMMARY                               ║
╠════════════════════════════════════════════════════════════════════════════╣
║  CVE ID: CVE-2021-44228                                                    ║
║  Type: CWE-20                                                              ║
║  Severity: CRITICAL                                                        ║
║  CVSS: 10.0 (3.1)                                                          ║
║  CWE: CWE-20                                                               ║
║  Product: log4j                                                            ║
║  Vendor: apache                                                            ║
║  Published: 2021-12-10                                                     ║
╚════════════════════════════════════════════════════════════════════════════╝
```

---

## Rate Limiting

### How It Works

The rate limiter uses a simple time-based algorithm:

```python
class RateLimiter:
    def __init__(self, requests_per_second: float):
        self.min_interval = 1.0 / requests_per_second
        self.last_request_time = None

    async def acquire(self):
        if self.last_request_time:
            elapsed = (datetime.now() - self.last_request_time).total_seconds()
            if elapsed < self.min_interval:
                wait_time = self.min_interval - elapsed
                await asyncio.sleep(wait_time)

        self.last_request_time = datetime.now()
```

### Configuration

Rate limits are configured per scraper:

```python
# NVD Scraper
# With API key: 50 req/30s = 1.67 req/s
# Without key: 5 req/30s = 0.17 req/s

# GitHub Scraper
# With token: 5000 req/hour = 1.39 req/s
# Without: 60 req/hour = 0.017 req/s
```

### Best Practices

1. **Always use API keys/tokens** for production
2. **Respect rate limits** - don't try to bypass them
3. **Handle rate limit errors** - they include retry-after headers
4. **Batch requests** when possible
5. **Cache results** to avoid duplicate requests

---

## Data Flow

### Complete Workflow

```
1. User Request
   ↓
2. Orchestrator receives CVE ID
   ↓
3. Scraper Agent activated
   ↓
4. NVD Scraper fetches CVE data
   ├─ Rate limit check
   ├─ HTTP request to NVD API
   ├─ Parse response
   └─ Normalize data
   ↓
5. GitHub Scraper fetches advisory (optional)
   ├─ Rate limit check
   ├─ GraphQL query to GitHub
   ├─ Parse response
   └─ Normalize data
   ↓
6. Data merged and validated
   ↓
7. Stored in PostgreSQL database
   ├─ Vulnerability table
   ├─ References table
   └─ Metadata table
   ↓
8. Data available for analysis
```

### Database Integration

Scraped data is stored in the database:

```sql
-- Vulnerabilities table
CREATE TABLE vulnerabilities (
    id SERIAL PRIMARY KEY,
    cve_id VARCHAR(50) UNIQUE NOT NULL,
    summary TEXT,
    description TEXT,
    vulnerability_type VARCHAR(100),
    cwe_id VARCHAR(50),
    cvss_score NUMERIC(3,1),
    severity VARCHAR(20),
    affected_product VARCHAR(500),
    nvd_data JSONB,  -- Complete raw NVD response
    github_data JSONB,  -- Complete raw GitHub response
    created_at TIMESTAMP DEFAULT NOW()
);
```

---

## Examples

### Example 1: Scrape and Store CVE

```python
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
from src.data_ingestion.knowledge_module.repository import VulnerabilityRepository
from src.data_ingestion.knowledge_module.database import get_db

async def scrape_and_store(cve_id: str):
    # Initialize scraper
    scraper = NVDScraper()
    await scraper.init()

    # Fetch data
    data = await scraper.scrape_cve(cve_id)

    # Store in database
    async with get_db() as db:
        repo = VulnerabilityRepository(db)
        vuln = await repo.create(data)
        await db.commit()

    await scraper.close()
    return vuln
```

### Example 2: Scrape Multiple CVEs

```python
async def scrape_multiple(cve_ids: list[str]):
    scraper = NVDScraper()
    await scraper.init()

    results = []
    for cve_id in cve_ids:
        try:
            data = await scraper.scrape_cve(cve_id)
            results.append(data)

            # Rate limiter handles delays automatically
            # No need to add manual sleep()

        except Exception as e:
            print(f"Failed to scrape {cve_id}: {e}")

    await scraper.close()
    return results
```

### Example 3: Combine NVD + GitHub Data

```python
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
from src.data_ingestion.scrapers.github_scraper import GitHubScraper

async def scrape_comprehensive(cve_id: str):
    # Initialize both scrapers
    nvd = NVDScraper()
    github = GitHubScraper()

    await nvd.init()
    await github.init()

    # Fetch from both sources
    nvd_data = await nvd.scrape_cve(cve_id)
    github_data = await github.scrape_advisory_by_cve(cve_id)

    # Merge data
    combined = {
        **nvd_data,
        "github_advisory": github_data,
    }

    # Cleanup
    await nvd.close()
    await github.close()

    return combined
```

### Example 4: Handle Errors Gracefully

```python
from src.utils.exceptions import NVDAPIException, DataParseException

async def safe_scrape(cve_id: str):
    scraper = NVDScraper()
    await scraper.init()

    try:
        data = await scraper.scrape_cve(cve_id)
        return {"success": True, "data": data}

    except NVDAPIException as e:
        # API error (network, rate limit, etc.)
        return {
            "success": False,
            "error": "API Error",
            "details": str(e)
        }

    except DataParseException as e:
        # CVE not found or parsing failed
        return {
            "success": False,
            "error": "Parse Error",
            "details": str(e)
        }

    finally:
        await scraper.close()
```

---

## Performance Tips

### 1. Reuse Scraper Instances

```python
# ❌ Bad - creates new client for each request
for cve_id in cve_ids:
    scraper = NVDScraper()
    await scraper.init()
    data = await scraper.scrape_cve(cve_id)
    await scraper.close()

# ✅ Good - reuses same client
scraper = NVDScraper()
await scraper.init()
for cve_id in cve_ids:
    data = await scraper.scrape_cve(cve_id)
await scraper.close()
```

### 2. Use Concurrent Requests (Carefully)

```python
# Respect rate limits when using concurrency
async def scrape_concurrent(cve_ids: list[str]):
    scraper = NVDScraper()
    await scraper.init()

    # Create tasks
    tasks = [scraper.scrape_cve(cve_id) for cve_id in cve_ids]

    # Wait for all (rate limiter handles delays)
    results = await asyncio.gather(*tasks, return_exceptions=True)

    await scraper.close()
    return results
```

### 3. Cache Results

```python
from functools import lru_cache

@lru_cache(maxsize=1000)
async def cached_scrape(cve_id: str):
    scraper = NVDScraper()
    await scraper.init()
    data = await scraper.scrape_cve(cve_id)
    await scraper.close()
    return data
```

---

## Troubleshooting

### Common Issues

#### 1. Rate Limit Errors

```
Error: 429 Too Many Requests
```

**Solution**:
- Add API key/token
- Reduce request frequency
- Check rate limiter configuration

#### 2. CVE Not Found

```
DataParseException: CVE not found in NVD
```

**Solution**:
- Verify CVE ID format (CVE-YYYY-NNNNN)
- CVE might be too recent (not yet in NVD)
- Check if CVE exists at https://nvd.nist.gov

#### 3. Network Timeouts

```
TimeoutError: Request timed out after 30s
```

**Solution**:
- Increase timeout in scraper configuration
- Check network connectivity
- Try again later (API might be slow)

#### 4. Authentication Errors

```
GitHubAPIException: 401 Unauthorized
```

**Solution**:
- Verify API key/token is correct
- Check token hasn't expired
- Ensure token has required permissions

---

## Additional Resources

- **NVD API Documentation**: https://nvd.nist.gov/developers
- **GitHub GraphQL API**: https://docs.github.com/graphql
- **Project Documentation**: See COMPREHENSIVE_DOCUMENTATION.md
- **Testing Guide**: See TESTING_GUIDE.md

---

**📝 Note**: This scraping system is designed for security research and educational purposes. Always respect API terms of service and rate limits.
