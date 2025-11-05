# Features You Can Test WITHOUT LLMs

This document lists all features in the AI Agentic PoC Generator that work **without LLM API keys**.

## Quick Start

Run the comprehensive interactive demo:
```bash
poetry run python demo_without_llm.py
```

---

## 1. 🔍 Data Ingestion & Scraping

**What it does:** Fetches vulnerability data from NVD and GitHub Security Advisories

**Test commands:**
```bash
# Test both scrapers with visual output
./test_scraper.sh --visual CVE-2021-44228

# Test NVD only
./test_scraper.sh --nvd-only --visual CVE-2021-44228

# Test GitHub only
./test_scraper.sh --github-only --visual CVE-2021-44228

# Validate API tokens
poetry run python test_api_tokens.py

# Check GitHub rate limits
poetry run python check_github_rate_limit.py

# Check GitHub token scopes
poetry run python check_github_token_scopes.py
```

**What you'll see:**
- Real-time scraping of CVE data
- CVSS scores, severity ratings, CWE IDs
- Affected products and versions
- Security advisories and patches
- Rate limit information

---

## 2. 💽 Database Operations

**What it does:** Stores and queries vulnerability data in PostgreSQL

**Test commands:**
```bash
# Visual database browser
./show_database.sh

# View all tables
poetry run python -c "
from src.db.models import Base
print('Tables:', [t.name for t in Base.metadata.sorted_tables])
"

# Query vulnerabilities
poetry run python -c "
from src.db.repository import VulnerabilityRepository
import asyncio

async def show():
    repo = VulnerabilityRepository()
    vulns = await repo.list_all(limit=10)
    for v in vulns:
        print(f'{v.cve_id}: {v.severity} - {v.description[:50]}...')

asyncio.run(show())
"
```

**What you'll see:**
- Database schema visualization
- Stored CVE records
- Exploit templates
- Execution results
- pgvector embeddings

---

## 3. 🐳 Docker Environment Management

**What it does:** Manages Docker containers for exploit testing environments

**Test commands:**
```bash
# View Docker info and containers
poetry run python -c "
from src.environment.docker_manager import DockerManager
import asyncio

async def test():
    dm = DockerManager()
    info = await dm.get_info()
    print('Docker Version:', info['ServerVersion'])
    print('Containers:', info['Containers'])

    containers = await dm.list_containers(all=True)
    for c in containers:
        print(f'  {c[\"Names\"][0]}: {c[\"State\"]}')

asyncio.run(test())
"

# List images
poetry run python -c "
from src.environment.docker_manager import DockerManager
import asyncio

async def test():
    dm = DockerManager()
    images = await dm.list_images()
    for img in images:
        print(f'{img[\"RepoTags\"][0] if img.get(\"RepoTags\") else \"<none>\"}: {img[\"Size\"] / 1e6:.1f}MB')

asyncio.run(test())
"
```

**What you'll see:**
- Docker system information
- Running/stopped containers
- Available images
- Container resource usage

---

## 4. 📝 Exploit Templates

**What it does:** Provides pre-built exploit templates for common vulnerability types

**Test commands:**
```bash
# List all templates
poetry run python -c "
from src.exploit_generation.templates import TemplateManager

tm = TemplateManager()
templates = tm.list_templates()
print('Available Templates:', templates)

for name in templates:
    t = tm.get_template(name)
    print(f'\n{name}:')
    print(f'  Type: {t.metadata[\"vulnerability_type\"]}')
    print(f'  Containers: {len(t.containers)}')
    print(f'  Files: {len(t.files)}')
    print(f'  Description: {t.metadata.get(\"description\", \"N/A\")}')
"

# View specific template
poetry run python -c "
from src.exploit_generation.templates import TemplateManager

tm = TemplateManager()
sqli = tm.get_template('sqli')

print('SQLi Template:')
print(f'  Containers: {[c[\"name\"] for c in sqli.containers]}')
print(f'  Networks: {sqli.networks}')
print(f'  Volumes: {sqli.volumes}')
"
```

**What you'll see:**
- SQLi exploit template
- XSS exploit template
- RCE exploit template
- Docker compose configurations
- Test scripts
- Vulnerable application setups

---

## 5. 🧪 Automated Test Suite

**What it does:** Runs comprehensive tests on all components

**Test commands:**
```bash
# Quick tests (2-5 seconds)
./test.sh

# Full test suite with detailed report
poetry run python run_tests.py

# View test report
cat test_report.txt
```

**What you'll see:**
- Module import tests (17 tests)
- Configuration validation (2 tests)
- Docker connectivity (2 tests)
- Database tests (2 tests)
- Redis tests (2 tests)
- Template validation (3 tests)
- Success/failure rates
- Execution times

---

## 6. 📨 Redis Message Broker

**What it does:** Handles inter-agent communication via pub/sub

**Test commands:**
```bash
# Test pub/sub
poetry run python -c "
from src.message_broker.redis_broker import RedisMessageBroker
import asyncio

async def test():
    broker = RedisMessageBroker()
    await broker.connect()

    # Publish
    await broker.publish('test_channel', {
        'action': 'vulnerability_found',
        'cve_id': 'CVE-2021-44228',
        'severity': 'CRITICAL'
    })
    print('✅ Published message')

    # Subscribe
    async def handler(msg):
        print(f'📨 Received: {msg}')

    await broker.subscribe('test_channel', handler)
    await broker.publish('test_channel', {'test': 'data'})

    await asyncio.sleep(1)
    await broker.disconnect()

asyncio.run(test())
"
```

**What you'll see:**
- Message publishing
- Message subscription
- Channel-based routing
- Async message handling

---

## 7. 📊 Metrics & Monitoring

**What it does:** Tracks system performance and success rates

**Test commands:**
```bash
# Record and view metrics
poetry run python -c "
from src.monitoring.metrics import metrics_collector

# Record some metrics
metrics_collector.record_poc_generation('CVE-2021-44228', success=True, duration=5.2)
metrics_collector.record_poc_generation('CVE-2023-1234', success=False, duration=2.1)
metrics_collector.record_exploit_validation('CVE-2021-44228', True, 'sqli')

# Get summary
summary = metrics_collector.get_summary()
print('Metrics Summary:')
for key, value in summary.items():
    print(f'  {key}: {value}')
"

# View Prometheus metrics
poetry run python -c "
from src.monitoring.metrics import metrics_collector
print(metrics_collector.export_prometheus())
"
```

**What you'll see:**
- PoC generation counts
- Success/failure rates
- Execution durations
- Validation results
- Prometheus-formatted metrics

---

## 8. 🏗️ Environment Builder

**What it does:** Generates Docker Compose configurations for exploit testing

**Test commands:**
```bash
# Build environment
poetry run python -c "
from src.environment.environment_builder import EnvironmentBuilder
import asyncio

async def test():
    builder = EnvironmentBuilder()

    spec = {
        'vulnerability_type': 'sqli',
        'target_version': '5.7',
        'requirements': ['mysql', 'web']
    }

    env = await builder.build_environment(spec)
    print('Generated Environment:')
    print(f'  Type: {env.get(\"type\")}')
    print(f'  Containers: {list(env.get(\"services\", {}).keys())}')

asyncio.run(test())
"
```

**What you'll see:**
- Auto-generated docker-compose.yml
- Container configurations
- Network setups
- Volume mappings

---

## 9. 🔍 Vulnerability Data Parser

**What it does:** Parses NVD and GitHub API responses into structured data

**Test commands:**
```bash
# Parse NVD data
poetry run python -c "
from src.data_ingestion.parsers.nvd_parser import NVDParser

sample = {
    'cve': {
        'id': 'CVE-2021-44228',
        'descriptions': [{'lang': 'en', 'value': 'Log4Shell RCE'}],
        'metrics': {
            'cvssMetricV31': [{
                'cvssData': {'baseScore': 10.0, 'baseSeverity': 'CRITICAL'}
            }]
        }
    }
}

parser = NVDParser()
parsed = parser.parse(sample)

print('Parsed CVE:')
for key, value in parsed.items():
    if not key.startswith('raw'):
        print(f'  {key}: {value}')
"

# Parse GitHub data
poetry run python -c "
from src.data_ingestion.parsers.github_parser import GitHubParser

sample = {
    'ghsaId': 'GHSA-jfh8-c2jp-5v3q',
    'summary': 'Remote code injection in Log4j',
    'severity': 'CRITICAL',
    'publishedAt': '2021-12-10T00:40:56Z'
}

parser = GitHubParser()
parsed = parser.parse(sample, 'CVE-2021-44228')

print('Parsed Advisory:')
for key, value in parsed.items():
    if not key.startswith('raw'):
        print(f'  {key}: {value}')
"
```

**What you'll see:**
- Structured CVE data
- Normalized severity levels
- CVSS scores and vectors
- CWE mappings
- Affected products

---

## 10. 💾 Environment Caching

**What it does:** Caches Docker environments for faster reuse

**Test commands:**
```bash
# Cache and retrieve environments
poetry run python -c "
from src.environment.environment_cache import EnvironmentCache
import asyncio

async def test():
    cache = EnvironmentCache()

    # Cache environment
    await cache.cache_environment('sqli_mysql57', {
        'image': 'mysql:5.7',
        'ports': [3306],
        'type': 'sqli'
    })

    # Retrieve
    env = await cache.get_cached_environment('sqli_mysql57')
    print('Cached Environment:', env)

    # List all
    all_envs = await cache.list_cached_environments()
    print(f'Total cached: {len(all_envs)}')

asyncio.run(test())
"
```

**What you'll see:**
- Cached environment configurations
- Redis-based storage
- Fast retrieval times
- TTL management

---

## 11. 🔄 Workflow State Machine

**What it does:** Tracks workflow progress through different stages

**Test commands:**
```bash
# Simulate workflow
poetry run python -c "
from src.orchestration.workflow_state import WorkflowState, WorkflowStatus

state = WorkflowState(cve_id='CVE-2021-44228')
print(f'Initial: {state.status.value}')

state.transition_to(WorkflowStatus.SCRAPING)
print(f'After scraping: {state.status.value}')

state.transition_to(WorkflowStatus.ANALYZING)
print(f'After analyzing: {state.status.value}')

state.transition_to(WorkflowStatus.GENERATING)
print(f'After generating: {state.status.value}')

print(f'\nHistory: {len(state.history)} transitions')
for entry in state.history:
    print(f'  {entry[\"status\"]} at {entry[\"timestamp\"]}')
"
```

**What you'll see:**
- State transitions
- Workflow history
- Timestamps
- Status tracking

---

## 12. 💽 Database Models & Repository

**What it does:** ORM models for all database entities

**Test commands:**
```bash
# Create model instances
poetry run python -c "
from src.db.models import Vulnerability, ExploitTemplate
from datetime import datetime

vuln = Vulnerability(
    cve_id='CVE-2021-44228',
    vulnerability_type='rce',
    severity='critical',
    cvss_score=10.0,
    description='Log4Shell'
)

print('Vulnerability Model:')
print(f'  CVE: {vuln.cve_id}')
print(f'  Type: {vuln.vulnerability_type}')
print(f'  Severity: {vuln.severity}')
print(f'  CVSS: {vuln.cvss_score}')

exploit = ExploitTemplate(
    vulnerability_type='rce',
    name='Log4Shell Exploit',
    language='java'
)

print('\nExploit Template:')
print(f'  Name: {exploit.name}')
print(f'  Type: {exploit.vulnerability_type}')
"
```

**What you'll see:**
- SQLAlchemy models
- Field validation
- Relationships
- Ready for DB persistence

---

## Summary: What Works Without LLMs

| Feature | Status | Command |
|---------|--------|---------|
| Data Scraping (NVD) | ✅ | `./test_scraper.sh --nvd-only --visual CVE-2021-44228` |
| Data Scraping (GitHub) | ✅ | `./test_scraper.sh --github-only --visual CVE-2021-44228` |
| Database Operations | ✅ | `./show_database.sh` |
| Docker Management | ✅ | `poetry run python demo_without_llm.py` |
| Exploit Templates | ✅ | See template commands above |
| Test Suite | ✅ | `./test.sh` or `poetry run python run_tests.py` |
| Redis Pub/Sub | ✅ | See Redis commands above |
| Metrics | ✅ | See metrics commands above |
| Data Parsing | ✅ | See parser commands above |
| Environment Builder | ✅ | See builder commands above |
| Environment Cache | ✅ | See cache commands above |
| Workflow State | ✅ | See workflow commands above |

## What Requires LLMs

Only these features require LLM API keys:
- **Code Generation** - Creating exploit code from templates
- **Code Analysis** - Understanding vulnerability context
- **Natural Language Processing** - Parsing vulnerability descriptions
- **Intelligent Refinement** - Iterative exploit improvement

Everything else works perfectly without LLM access!

---

## Next Steps

1. **Run the interactive demo:**
   ```bash
   poetry run python demo_without_llm.py
   ```

2. **Test vulnerability scraping:**
   ```bash
   ./test_scraper.sh --visual CVE-2021-44228
   ```

3. **Explore the database:**
   ```bash
   ./show_database.sh
   ```

4. **Run the full test suite:**
   ```bash
   poetry run python run_tests.py
   cat test_report.txt
   ```

5. **When ready for LLMs, add API keys to `.env`:**
   ```bash
   LLM_OPENAI_API_KEY=sk-...
   LLM_ANTHROPIC_API_KEY=sk-ant-...
   ```
