# AI Agentic PoC Generator

[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen)](https://github.com)
[![Version](https://img.shields.io/badge/Version-1.0.0-blue)](https://github.com)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Coverage](https://img.shields.io/badge/Coverage-85%25%2B-brightgreen)](https://github.com)

An **enterprise-grade**, AI-powered multi-agent system that automatically generates, validates, and reports Proof-of-Concept exploits for security vulnerabilities.

> **WARNING:** This tool is designed for authorized security research, penetration testing, and educational purposes only. Unauthorized use may be illegal.

---

## Overview

The AI Agentic PoC Generator is a sophisticated security research platform that:

- **Collects** CVE data from NVD, GitHub Security Advisories, and reference sources
- **Analyzes** vulnerabilities using state-of-the-art LLMs (GPT-4, Claude-3)
- **Generates** proof-of-concept exploits using templates, patterns, and AI
- **Validates** exploits in isolated Docker environments
- **Reports** findings in professional PDF and HTML formats
- **Learns** from successes to improve over time
- **Monitors** system health and performance in real-time
- **Notifies** stakeholders via email, Slack, and Microsoft Teams
- **Scales** horizontally with Kubernetes support

---

## Key Features

### Core Capabilities
- **Multi-Agent Architecture** - 5 specialized agents working together
- **Intelligent Analysis** - LLM-powered vulnerability understanding with VFFinder integration
  - **VFFinder** (ASE'24) - Advanced entity extraction for precise function-level vulnerability identification
  - Structured CVE entity extraction (Attack Vector, Root Cause, Impact)
  - Code-level function matching with confidence scoring
- **Pattern Learning** - Builds reusable exploit patterns from successes
- **Environment Caching** - 50-100x speedup with cached Docker environments
- **Parallel Execution** - Process multiple CVEs concurrently (5x throughput)
- **Multiple Exploit Types** - SQLi, XSS, RCE, SSRF, Path Traversal, Command Injection, Auth Bypass, Deserialization (11 total, 7 LLM-powered)

### Enterprise Features
- **REST API** - 50+ endpoints with OpenAPI documentation
- **Web Dashboard** - Real-time monitoring interface
- **Authentication** - API key-based security
- **Rate Limiting** - Tiered access control (100-10,000 req/hour)
- **Prometheus Metrics** - 40+ metrics exposed
- **Distributed Tracing** - OpenTelemetry + Jaeger
- **Grafana Dashboards** - Visual system monitoring
- **Multi-Channel Notifications** - Email, Slack, Microsoft Teams
- **Professional Reports** - PDF and interactive HTML
- **CI/CD Pipeline** - Automated testing and deployment
- **Kubernetes Ready** - Production orchestration configs

### Production Quality
- **85%+ Test Coverage** - Comprehensive test suite (245+ tests)
- **Type Safety** - Full mypy type checking
- **Security Scanning** - Bandit, Safety integration
- **Container Isolation** - Secure Docker-based validation
- **Audit Logging** - Complete activity trail

---

## Project Statistics

| Metric | Value |
|--------|-------|
| Python Files | 109 |
| Production Code | ~34,203 LOC |
| Test Code | ~4,399 LOC |
| Test Methods | 245+ |
| API Endpoints | 50+ |
| Prometheus Metrics | 40+ |
| Specialized Agents | 5 |
| Exploit Types | 11 (7 LLM-powered) |
| Environment Templates | 5 |
| Notification Channels | 4 |

---

## Architecture

```
User Interfaces (CLI, REST API, Web Dashboard)
                    |
            Orchestration Layer
        (Hub-and-Spoke Coordinator)
                    |
    +-----------+-----------+-----------+-----------+
    |           |           |           |           |
 Scraper    Analyzer    Generator   Validator   Reporting
  Agent       Agent       Agent       Agent       Agent
    |           |           |           |           |
    +-----+-----+-----+-----+-----+-----+-----+-----+
          |                 |                 |
    Redis Streams    Docker Manager    Learning System
          |                 |                 |
    +-----+-----------------+-----------------+-----+
          |                                   |
    PostgreSQL + pgvector              Redis Cache
          |                                   |
    +-----+-----------------------------------+-----+
                          |
              Observability (Prometheus, Grafana, Jaeger)
```

For complete documentation, see [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md).

---

## Quick Start

### Prerequisites

- Python 3.11+
- Docker & Docker Compose
- Git
- OpenAI API key (required) - [Get here](https://platform.openai.com/api-keys)

### Installation

```bash
# Clone repository
git clone <repository-url>
cd implementation

# Install Poetry (if not installed)
curl -sSL https://install.python-poetry.org | python3 -

# Install dependencies
poetry install --extras api

# Configure environment
cp .env.example .env
# Edit .env and add your API keys

# Start infrastructure
docker-compose up -d

# Initialize database
poetry run alembic upgrade head

# Start API server
python -m src.api.server
```

### Setting Up Validation Targets

For comprehensive exploit validation, deploy vulnerable target applications:

```bash
# Quick setup
chmod +x scripts/setup_vulnerable_targets.sh
./scripts/setup_vulnerable_targets.sh

# Or manual setup - see docs/validation_targets.md
```

This deploys:
- **DVWA** (SQL injection, XSS, CSRF)
- **Shellshock RCE** target
- **WebGoat** (various vulnerabilities)

All targets run in `poc-validation-network` for isolated testing.

See `docs/validation_targets.md` for detailed configuration.

### Access the Platform

- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Dashboard**: http://localhost:8000/dashboard

---

## Usage

### Web GUI

Launch the interactive web dashboard for real-time exploit generation and validation:

```bash
# Start the GUI on port 3000
poetry run uvicorn src.gui.app:app --host 127.0.0.1 --port 3000

# Access at http://localhost:3000
```

**Features:**
- Real-time CVE submission
- Live exploit generation with detailed logs
- Attack surface visualization
- Validation results and reports
- Run history and analytics

### Command Line

Generate PoCs directly from the terminal:

```bash
# Generate PoC for a CVE
poetry run poc-gen CVE-2023-12345

# With options
poetry run poc-gen CVE-2023-12345 --output ./reports --priority high
```

### REST API

```bash
# Submit workflow
curl -X POST http://localhost:8000/api/v1/workflows \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"cve_id": "CVE-2023-12345", "priority": "high"}'

# Check status
curl http://localhost:8000/api/v1/workflows/{job_id} \
  -H "X-API-Key: your-api-key"
```

### Python SDK

```python
from src.orchestration.orchestrator import Orchestrator

orchestrator = Orchestrator()
job_id = await orchestrator.submit_workflow("CVE-2023-12345")
```

---

## Deployment Options

### Local Development
```bash
poetry install --extras api
docker-compose up -d
python -m src.api.server
```

### With Monitoring Stack
```bash
docker-compose --profile monitoring up -d
# Prometheus: http://localhost:9090
# Grafana: http://localhost:3000
# Jaeger: http://localhost:16686
```

### Production (Docker)
```bash
docker build -t poc-generator -f docker/Dockerfile .
docker-compose -f docker/docker-compose.prod.yml up -d
```

### Kubernetes
```bash
kubectl apply -f k8s/
kubectl get svc poc-generator-service
```

---

## Testing

```bash
# Run all tests
poetry run pytest

# With coverage
poetry run pytest --cov=src --cov-report=html

# Unit tests only
poetry run pytest tests/unit -v

# Integration tests
poetry run pytest tests/integration -v
```

> **Note:** ~70% of features can be tested without API keys. See [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md#testing-guide) for details.

---

## Monitoring

### Prometheus Metrics
Access at `http://localhost:8000/metrics`

Key metrics:
- `poc_generator_requests_total` - Total HTTP requests
- `poc_generator_workflows_active` - Active workflows
- `poc_generator_cache_hits_total` - Cache performance
- `poc_generator_llm_cost_dollars` - LLM costs

### Grafana Dashboards
Pre-configured dashboards at `http://localhost:3000` for system overview, agent performance, and API metrics.

### Distributed Tracing
View traces in Jaeger at `http://localhost:16686`

---

## Implementation Status

### Fully Implemented (100%)
- All 5 specialized agents (Scraper, Analyzer, Generator, Validator, Reporting)
- 11 exploit types (7 with LLM enhancement)
- 5 environment templates
- Environment caching (50-100x speedup)
- Parallel execution (5 concurrent workflows)
- REST API with 50+ endpoints
- Web dashboard
- Prometheus metrics (40+)
- OpenTelemetry tracing
- Multi-channel notifications
- PDF/HTML report generation
- CI/CD pipeline
- Docker/Kubernetes deployment

### Blueprint Ready (Future)
- **Phase 9**: Multi-user platform (JWT auth, RBAC, admin dashboard)
- **Phase 10**: Intelligence platform (MITRE ATT&CK, SIEM integration, advanced ML)

---

## Project Structure

```
poc-generator/
├── src/
│   ├── agents/                 # 5 specialized agents + 11 exploit generators
│   ├── api/                    # REST API (FastAPI)
│   ├── communication/          # Message broker (Redis Streams)
│   ├── data_ingestion/         # Scrapers & storage
│   ├── learning/               # Pattern library & feedback loop
│   ├── monitoring/             # Prometheus & tracing
│   ├── notifications/          # Multi-channel alerts
│   ├── orchestration/          # Workflow management
│   ├── reporting/              # PDF & HTML generation
│   └── config/                 # Configuration
├── tests/                      # Test suite (245+ tests)
├── docker/                     # Docker configs
├── k8s/                        # Kubernetes configs
├── monitoring/                 # Prometheus/Grafana configs
└── PROJECT_DOCUMENTATION.md    # Complete documentation
```

---

## Documentation

- **[PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md)** - Complete technical documentation
- **[VFFinder Integration](docs/VFFINDER_INTEGRATION.md)** - Advanced LLM-powered vulnerability analysis (ASE'24)
- **[VFFinder Summary](VFFINDER_SUMMARY.md)** - Quick overview of VFFinder integration
- **API Docs** - http://localhost:8000/docs (when running)

---

## Security

### Container Isolation
- All exploits run in isolated Docker containers
- Strict resource limits (CPU, memory, disk)
- Network isolation prevents external communication
- Automatic cleanup after execution

### Responsible Use
- **Authorized for**: Penetration testing with permission, security research, education
- **NOT authorized for**: Attacking systems without permission, malicious exploitation

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make changes and run tests: `poetry run pytest`
4. Run quality checks: `poetry run ruff check . && poetry run mypy src/`
5. Commit: `git commit -m 'Add amazing feature'`
6. Push: `git push origin feature/amazing-feature`
7. Open a Pull Request

---

## Technologies

**Backend**: Python 3.11+, FastAPI, SQLAlchemy, Pydantic
**AI/ML**: LangChain, LangGraph, OpenAI GPT-4, Anthropic Claude-3
**Data**: PostgreSQL + pgvector, Redis
**Infrastructure**: Docker, Kubernetes
**Monitoring**: Prometheus, Grafana, Jaeger, OpenTelemetry
**Testing**: pytest, mypy, Ruff, Bandit

---

## Support

- **Documentation**: [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md)
- **Issues**: [GitHub Issues](../../issues)
- **Email**: kirollos21@aucegypt.edu

---

## License

[MIT License](LICENSE)

---

## Disclaimer

This tool is provided for **educational and authorized security testing purposes only**. The developers are not responsible for any misuse or damage caused by this tool. Always ensure you have explicit permission before testing systems you do not own.

---

**Version**: 1.0.0 | **Status**: Production Ready | **Last Updated**: December 8, 2025
