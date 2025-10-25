# POC Generator

An AI-powered multi-agent system that automatically generates, validates, and reports Proof-of-Concept exploits for web application vulnerabilities.

## Overview

The POC Generator is a sophisticated security research tool that:

- Ingests CVE data from NVD and GitHub Security Advisories
- Analyzes vulnerable source code using AI and static analysis
- Generates exploit code for various vulnerability types
- Validates exploits in isolated Docker environments
- Produces professional security reports with remediation guidance

**⚠️ WARNING:** This tool is designed for authorized security research, penetration testing, and educational purposes only. Unauthorized use of generated exploits may be illegal.

## Architecture

The system follows a three-layer architecture:

1. **Data Ingestion Layer**: Scrapes vulnerability data from NVD and GitHub
2. **Core Reasoning Layer**: Multi-agent system for vulnerability analysis and exploit generation
3. **Validation & Reporting Layer**: Docker-based validation and professional report generation

See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for detailed architecture documentation.

## Features

- **Multi-Source Data Collection**: NVD API, GitHub Security Advisories
- **AI-Powered Analysis**: LLM-based vulnerability identification and code analysis
- **Multiple Exploit Types**: SQLi, XSS, RCE, SSRF, Path Traversal, and more
- **Automated Validation**: Docker-based sandboxed exploit testing
- **Iterative Refinement**: Feedback loop to improve exploit success rate
- **Professional Reports**: Markdown, HTML, and PDF report generation
- **Security-First**: Isolated Docker environments with resource limits

## Prerequisites

- **Python**: 3.11 or higher
- **Poetry**: Latest version ([installation guide](https://python-poetry.org/docs/#installation))
- **Docker**: Latest version ([installation guide](https://docs.docker.com/get-docker/))
- **Docker Compose**: Included with Docker Desktop
- **Git**: For version control

### API Keys Required

- **OpenAI API Key**: [Get here](https://platform.openai.com/api-keys)
- **Anthropic API Key**: [Get here](https://console.anthropic.com/) (optional, for fallback)
- **NVD API Key**: [Request here](https://nvd.nist.gov/developers/request-an-api-key) (optional, higher rate limits)
- **GitHub Token**: [Generate here](https://github.com/settings/tokens) (optional, higher rate limits)

## Quick Start

### 1. Clone the Repository

```bash
git clone <repository-url>
cd implementation
```

### 2. Install Poetry

```bash
curl -sSL https://install.python-poetry.org | python3 -
```

Add Poetry to your PATH (follow the instructions from the installer).

### 3. Install Dependencies

```bash
poetry install
```

For API support (optional):

```bash
poetry install --extras api
```

### 4. Configure Environment Variables

```bash
cp .env.example .env
```

Edit `.env` and fill in your API keys:

```bash
# Required
LLM_OPENAI_API_KEY=sk-your-openai-api-key-here

# Optional but recommended
LLM_ANTHROPIC_API_KEY=sk-ant-your-anthropic-api-key-here
SCRAPER_NVD_API_KEY=your-nvd-api-key-here
SCRAPER_GITHUB_TOKEN=ghp_your-github-token-here
```

### 5. Start Infrastructure Services

```bash
docker-compose up -d
```

This starts PostgreSQL and Redis in the background.

Verify services are running:

```bash
docker-compose ps
```

### 6. Initialize Database

```bash
poetry run alembic upgrade head
```

### 7. Install Pre-commit Hooks (Optional)

```bash
poetry run pre-commit install
```

## Usage

### Basic Usage

Generate a PoC for a specific CVE:

```bash
poetry run poc-gen CVE-2023-12345
```

### Advanced Options

```bash
# Specify output directory
poetry run poc-gen CVE-2023-12345 --output ./my-reports

# Enable debug logging
poetry run poc-gen CVE-2023-12345 --debug

# Use specific LLM provider
poetry run poc-gen CVE-2023-12345 --provider anthropic

# Disable Docker validation (generate exploit only)
poetry run poc-gen CVE-2023-12345 --no-validate
```

### GitHub Repository Analysis

Analyze a GitHub repository for security advisories:

```bash
poetry run poc-gen --github https://github.com/owner/repo
```

## Project Structure

```
poc-generator/
├── src/                        # Source code
│   ├── agents/                 # Agent implementations
│   │   ├── orchestrator/       # Central orchestrator
│   │   ├── vulnerability_identification/
│   │   ├── specialized_exploits/
│   │   ├── environment_builder/
│   │   ├── verifier/
│   │   ├── feedback/
│   │   └── reporting/
│   ├── data_ingestion/         # Data scrapers
│   ├── communication/          # Message broker
│   ├── docker_manager/         # Container management
│   ├── config/                 # Configuration
│   └── utils/                  # Utilities
├── tests/                      # Test suite
├── docs/                       # Documentation
├── configs/                    # Configuration files
├── scripts/                    # Helper scripts
├── pyproject.toml              # Poetry configuration
└── docker-compose.yml          # Docker services
```

## Development

### Running Tests

```bash
# All tests
poetry run pytest

# Unit tests only
poetry run pytest tests/unit

# With coverage
poetry run pytest --cov=src --cov-report=html
```

### Code Quality

```bash
# Linting
poetry run ruff check .

# Auto-fix linting issues
poetry run ruff check --fix .

# Formatting
poetry run ruff format .

# Type checking
poetry run mypy src/
```

### Database Management

```bash
# Create a new migration
poetry run alembic revision -m "description"

# Apply migrations
poetry run alembic upgrade head

# Rollback migration
poetry run alembic downgrade -1
```

### View Database (Development)

PgAdmin is available at http://localhost:5050 (if started with dev profile):

```bash
docker-compose --profile dev up -d
```

Login credentials are in `.env` file.

## Configuration

All configuration is managed through environment variables (see `.env.example`).

Key configuration sections:

- **Database**: PostgreSQL connection settings
- **Redis**: Cache and message queue settings
- **LLM**: AI provider configuration
- **Docker**: Container resource limits and security
- **Scrapers**: API keys and rate limits
- **Agents**: Refinement iterations and timeouts
- **Logging**: Log level and format

## Security Considerations

### Container Isolation

- All exploit execution occurs in isolated Docker containers
- Containers have strict resource limits (CPU, memory, disk)
- Network isolation prevents external communication
- Automatic cleanup after execution

### Data Protection

- API keys stored in environment variables (never committed)
- Sensitive data redacted from logs
- Audit logging of all generated exploits
- No exploitation of live systems without authorization

### Responsible Use

This tool is designed for:

- Authorized penetration testing
- Security research
- Vulnerability validation
- Educational purposes

**DO NOT** use this tool to:

- Attack systems without authorization
- Exploit vulnerabilities maliciously
- Bypass security controls illegally

## Troubleshooting

### Docker Connection Issues

```bash
# Check Docker is running
docker info

# Restart Docker services
docker-compose restart
```

### Database Connection Issues

```bash
# Check PostgreSQL logs
docker-compose logs postgres

# Verify connection
docker-compose exec postgres psql -U pocgen -d poc_generator
```

### LLM API Errors

- Verify API keys in `.env`
- Check rate limits and quotas
- Enable fallback provider in configuration

### Permission Errors

```bash
# Fix Docker socket permissions (Linux)
sudo usermod -aG docker $USER
newgrp docker
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests and quality checks
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

## Testing

The project includes comprehensive testing:

- **Unit Tests**: >80% coverage target
- **Integration Tests**: Agent interactions, database operations
- **E2E Tests**: Complete pipeline with real CVEs
- **Security Tests**: Container escape attempts, audit logging

Run the full test suite:

```bash
poetry run pytest -v
```

## Documentation

- [Implementation Plan](IMPLEMENTATION_PLAN.md) - Detailed architecture and roadmap
- [Architecture Decision Records](docs/architecture/adr/) - Design decisions
- [User Guide](docs/user_guide.md) - Comprehensive usage guide (coming soon)
- [API Documentation](docs/api/) - API reference (coming soon)

## License

[Add your license here]

## Support

For issues and questions:

- GitHub Issues: [Create an issue](../../issues)
- Documentation: [docs/](docs/)

## Acknowledgments

- NVD for vulnerability database
- GitHub for security advisory database
- OpenAI and Anthropic for LLM capabilities
- LangChain/LangGraph for agent framework

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. The developers are not responsible for any misuse or damage caused by this tool. Always ensure you have proper authorization before testing any systems.

---

**Version**: 0.1.0
**Status**: Development
**Last Updated**: 2025-10-26
