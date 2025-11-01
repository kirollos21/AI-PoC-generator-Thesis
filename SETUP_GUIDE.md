# AI Agentic PoC Generator - Complete Setup Guide

This guide provides step-by-step instructions for setting up the AI Agentic PoC Generator on your system, from initial installation to running your first vulnerability analysis.

---

## Table of Contents

1. [System Requirements](#system-requirements)
2. [Installation by Operating System](#installation-by-operating-system)
3. [Configuration](#configuration)
4. [Database Setup](#database-setup)
5. [Verification](#verification)
6. [Optional Components](#optional-components)
7. [Troubleshooting](#troubleshooting)
8. [Next Steps](#next-steps)

---

## System Requirements

### Hardware Requirements

**Minimum:**
- CPU: 2 cores
- RAM: 4 GB
- Disk: 10 GB free space
- Internet connection

**Recommended:**
- CPU: 4+ cores
- RAM: 8+ GB
- Disk: 20+ GB SSD
- Internet connection (stable)

### Software Requirements

**Required:**
- Operating System: Linux (Ubuntu 20.04+), macOS (11+), or Windows 10/11 with WSL2
- Python: 3.11 or higher
- Docker: 20.10 or higher
- Docker Compose: 2.0 or higher
- Git: 2.30 or higher

**Optional:**
- kubectl: For Kubernetes deployment
- Poetry: Will be installed automatically if missing
- GitHub CLI (`gh`): For easier GitHub operations

### API Keys Required

**Essential (for full functionality):**
- **OpenAI API Key**: For GPT-4 powered analysis and generation
  - Get it here: https://platform.openai.com/api-keys
  - Estimated cost: $0.50-$5 per CVE analysis
  - Free tier: Available with $18 credit for new accounts

**Optional (recommended):**
- **Anthropic API Key**: For Claude-3 as fallback/alternative
  - Get it here: https://console.anthropic.com/
  - Provides redundancy if OpenAI is unavailable

- **NVD API Key**: For faster CVE data fetching (5 req/sec vs 0.6 req/sec)
  - Request here: https://nvd.nist.gov/developers/request-an-api-key
  - Free, approved within 1-2 business days

- **GitHub Personal Access Token**: For higher GitHub API rate limits
  - Generate here: https://github.com/settings/tokens
  - Select scope: `public_repo` (minimum)

**Note:** See [TESTING_GUIDE.md](TESTING_GUIDE.md) for what can be tested without API keys.

---

## Installation by Operating System

### Ubuntu/Debian Linux

#### 1. Update System

```bash
sudo apt update && sudo apt upgrade -y
```

#### 2. Install Python 3.11+

```bash
# Add deadsnakes PPA (if Python 3.11+ not available)
sudo add-apt-repository ppa:deadsnakes/ppa -y
sudo apt update

# Install Python 3.11
sudo apt install python3.11 python3.11-venv python3.11-dev -y

# Verify installation
python3.11 --version
```

#### 3. Install Docker

```bash
# Remove old versions
sudo apt remove docker docker-engine docker.io containerd runc

# Install dependencies
sudo apt install ca-certificates curl gnupg lsb-release -y

# Add Docker's official GPG key
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg

# Set up repository
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Install Docker Engine
sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-compose-plugin -y

# Add user to docker group (avoid sudo)
sudo usermod -aG docker $USER
newgrp docker

# Verify installation
docker --version
docker compose version
```

#### 4. Install Git

```bash
sudo apt install git -y
git --version
```

#### 5. Install Poetry

```bash
curl -sSL https://install.python-poetry.org | python3.11 -

# Add to PATH (add to ~/.bashrc for permanent)
export PATH="/home/$USER/.local/bin:$PATH"

# Verify installation
poetry --version
```

#### 6. Clone Repository

```bash
# Clone the repository
git clone https://github.com/kirollos21/AI-PoC-generator-Thesis-.git
cd AI-PoC-generator-Thesis-/

# Or if you have specific directory preference
git clone https://github.com/kirollos21/AI-PoC-generator-Thesis-.git ~/projects/poc-generator
cd ~/projects/poc-generator
```

---

### macOS

#### 1. Install Homebrew (if not installed)

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

#### 2. Install Python 3.11+

```bash
brew install python@3.11
python3.11 --version
```

#### 3. Install Docker Desktop

```bash
# Option 1: Homebrew
brew install --cask docker

# Option 2: Manual download
# Download from: https://www.docker.com/products/docker-desktop
# Install the .dmg file
```

Start Docker Desktop from Applications and wait for it to be running.

```bash
# Verify installation
docker --version
docker compose version
```

#### 4. Install Git

```bash
brew install git
git --version
```

#### 5. Install Poetry

```bash
curl -sSL https://install.python-poetry.org | python3 -

# Add to PATH (add to ~/.zshrc for permanent)
export PATH="/Users/$USER/.local/bin:$PATH"

# Verify installation
poetry --version
```

#### 6. Clone Repository

```bash
git clone https://github.com/kirollos21/AI-PoC-generator-Thesis-.git
cd AI-PoC-generator-Thesis-/
```

---

### Windows (WSL2)

#### 1. Enable WSL2

Open PowerShell as Administrator:

```powershell
# Enable WSL
wsl --install

# Restart computer
# After restart, open PowerShell again and set WSL2 as default
wsl --set-default-version 2

# Install Ubuntu
wsl --install -d Ubuntu-22.04
```

Set up your Ubuntu username and password when prompted.

#### 2. Install Docker Desktop for Windows

1. Download Docker Desktop: https://www.docker.com/products/docker-desktop
2. Install and ensure "Use WSL2 based engine" is checked
3. Restart computer
4. Open Docker Desktop and ensure it's running

#### 3. Open WSL2 Ubuntu Terminal

```bash
# Open Ubuntu from Start Menu or run:
wsl

# Update system
sudo apt update && sudo apt upgrade -y
```

#### 4. Follow Ubuntu Installation Steps

From this point, follow the [Ubuntu/Debian Linux](#ubuntudebian-linux) instructions above (steps 2-6).

---

## Configuration

### 1. Install Python Dependencies

```bash
# Navigate to project directory
cd /path/to/AI-PoC-generator-Thesis-/

# Install all dependencies (including optional API dependencies)
poetry install --extras api

# This will:
# - Create a virtual environment
# - Install all required packages (~40 packages)
# - Take 2-5 minutes depending on internet speed
```

### 2. Configure Environment Variables

```bash
# Copy example environment file
cp .env.example .env

# Edit the .env file
nano .env  # or use your preferred editor: vim, code, etc.
```

**Minimum Required Configuration:**

```bash
# =============================================================================
# ESSENTIAL CONFIGURATION (Required for basic operation)
# =============================================================================

# OpenAI API Key (REQUIRED for LLM-powered analysis)
LLM_OPENAI_API_KEY=sk-proj-your-openai-api-key-here

# Database Configuration
DATABASE_HOST=localhost
DATABASE_PORT=5432
DATABASE_USER=pocgen
DATABASE_PASSWORD=secure_password_change_this
DATABASE_NAME=poc_generator

# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=  # Leave empty for development

# =============================================================================
# OPTIONAL CONFIGURATION (Enhances functionality)
# =============================================================================

# Anthropic API Key (Optional - fallback LLM)
LLM_ANTHROPIC_API_KEY=sk-ant-your-anthropic-key-here

# NVD API Key (Optional - faster CVE data fetching)
SCRAPER_NVD_API_KEY=your-nvd-api-key-here

# GitHub Token (Optional - higher API rate limits)
SCRAPER_GITHUB_TOKEN=ghp_your-github-token-here

# Logging
LOG_LEVEL=INFO  # Options: DEBUG, INFO, WARNING, ERROR

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
API_WORKERS=4

# =============================================================================
# ADVANCED CONFIGURATION (Leave as default for now)
# =============================================================================

# Docker Configuration
DOCKER_TIMEOUT=300
DOCKER_MAX_CONTAINERS=10

# Agent Configuration
AGENT_MAX_RETRIES=3
AGENT_TIMEOUT=600

# Cache Configuration
CACHE_TTL=3600
CACHE_MAX_SIZE=1000
```

**Save and close the file** (Ctrl+X, Y, Enter in nano).

### 3. Verify Configuration

```bash
# Check that .env file is properly configured
cat .env | grep -E "^[^#]" | grep -E "API_KEY|DATABASE|REDIS"

# You should see your configured values (API keys will be partially hidden)
```

---

## Database Setup

### 1. Start Infrastructure Services

```bash
# Start PostgreSQL and Redis using Docker Compose
docker compose up -d

# This will:
# - Download PostgreSQL 15 with pgvector extension (~200 MB)
# - Download Redis 7 Alpine (~30 MB)
# - Create persistent volumes for data
# - Start both services in the background
```

### 2. Verify Services are Running

```bash
# Check service status
docker compose ps

# You should see:
# NAME                    STATUS      PORTS
# postgres                Up          0.0.0.0:5432->5432/tcp
# redis                   Up          0.0.0.0:6379->6379/tcp

# Check logs if needed
docker compose logs postgres
docker compose logs redis
```

### 3. Initialize Database Schema

```bash
# Run Alembic migrations to create tables
poetry run alembic upgrade head

# This will:
# - Create the poc_generator database
# - Create 5 tables: vulnerabilities, source_code, exploit_attempts, reports, audit_log
# - Create pgvector extension
# - Create indexes for performance
```

### 4. Verify Database

```bash
# Connect to PostgreSQL
docker compose exec postgres psql -U pocgen -d poc_generator

# Inside psql, run:
\dt  # List all tables

# You should see:
#  Schema |       Name        | Type  | Owner
# --------+-------------------+-------+--------
#  public | alembic_version   | table | pocgen
#  public | audit_log         | table | pocgen
#  public | exploit_attempts  | table | pocgen
#  public | reports           | table | pocgen
#  public | source_code       | table | pocgen
#  public | vulnerabilities   | table | pocgen

# Check pgvector extension
\dx

# Exit psql
\q
```

---

## Verification

### 1. Test Database Connection

```bash
# Test Python can connect to database
poetry run python -c "
from sqlalchemy import create_engine
from src.config.settings import get_settings

settings = get_settings()
engine = create_engine(settings.database.url)
with engine.connect() as conn:
    result = conn.execute('SELECT version();')
    print('✅ Database connection successful!')
    print(result.fetchone()[0])
"
```

Expected output:
```
✅ Database connection successful!
PostgreSQL 15.x on x86_64-pc-linux-gnu, compiled by gcc...
```

### 2. Test Redis Connection

```bash
# Test Redis connection
poetry run python -c "
import asyncio
from redis.asyncio import Redis
from src.config.settings import get_settings

async def test_redis():
    settings = get_settings()
    redis = Redis.from_url(settings.redis.url)
    await redis.ping()
    print('✅ Redis connection successful!')
    await redis.close()

asyncio.run(test_redis())
"
```

Expected output:
```
✅ Redis connection successful!
```

### 3. Test Docker Access

```bash
# Test Docker is accessible
docker ps

# Test Docker Python SDK
poetry run python -c "
import docker
client = docker.from_env()
print('✅ Docker connection successful!')
print(f'Docker version: {client.version()[\"Version\"]}')
"
```

Expected output:
```
✅ Docker connection successful!
Docker version: 24.x.x
```

### 4. Test Import of Core Modules

```bash
# Test all core modules can be imported
poetry run python -c "
from src.config.settings import get_settings
from src.orchestration.orchestrator import Orchestrator
from src.agents.scraper_agent import ScraperAgent
from src.agents.analyzer_agent import AnalyzerAgent
from src.agents.generator_agent import GeneratorAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.reporting_agent import ReportingAgent
from src.communication.message_broker import MessageBroker
from src.data_ingestion.knowledge_module.repository import VulnerabilityRepository
print('✅ All core modules imported successfully!')
"
```

Expected output:
```
✅ All core modules imported successfully!
```

### 5. Start the API Server (Test Mode)

```bash
# Start the API server
poetry run python -m src.api.server &

# Wait a few seconds for server to start
sleep 5

# Test API health endpoint
curl http://localhost:8000/health

# Expected response:
# {"status":"healthy","database":"connected","redis":"connected"}

# Stop the server
pkill -f "python -m src.api.server"
```

---

## Optional Components

### 1. Install Monitoring Stack (Prometheus, Grafana, Jaeger)

```bash
# Start all services including monitoring
docker compose --profile monitoring up -d

# This adds:
# - Prometheus (metrics collection)
# - Grafana (visualization)
# - Jaeger (distributed tracing)
```

Access the monitoring dashboards:
- **Prometheus**: http://localhost:9090
- **Grafana**: http://localhost:3000 (admin/admin)
- **Jaeger**: http://localhost:16686

### 2. Install Pre-commit Hooks (Development)

```bash
# Install pre-commit hooks for code quality
poetry run pre-commit install

# Test pre-commit hooks
poetry run pre-commit run --all-files
```

### 3. Install Development Tools

```bash
# Install additional development dependencies
poetry install --with dev

# This adds:
# - pytest-watch (continuous testing)
# - ipython (better REPL)
# - jupyter (notebooks)
```

---

## Troubleshooting

### Issue: Poetry command not found

**Solution:**
```bash
# Add Poetry to PATH
export PATH="$HOME/.local/bin:$PATH"

# Make permanent (Linux/macOS)
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc  # or ~/.zshrc on macOS
```

### Issue: Docker permission denied

**Solution (Linux):**
```bash
# Add user to docker group
sudo usermod -aG docker $USER
newgrp docker

# Or restart your session
```

**Solution (macOS/Windows):**
- Ensure Docker Desktop is running
- Check Docker Desktop settings → Resources → WSL Integration (Windows)

### Issue: Port already in use (5432, 6379, 8000)

**Solution:**
```bash
# Check what's using the port
sudo lsof -i :5432  # or :6379, :8000

# Option 1: Stop the conflicting service
sudo systemctl stop postgresql  # if system PostgreSQL is running

# Option 2: Change port in docker-compose.yml
# Edit the port mapping: "5433:5432" instead of "5432:5432"
# Update DATABASE_PORT in .env accordingly
```

### Issue: Database connection refused

**Solution:**
```bash
# Check PostgreSQL is running
docker compose ps postgres

# Check PostgreSQL logs
docker compose logs postgres

# Restart PostgreSQL
docker compose restart postgres

# If still failing, recreate the container
docker compose down
docker compose up -d
```

### Issue: Python version conflict

**Solution:**
```bash
# Tell Poetry which Python to use
poetry env use python3.11

# Verify
poetry run python --version

# Reinstall dependencies
poetry install --extras api
```

### Issue: Alembic migration fails

**Solution:**
```bash
# Check database is empty
docker compose exec postgres psql -U pocgen -d poc_generator -c "\dt"

# If tables exist but migration fails, reset database
docker compose down -v  # WARNING: This deletes all data!
docker compose up -d
poetry run alembic upgrade head
```

### Issue: Out of disk space

**Solution:**
```bash
# Clean up Docker
docker system prune -a --volumes

# Remove old Poetry cache
poetry cache clear pypi --all
```

### Issue: Slow dependency installation

**Solution:**
```bash
# Use a faster mirror (if in specific regions)
poetry config repositories.pypi https://pypi.org/simple

# Or install without optional dependencies first
poetry install  # Skip --extras api
poetry install --extras api  # Add API dependencies later
```

---

## Next Steps

### 1. Run the Test Suite

See [TESTING_GUIDE.md](TESTING_GUIDE.md) for comprehensive testing instructions.

```bash
# Quick test run
poetry run pytest tests/unit -v
```

### 2. Try a Sample Workflow (No API Key Required)

```bash
# Test with mock data (see TESTING_GUIDE.md)
poetry run pytest tests/integration/test_orchestrator.py -v -k "mock"
```

### 3. Start the Full System

```bash
# Start API server
poetry run python -m src.api.server

# In another terminal, access the web dashboard
open http://localhost:8000/dashboard  # macOS
# or visit in browser: http://localhost:8000/dashboard

# Try the API docs
open http://localhost:8000/docs  # Interactive API documentation
```

### 4. Generate Your First PoC (Requires API Key)

```bash
# Simple CVE analysis
poetry run python -c "
import asyncio
from src.orchestration.orchestrator import Orchestrator

async def main():
    orchestrator = Orchestrator()
    job_id = await orchestrator.submit_workflow('CVE-2023-12345')
    print(f'Workflow submitted! Job ID: {job_id}')
    print('Check status at: http://localhost:8000/api/v1/workflows/{job_id}')

asyncio.run(main())
"
```

### 5. Explore the Documentation

- **[COMPREHENSIVE_DOCUMENTATION.md](COMPREHENSIVE_DOCUMENTATION.md)** - Complete technical guide
- **[TESTING_GUIDE.md](TESTING_GUIDE.md)** - Testing instructions
- **[README.md](README.md)** - Project overview
- **API Docs**: http://localhost:8000/docs (when server is running)

---

## Quick Reference Commands

```bash
# Start all services
docker compose up -d

# Start with monitoring
docker compose --profile monitoring up -d

# Stop all services
docker compose down

# View logs
docker compose logs -f

# Run tests
poetry run pytest

# Start API server
poetry run python -m src.api.server

# Check service health
curl http://localhost:8000/health

# Access database
docker compose exec postgres psql -U pocgen -d poc_generator

# Access Redis
docker compose exec redis redis-cli

# Update database schema
poetry run alembic upgrade head

# View metrics
curl http://localhost:8000/metrics
```

---

## Environment Variables Quick Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `LLM_OPENAI_API_KEY` | **Yes** | - | OpenAI API key for GPT-4 |
| `LLM_ANTHROPIC_API_KEY` | No | - | Anthropic API key for Claude-3 |
| `SCRAPER_NVD_API_KEY` | No | - | NVD API key for faster CVE fetching |
| `SCRAPER_GITHUB_TOKEN` | No | - | GitHub token for higher rate limits |
| `DATABASE_HOST` | **Yes** | localhost | PostgreSQL host |
| `DATABASE_PORT` | **Yes** | 5432 | PostgreSQL port |
| `DATABASE_USER` | **Yes** | pocgen | PostgreSQL username |
| `DATABASE_PASSWORD` | **Yes** | - | PostgreSQL password |
| `DATABASE_NAME` | **Yes** | poc_generator | Database name |
| `REDIS_HOST` | **Yes** | localhost | Redis host |
| `REDIS_PORT` | **Yes** | 6379 | Redis port |
| `LOG_LEVEL` | No | INFO | Logging level (DEBUG/INFO/WARNING/ERROR) |
| `API_PORT` | No | 8000 | API server port |

---

## Success Checklist

Before proceeding to use the system, verify:

- [ ] Python 3.11+ installed (`python3.11 --version`)
- [ ] Docker installed and running (`docker ps`)
- [ ] Poetry installed (`poetry --version`)
- [ ] Repository cloned
- [ ] Dependencies installed (`poetry install --extras api`)
- [ ] `.env` file configured with at least OpenAI API key
- [ ] Docker services running (`docker compose ps`)
- [ ] Database initialized (`poetry run alembic upgrade head`)
- [ ] Database connection successful (see Verification section)
- [ ] Redis connection successful (see Verification section)
- [ ] API server can start (`poetry run python -m src.api.server`)
- [ ] Health check passes (`curl http://localhost:8000/health`)

If all items are checked, you're ready to start using the AI Agentic PoC Generator! 🎉

---

**Need Help?**
- Check [TROUBLESHOOTING.md](COMPREHENSIVE_DOCUMENTATION.md#troubleshooting)
- Review [TESTING_GUIDE.md](TESTING_GUIDE.md)
- See [COMPREHENSIVE_DOCUMENTATION.md](COMPREHENSIVE_DOCUMENTATION.md)
- Open an issue: https://github.com/kirollos21/AI-PoC-generator-Thesis-/issues

---

**Last Updated**: October 28, 2025
**Version**: 1.0.0
