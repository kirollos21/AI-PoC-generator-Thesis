# Quick Start Guide - PoC Generator

This guide will help you quickly set up and run the autonomous CVE-to-report pipeline.

## Prerequisites

1. **Docker** - Required for PostgreSQL and exploit validation
   ```bash
   # Check if Docker is installed
   docker --version
   ```

2. **Python 3.12+** - Required for running the application
   ```bash
   python --version
   ```

3. **Poetry** - Python dependency management
   ```bash
   poetry --version
   ```

## Quick Setup

### 1. Install Dependencies

```bash
# Install Python dependencies
poetry install
```

### 2. Setup Database

Run the automated database setup script:

```bash
./scripts/setup_database.sh
```

This script will:
- Check if Docker is running
- Create and start a PostgreSQL container with pgvector extension
- Run database migrations to create all required tables
- Verify the database is ready

**Manual Alternative:**

If you prefer to set up the database manually:

```bash
# Start PostgreSQL with pgvector
docker run -d -p 5432:5432 \
  -e POSTGRES_USER=pocgen \
  -e POSTGRES_PASSWORD=pocgen_dev_password \
  -e POSTGRES_DB=poc_generator \
  --name postgres-pocgen \
  pgvector/pgvector:pg15

# Wait for PostgreSQL to be ready
sleep 5

# Run migrations
poetry run alembic upgrade head
```

### 3. Setup Redis (Required)

The system requires Redis for message passing between agents:

```bash
# Start Redis
docker run -d -p 6379:6379 --name redis-pocgen redis:7-alpine
```

### 4. Configure Environment Variables (Optional)

Create a `.env` file for API keys:

```bash
# LLM API Keys (optional - system will use defaults if not provided)
LLM_ANTHROPIC_API_KEY=your_api_key_here
LLM_OPENAI_API_KEY=your_api_key_here

# GitHub Token (optional - for GitHub Advisory scraping)
GITHUB_TOKEN=your_github_token

# Database (uses defaults if not specified)
POSTGRES_USER=pocgen
POSTGRES_PASSWORD=pocgen_dev_password
POSTGRES_DB=poc_generator
POSTGRES_HOST=localhost
POSTGRES_PORT=5432

# Redis (uses defaults if not specified)
REDIS_HOST=localhost
REDIS_PORT=6379
```

## Running the Pipeline

### Basic Usage

Run the autonomous pipeline for any CVE:

```bash
poetry run python autonomous_pipeline.py CVE-2019-5418
```

### With Custom Options

```bash
# Specify target URL
poetry run python autonomous_pipeline.py CVE-2024-1234 --target http://vulnerable-app.local

# Use specific LLM provider
poetry run python autonomous_pipeline.py CVE-2024-1234 --llm-provider anthropic

# Skip validation (faster, for testing)
poetry run python autonomous_pipeline.py CVE-2024-1234 --skip-validation

# Disable VFFinder analysis
poetry run python autonomous_pipeline.py CVE-2024-1234 --no-vffinder
```

## Verification

### Check All Services Are Running

```bash
# Check PostgreSQL
docker ps | grep postgres-pocgen

# Check Redis
docker ps | grep redis-pocgen

# Test database connection
docker exec postgres-pocgen psql -U pocgen -d poc_generator -c "SELECT 1;"

# Test Redis connection
docker exec redis-pocgen redis-cli ping
```

### View Logs

```bash
# PostgreSQL logs
docker logs postgres-pocgen

# Redis logs
docker logs redis-pocgen
```

## Troubleshooting

### Issue: "relation does not exist" Database Error

**Solution:** Run database migrations

```bash
poetry run alembic upgrade head
```

### Issue: "Timeout reading from Redis"

**Solution:** Ensure Redis is running

```bash
docker start redis-pocgen
# OR
docker run -d -p 6379:6379 --name redis-pocgen redis:7-alpine
```

### Issue: "'Message' object has no attribute 'create_response'"

**Solution:** This was fixed in the latest version. Pull the latest changes:

```bash
git pull origin main
```

### Issue: Docker Connection Refused

**Solution:** Ensure Docker daemon is running

```bash
# Linux
sudo systemctl start docker

# macOS/Windows
# Start Docker Desktop
```

### Issue: Port Already in Use

**Solution:** Stop conflicting services or use different ports

```bash
# Find process using port 5432
lsof -i :5432

# Stop and remove existing container
docker stop postgres-pocgen && docker rm postgres-pocgen

# Start with different port
docker run -d -p 5433:5432 \
  -e POSTGRES_USER=pocgen \
  -e POSTGRES_PASSWORD=pocgen_dev_password \
  -e POSTGRES_DB=poc_generator \
  --name postgres-pocgen \
  pgvector/pgvector:pg15

# Update environment variable
export POSTGRES_PORT=5433
```

## Stopping Services

```bash
# Stop all services
docker stop postgres-pocgen redis-pocgen

# Remove containers (data will be lost)
docker rm postgres-pocgen redis-pocgen
```

## Next Steps

- See [AUTONOMOUS_SYSTEM.md](AUTONOMOUS_SYSTEM.md) for detailed system architecture
- See [README.md](README.md) for full documentation
- Check [reports/](reports/) directory for generated security reports

## Common Workflows

### Daily Development

```bash
# Start services
docker start postgres-pocgen redis-pocgen

# Run pipeline
poetry run python autonomous_pipeline.py CVE-XXXX-XXXXX

# Stop services when done
docker stop postgres-pocgen redis-pocgen
```

### Fresh Start

```bash
# Remove all data and start fresh
docker rm -f postgres-pocgen redis-pocgen
./scripts/setup_database.sh
docker run -d -p 6379:6379 --name redis-pocgen redis:7-alpine
```

### Production Deployment

See deployment documentation for production-ready configurations with:
- Persistent volume mounts for databases
- Proper secrets management
- Network isolation
- Resource limits
- Monitoring and logging
