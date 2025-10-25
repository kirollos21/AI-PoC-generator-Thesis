#!/bin/bash

# Development environment setup script for POC Generator
# This script automates the initial setup process

set -e  # Exit on error

echo "========================================="
echo "POC Generator - Development Setup"
echo "========================================="
echo ""

# Check prerequisites
echo "Checking prerequisites..."

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2 | cut -d'.' -f1,2)
REQUIRED_VERSION="3.11"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then
    echo "❌ Python 3.11+ required, found $PYTHON_VERSION"
    exit 1
fi
echo "✓ Python $PYTHON_VERSION"

# Check Poetry
if ! command -v poetry &> /dev/null; then
    echo "❌ Poetry is not installed"
    echo "Install it with: curl -sSL https://install.python-poetry.org | python3 -"
    exit 1
fi
echo "✓ Poetry $(poetry --version | cut -d' ' -f3)"

# Check Docker
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed"
    echo "Install it from: https://docs.docker.com/get-docker/"
    exit 1
fi
echo "✓ Docker $(docker --version | cut -d' ' -f3 | tr -d ',')"

# Check Docker Compose
if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    echo "❌ Docker Compose is not installed"
    exit 1
fi
echo "✓ Docker Compose"

echo ""
echo "Installing Python dependencies..."
poetry install

echo ""
echo "Setting up environment variables..."
if [ ! -f .env ]; then
    cp .env.example .env
    echo "✓ Created .env file from .env.example"
    echo "⚠  Please edit .env and add your API keys"
else
    echo "✓ .env file already exists"
fi

echo ""
echo "Starting Docker services..."
docker-compose up -d

echo ""
echo "Waiting for services to be ready..."
sleep 5

# Check PostgreSQL
until docker-compose exec -T postgres pg_isready -U pocgen &> /dev/null; do
    echo "Waiting for PostgreSQL..."
    sleep 2
done
echo "✓ PostgreSQL is ready"

# Check Redis
until docker-compose exec -T redis redis-cli -a pocgen_redis_password ping &> /dev/null; do
    echo "Waiting for Redis..."
    sleep 2
done
echo "✓ Redis is ready"

echo ""
echo "Installing pre-commit hooks..."
poetry run pre-commit install
echo "✓ Pre-commit hooks installed"

echo ""
echo "========================================="
echo "✓ Development environment setup complete!"
echo "========================================="
echo ""
echo "Next steps:"
echo "  1. Edit .env and add your API keys"
echo "  2. Run: poetry run alembic upgrade head (when migrations are ready)"
echo "  3. Run: poetry run poc-gen --help"
echo ""
echo "Useful commands:"
echo "  poetry run poc-gen generate CVE-2023-12345"
echo "  poetry run pytest"
echo "  docker-compose logs -f"
echo ""
