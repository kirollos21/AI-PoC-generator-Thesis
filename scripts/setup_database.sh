#!/bin/bash
# Database Setup Script for PoC Generator
# This script ensures PostgreSQL with pgvector is running and initialized

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "=========================================="
echo "PoC Generator - Database Setup"
echo "=========================================="
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo -e "${RED}Error: Docker is not installed${NC}"
    echo "Please install Docker first: https://docs.docker.com/get-docker/"
    exit 1
fi

# Check if Docker is running
if ! docker info &> /dev/null; then
    echo -e "${RED}Error: Docker is not running${NC}"
    echo "Please start Docker and try again"
    exit 1
fi

echo -e "${GREEN}✓ Docker is installed and running${NC}"

# Database configuration
POSTGRES_USER=${POSTGRES_USER:-pocgen}
POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-pocgen_dev_password}
POSTGRES_DB=${POSTGRES_DB:-poc_generator}
POSTGRES_PORT=${POSTGRES_PORT:-5432}
CONTAINER_NAME="postgres-pocgen"

# Check if PostgreSQL container already exists
if docker ps -a --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
    echo -e "${YELLOW}PostgreSQL container already exists${NC}"

    # Check if it's running
    if docker ps --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
        echo -e "${GREEN}✓ PostgreSQL is already running${NC}"
    else
        echo "Starting existing PostgreSQL container..."
        docker start ${CONTAINER_NAME}
        sleep 3
        echo -e "${GREEN}✓ PostgreSQL started${NC}"
    fi
else
    echo "Creating PostgreSQL container with pgvector extension..."

    # Check if port is already in use
    if lsof -Pi :${POSTGRES_PORT} -sTCP:LISTEN -t >/dev/null 2>&1; then
        echo -e "${RED}Error: Port ${POSTGRES_PORT} is already in use${NC}"
        echo "Please stop the service using this port or change POSTGRES_PORT"
        exit 1
    fi

    # Pull and run PostgreSQL with pgvector
    docker run -d \
        -p ${POSTGRES_PORT}:5432 \
        -e POSTGRES_USER=${POSTGRES_USER} \
        -e POSTGRES_PASSWORD=${POSTGRES_PASSWORD} \
        -e POSTGRES_DB=${POSTGRES_DB} \
        --name ${CONTAINER_NAME} \
        pgvector/pgvector:pg15

    echo "Waiting for PostgreSQL to be ready..."
    sleep 5

    # Wait for PostgreSQL to be ready
    for i in {1..30}; do
        if docker exec ${CONTAINER_NAME} pg_isready -U ${POSTGRES_USER} > /dev/null 2>&1; then
            echo -e "${GREEN}✓ PostgreSQL is ready${NC}"
            break
        fi
        if [ $i -eq 30 ]; then
            echo -e "${RED}Error: PostgreSQL failed to start${NC}"
            docker logs ${CONTAINER_NAME}
            exit 1
        fi
        sleep 1
    done
fi

# Check database connection
echo ""
echo "Testing database connection..."
if docker exec ${CONTAINER_NAME} psql -U ${POSTGRES_USER} -d ${POSTGRES_DB} -c "SELECT 1;" > /dev/null 2>&1; then
    echo -e "${GREEN}✓ Database connection successful${NC}"
else
    echo -e "${RED}Error: Cannot connect to database${NC}"
    exit 1
fi

# Run Alembic migrations
echo ""
echo "Running database migrations..."
cd "$(dirname "$0")/.."

if poetry run alembic upgrade head; then
    echo -e "${GREEN}✓ Database migrations completed${NC}"
else
    echo -e "${RED}Error: Migration failed${NC}"
    exit 1
fi

# Show database info
echo ""
echo "=========================================="
echo "Database Setup Complete!"
echo "=========================================="
echo ""
echo "Connection Details:"
echo "  Host: localhost"
echo "  Port: ${POSTGRES_PORT}"
echo "  Database: ${POSTGRES_DB}"
echo "  User: ${POSTGRES_USER}"
echo "  Password: ${POSTGRES_PASSWORD}"
echo ""
echo "Container Management:"
echo "  Stop:    docker stop ${CONTAINER_NAME}"
echo "  Start:   docker start ${CONTAINER_NAME}"
echo "  Remove:  docker rm -f ${CONTAINER_NAME}"
echo "  Logs:    docker logs ${CONTAINER_NAME}"
echo ""
echo -e "${GREEN}You can now run the autonomous pipeline!${NC}"
echo ""
