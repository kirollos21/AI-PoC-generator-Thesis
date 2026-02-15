#!/bin/bash
# Setup vulnerable targets for validation testing

set -e

echo "Setting up vulnerable target environments..."

# Create validation network
docker network create poc-validation-network 2>/dev/null || echo "Network already exists"

# Deploy DVWA (Damn Vulnerable Web Application)
echo "Deploying DVWA..."
docker run -d \
  --name dvwa \
  --network poc-validation-network \
  -p 8080:80 \
  vulnerables/web-dvwa:latest

# Wait for DVWA to start
sleep 10

# Configure DVWA to low security
docker exec dvwa sh -c "echo \"<?php \$GLOBALS['dvwa']['security'] = 'low'; ?>\" > /var/www/html/config.inc.php"

echo "DVWA available at: http://localhost:8080"
echo "Default credentials: admin / password"

# Deploy vulnerable RCE target (optional)
echo "Deploying vulnerable RCE target..."
docker run -d \
  --name vuln-rce \
  --network poc-validation-network \
  -p 8081:8080 \
  hmlio/vaas-cve-2014-6271:latest || echo "RCE target deployment failed or already exists"

echo "Vulnerable RCE target available at: http://localhost:8081"

# Deploy WebGoat (optional)
echo "Deploying WebGoat..."
docker run -d \
  --name webgoat \
  --network poc-validation-network \
  -p 8082:8080 \
  webgoat/webgoat:latest || echo "WebGoat deployment failed or already exists"

echo "WebGoat available at: http://localhost:8082/WebGoat"

echo ""
echo "Setup complete! Vulnerable targets running:"
echo "  - DVWA: http://localhost:8080"
echo "  - RCE Target: http://localhost:8081"
echo "  - WebGoat: http://localhost:8082/WebGoat"
echo ""
echo "To stop all targets:"
echo "  docker stop dvwa vuln-rce webgoat"
echo "  docker rm dvwa vuln-rce webgoat"
