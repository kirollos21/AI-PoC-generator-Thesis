# Vulnerable Target Setup for Validation

## Overview

To properly validate exploits, you need vulnerable target applications running in the same Docker network as the validation containers.

## Quick Setup

Run the setup script:

```bash
chmod +x scripts/setup_vulnerable_targets.sh
./scripts/setup_vulnerable_targets.sh
```

## Manual Setup

### 1. Create Validation Network

```bash
docker network create poc-validation-network
```

### 2. Deploy DVWA (SQL Injection, XSS)

```bash
docker run -d \
  --name dvwa \
  --network poc-validation-network \
  -p 8080:80 \
  vulnerables/web-dvwa:latest
```

Configure DVWA security to low:
```bash
docker exec dvwa sh -c "echo \"<?php \\\$GLOBALS['dvwa']['security'] = 'low'; ?>\" > /var/www/html/config.inc.php"
```

Access: http://localhost:8080 (admin / password)

### 3. Deploy Shellshock RCE Target

```bash
docker run -d \
  --name vuln-rce \
  --network poc-validation-network \
  -p 8081:8080 \
  hmlio/vaas-cve-2014-6271:latest
```

### 4. Configure Target URLs

Update `.env`:

```bash
# For DVWA targets (SQLi, XSS)
VALIDATION_DEFAULT_TARGET_URL=http://dvwa:80

# Or specify per-CVE via --target flag
poetry run python autonomous_pipeline.py CVE-2019-5418 --target http://dvwa:80
```

## Testing Validation

Test that exploits can reach targets:

```bash
# Run pipeline with network mode enabled
VALIDATION_NETWORK_MODE=bridge poetry run python autonomous_pipeline.py CVE-2019-5418 --target http://dvwa:80
```

Check validation results in the generated report - should show:
- Network activity detected
- Non-empty execution logs
- Success indicators found

## Cleanup

Stop and remove targets:

```bash
docker stop dvwa vuln-rce webgoat
docker rm dvwa vuln-rce webgoat
docker network rm poc-validation-network
```
