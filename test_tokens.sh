#!/bin/bash
#
# Test API Tokens for NVD and GitHub
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'
BOLD='\033[1m'

print_msg() {
    local color=$1
    shift
    echo -e "${color}$@${NC}"
}

print_msg "$CYAN" "\n════════════════════════════════════════════════════════════════════════════"
print_msg "$BOLD$CYAN" "  🔑 Testing API Tokens"
print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"

# Load .env file
if [ -f .env ]; then
    export $(cat .env | grep -v '^#' | xargs)
    print_msg "$GREEN" "✅ .env file loaded"
else
    print_msg "$RED" "❌ .env file not found!"
    exit 1
fi

echo ""

# Test NVD API Key
print_msg "$BLUE" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print_msg "$BOLD$BLUE" "  1️⃣  Testing NVD API Key"
print_msg "$BLUE" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if [ -z "$NVD_API_KEY" ]; then
    print_msg "$YELLOW" "  ⚠️  NVD_API_KEY not set in .env file"
    print_msg "$YELLOW" "     You can still use NVD without a key (5 requests/30s)"
    echo ""
else
    print_msg "$CYAN" "  ► NVD API Key found (${#NVD_API_KEY} characters)"
    print_msg "$CYAN" "  ► Testing with CVE-2021-44228 (Log4Shell)..."
    echo ""

    RESPONSE=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
        -H "apiKey: $NVD_API_KEY" \
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228")

    HTTP_CODE=$(echo "$RESPONSE" | grep "HTTP_CODE:" | cut -d: -f2)

    if [ "$HTTP_CODE" = "200" ]; then
        print_msg "$GREEN" "  ✅ NVD API Key is VALID!"
        print_msg "$GREEN" "     Status: 200 OK"
        print_msg "$GREEN" "     Rate Limit: 50 requests per 30 seconds"

        # Show some data
        CVE_DATA=$(echo "$RESPONSE" | grep -v "HTTP_CODE:")
        DESCRIPTION=$(echo "$CVE_DATA" | grep -o '"value":"[^"]*"' | head -1 | cut -d'"' -f4)
        if [ ! -z "$DESCRIPTION" ]; then
            print_msg "$CYAN" "\n  📝 Sample Data Retrieved:"
            print_msg "$NC" "     ${DESCRIPTION:0:80}..."
        fi
    elif [ "$HTTP_CODE" = "403" ]; then
        print_msg "$RED" "  ❌ NVD API Key is INVALID!"
        print_msg "$RED" "     Status: 403 Forbidden"
        print_msg "$YELLOW" "     Please check your API key at: https://nvd.nist.gov/developers/request-an-api-key"
    else
        print_msg "$YELLOW" "  ⚠️  Unexpected response code: $HTTP_CODE"
    fi
fi

echo ""

# Test GitHub Token
print_msg "$BLUE" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print_msg "$BOLD$BLUE" "  2️⃣  Testing GitHub Token"
print_msg "$BLUE" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

if [ -z "$GITHUB_TOKEN" ]; then
    print_msg "$YELLOW" "  ⚠️  GITHUB_TOKEN not set in .env file"
    print_msg "$YELLOW" "     You can still use GitHub API without a token (60 requests/hour)"
    echo ""
else
    print_msg "$CYAN" "  ► GitHub Token found (${#GITHUB_TOKEN} characters)"
    print_msg "$CYAN" "  ► Testing authentication..."
    echo ""

    RESPONSE=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
        -H "Authorization: Bearer $GITHUB_TOKEN" \
        -H "Accept: application/vnd.github+json" \
        "https://api.github.com/user")

    HTTP_CODE=$(echo "$RESPONSE" | grep "HTTP_CODE:" | cut -d: -f2)

    if [ "$HTTP_CODE" = "200" ]; then
        print_msg "$GREEN" "  ✅ GitHub Token is VALID!"
        print_msg "$GREEN" "     Status: 200 OK"
        print_msg "$GREEN" "     Rate Limit: 5000 requests per hour"

        # Show user info
        USER_DATA=$(echo "$RESPONSE" | grep -v "HTTP_CODE:")
        USERNAME=$(echo "$USER_DATA" | grep -o '"login":"[^"]*"' | cut -d'"' -f4)
        if [ ! -z "$USERNAME" ]; then
            print_msg "$CYAN" "     Authenticated as: $USERNAME"
        fi
    elif [ "$HTTP_CODE" = "401" ]; then
        print_msg "$RED" "  ❌ GitHub Token is INVALID!"
        print_msg "$RED" "     Status: 401 Unauthorized"
        print_msg "$YELLOW" "     Please check your token at: https://github.com/settings/tokens"
    else
        print_msg "$YELLOW" "  ⚠️  Unexpected response code: $HTTP_CODE"
    fi
fi

echo ""
print_msg "$CYAN" "════════════════════════════════════════════════════════════════════════════\n"
