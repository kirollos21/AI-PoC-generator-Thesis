#!/usr/bin/env bash
# =============================================================================
# Presentation Evaluation Script
# 8 CVEs × 8 exploit techniques — run one at a time, clean up between each
#
# Usage:
#   ./eval.sh <cve_number>     e.g.  ./eval.sh 4
#   ./eval.sh cleanup          tear down all containers + prune
#   ./eval.sh list             show all CVEs and their status
#
# CVEs 1-3 are already confirmed — start from 4.
# =============================================================================

set -euo pipefail

PROJ="$(cd "$(dirname "$0")" && pwd)"
VULHUB="$PROJ/vulhub"

# --------------- colour helpers -----------------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'
BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${CYAN}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC}   $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
fail()    { echo -e "${RED}[FAIL]${NC} $*"; }
header()  { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════${NC}"; \
            echo -e "${BOLD}${CYAN}  $*${NC}"; \
            echo -e "${BOLD}${CYAN}══════════════════════════════════════════${NC}\n"; }

# --------------- CVE catalogue ------------------------------------------------
declare -A CVE_TECHNIQUE CVE_VULHUB_DIR CVE_TARGET CVE_WAIT CVE_TIMEOUT CVE_STATUS

CVE_TECHNIQUE[1]="Path Traversal → file read"
CVE_TECHNIQUE[2]="Arbitrary Code Eval (JS engine) → RCE"
CVE_TECHNIQUE[3]="Expression Language Injection (SpEL) → RCE"
CVE_TECHNIQUE[4]="Command Injection (mod_cgi) → RCE"
CVE_TECHNIQUE[5]="Unrestricted File Upload → RCE"
CVE_TECHNIQUE[6]="SQL Injection (error-based, QuerySet.order_by)"
CVE_TECHNIQUE[7]="SSTI — OGNL expression injection → RCE"
CVE_TECHNIQUE[8]="Deserialization (remember-me cookie) → RCE"

CVE_VULHUB_DIR[1]=""   # no vulhub — already confirmed
CVE_VULHUB_DIR[2]=""
CVE_VULHUB_DIR[3]=""
CVE_VULHUB_DIR[4]="$VULHUB/httpd/CVE-2021-41773"
CVE_VULHUB_DIR[5]="$VULHUB/tomcat/CVE-2017-12615"
CVE_VULHUB_DIR[6]="$VULHUB/django/CVE-2021-35042"
CVE_VULHUB_DIR[7]="$VULHUB/struts2/s2-045"
CVE_VULHUB_DIR[8]="$VULHUB/shiro/CVE-2016-4437"

CVE_TARGET[1]="http://localhost:8080"
CVE_TARGET[2]="http://localhost:9000"
CVE_TARGET[3]="http://localhost:8080"
CVE_TARGET[4]="http://localhost:8080"
CVE_TARGET[5]="http://localhost:8080"
CVE_TARGET[6]="http://localhost:8000"
CVE_TARGET[7]="http://localhost:8080"
CVE_TARGET[8]="http://localhost:8080"

# seconds to wait after docker-compose up before running pipeline
CVE_WAIT[4]=15
CVE_WAIT[5]=15
CVE_WAIT[6]=20    # Django builds fast, migrations run on startup
CVE_WAIT[7]=15    # Struts2 starts quickly
CVE_WAIT[8]=15

# pipeline --timeout (seconds). blind SQLi needs more room.
CVE_TIMEOUT[4]=600
CVE_TIMEOUT[5]=600
CVE_TIMEOUT[6]=1200
CVE_TIMEOUT[7]=600
CVE_TIMEOUT[8]=600

CVE_STATUS[1]="CONFIRMED"
CVE_STATUS[2]="CONFIRMED"
CVE_STATUS[3]="CONFIRMED"
CVE_STATUS[4]="TODO"
CVE_STATUS[5]="TODO"
CVE_STATUS[6]="TODO"
CVE_STATUS[7]="TODO"
CVE_STATUS[8]="TODO"

declare -A CVE_ID
CVE_ID[1]="CVE-2019-5418"
CVE_ID[2]="CVE-2021-25646"
CVE_ID[3]="CVE-2022-22947"
CVE_ID[4]="CVE-2021-41773"
CVE_ID[5]="CVE-2017-12615"
CVE_ID[6]="CVE-2021-35042"
CVE_ID[7]="CVE-2017-5638"
CVE_ID[8]="CVE-2016-4437"

# Override compose paths: when set, the provisioner uses OVERRIDE strategy
# (highest priority) with this file instead of the default vulhub compose.
# Used to add healthchecks / init steps that the upstream vulhub compose lacks.
declare -A CVE_OVERRIDE_COMPOSE
CVE_OVERRIDE_COMPOSE[6]="$PROJ/debug_exploits/CVE-2021-35042/docker-compose.yml"

# --------------- list ---------------------------------------------------------
cmd_list() {
    header "Evaluation CVE List"
    printf "%-4s %-20s %-12s %s\n" "No." "CVE" "Status" "Technique"
    printf "%-4s %-20s %-12s %s\n" "---" "---" "------" "---------"
    for i in 1 2 3 4 5 6 7 8; do
        status="${CVE_STATUS[$i]}"
        colour=$NC
        [[ "$status" == "CONFIRMED" ]] && colour=$GREEN
        [[ "$status" == "TODO"      ]] && colour=$YELLOW
        printf "${colour}%-4s %-20s %-12s %s${NC}\n" \
            "$i" "${CVE_ID[$i]}" "$status" "${CVE_TECHNIQUE[$i]}"
    done
    echo
}

# --------------- cleanup ------------------------------------------------------
cmd_cleanup() {
    header "Cleanup — stopping all eval containers"

    for i in 4 5 6 7 8; do
        dir="${CVE_VULHUB_DIR[$i]}"
        if [[ -f "$dir/docker-compose.yml" ]]; then
            info "Tearing down ${CVE_ID[$i]} (${dir##*/vulhub/})..."
            (cd "$dir" && docker compose down -v --remove-orphans 2>/dev/null || true)
        fi
    done

    info "Pruning dangling images and unused volumes..."
    docker system prune -f
    success "Cleanup complete."
}

# --------------- wait for HTTP ------------------------------------------------
wait_for_http() {
    local url="$1" seconds="$2"
    info "Waiting up to ${seconds}s for $url to respond..."
    local deadline=$(( $(date +%s) + seconds ))
    until curl -sf --max-time 3 "$url" -o /dev/null 2>/dev/null; do
        if (( $(date +%s) >= deadline )); then
            warn "Timed out waiting for $url — proceeding anyway."
            return 0
        fi
        sleep 5
    done
    success "$url is up."
}

# --------------- run a single CVE ---------------------------------------------
cmd_run() {
    local n="$1"

    if [[ -z "${CVE_ID[$n]+x}" ]]; then
        fail "Unknown CVE number: $n (valid: 1-8)"
        exit 1
    fi

    local cve="${CVE_ID[$n]}"
    local technique="${CVE_TECHNIQUE[$n]}"
    local target="${CVE_TARGET[$n]}"
    local status="${CVE_STATUS[$n]}"

    header "CVE $n / 8 — $cve"
    info "Technique : $technique"
    info "Target    : $target"
    info "Status    : $status"

    if [[ "$status" == "CONFIRMED" ]]; then
        warn "This CVE is already confirmed. Re-running anyway for a fresh trace."
    fi

    # --- bring up vulhub environment (if applicable) --------------------------
    local dir="${CVE_VULHUB_DIR[$n]:-}"
    if [[ -n "$dir" ]]; then
        info "Starting vulhub environment: ${dir##*vulhub/}"
        (cd "$dir" && docker compose up -d)

        local wait="${CVE_WAIT[$n]}"
        info "Sleeping ${wait}s for services to initialise..."
        sleep "$wait"

        # extra readiness check
        wait_for_http "$target" 60
    fi

    # --- run pipeline ---------------------------------------------------------
    local timeout="${CVE_TIMEOUT[$n]:-600}"
    info "Launching autonomous pipeline (timeout=${timeout}s)..."

    # Pass override compose path if configured for this CVE so the provisioner
    # uses the OVERRIDE strategy (which preserves healthchecks / init steps).
    local override_compose="${CVE_OVERRIDE_COMPOSE[$n]:-}"
    if [[ -n "$override_compose" ]]; then
        info "Using override compose: $override_compose"
    fi
    echo

    cd "$PROJ"
    ENV_OVERRIDE_COMPOSE_PATH="$override_compose" \
    poetry run python autonomous_pipeline.py "$cve" \
        --target "$target" \
        --timeout "$timeout"

    local exit_code=$?
    echo
    if [[ $exit_code -eq 0 ]]; then
        success "$cve pipeline finished successfully."
    else
        fail "$cve pipeline exited with code $exit_code."
    fi

    # --- tear down + prune ----------------------------------------------------
    if [[ -n "$dir" ]]; then
        echo
        info "Tearing down containers for $cve..."
        (cd "$dir" && docker compose down -v --remove-orphans)
        docker system prune -f
        success "Containers removed. RAM freed."
    fi
}

# --------------- entrypoint ---------------------------------------------------
case "${1:-}" in
    list|ls)    cmd_list ;;
    cleanup)    cmd_cleanup ;;
    [1-8])      cmd_run "$1" ;;
    *)
        echo "Usage: $0 <1-8 | list | cleanup>"
        echo
        echo "  $0 list        — show all 8 CVEs and their status"
        echo "  $0 4           — run CVE #4 (CVE-2021-41773)"
        echo "  $0 cleanup     — stop all containers and prune"
        echo
        cmd_list
        ;;
esac
