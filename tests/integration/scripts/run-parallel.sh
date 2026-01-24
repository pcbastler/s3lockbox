#!/usr/bin/env bash
# Parallel Test Orchestrator
# Runs tests in parallel with isolated backends per test instance
#
# Usage:
#   ./run-parallel.sh                    # Run all tests with default parallelism
#   ./run-parallel.sh -p 8               # Run with 8 parallel instances
#   ./run-parallel.sh -s test-basic-ops  # Run specific suite
#   ./run-parallel.sh -t GET-001         # Run specific test

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INTEGRATION_DIR="$(dirname "$SCRIPT_DIR")"
PROJECT_ROOT="$(dirname "$(dirname "$INTEGRATION_DIR")")"

# =============================================================================
# Configuration
# =============================================================================

PARALLELISM="${PARALLELISM:-4}"
SUITE_FILTER="${SUITE_FILTER:-}"
TEST_FILTER="${TEST_FILTER:-}"
RESULTS_DIR="${RESULTS_DIR:-${INTEGRATION_DIR}/results}"
DOCKER_COMPOSE_FILE="${INTEGRATION_DIR}/docker-compose.yml"
TIMEOUT_PER_TEST="${TIMEOUT_PER_TEST:-300}"  # 5 minutes per test

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'
BOLD='\033[1m'

# =============================================================================
# Logging
# =============================================================================

log_info() {
    echo -e "${BLUE}[INFO]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

log_success() {
    echo -e "${GREEN}[OK]${NC} $*"
}

# =============================================================================
# Parse Arguments
# =============================================================================

while getopts "p:s:t:h" opt; do
    case $opt in
        p) PARALLELISM="$OPTARG" ;;
        s) SUITE_FILTER="$OPTARG" ;;
        t) TEST_FILTER="$OPTARG" ;;
        h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  -p NUM    Parallelism level (default: 4)"
            echo "  -s SUITE  Run specific test suite"
            echo "  -t TEST   Run specific test (e.g., GET-001)"
            echo "  -h        Show this help"
            echo ""
            echo "Environment variables:"
            echo "  PARALLELISM         Number of parallel test instances"
            echo "  SUITE_FILTER        Filter to specific suite"
            echo "  TEST_FILTER         Filter to specific test ID"
            echo "  TIMEOUT_PER_TEST    Timeout per test in seconds (default: 300)"
            exit 0
            ;;
        \?)
            log_error "Invalid option: -$OPTARG"
            exit 1
            ;;
    esac
done

# =============================================================================
# Test Discovery
# =============================================================================

# List of available test suites
AVAILABLE_SUITES=(
    "test-basic-ops.sh"
    "test-multipart.sh"
    "test-range.sh"
    "test-listing.sh"
    "test-copy.sh"
    "test-integrity.sh"
    "test-edge-cases.sh"
)

# Get list of suites to run
get_suites() {
    if [[ -n "$SUITE_FILTER" ]]; then
        echo "${SUITE_FILTER}.sh"
    else
        printf '%s\n' "${AVAILABLE_SUITES[@]}"
    fi
}

# =============================================================================
# Docker Compose Helpers
# =============================================================================

# Generate unique project name for isolation
get_project_name() {
    local instance_id="$1"
    echo "s3lockbox-test-${instance_id}"
}

# Start isolated test stack
start_test_stack() {
    local instance_id="$1"
    local project_name
    project_name=$(get_project_name "$instance_id")

    log_info "Starting test stack: $project_name"

    # Start minio and s3lockbox
    docker compose -f "$DOCKER_COMPOSE_FILE" -p "$project_name" up -d minio s3lockbox >/dev/null 2>&1

    # Wait for services
    local retries=30
    while [[ $retries -gt 0 ]]; do
        if docker compose -f "$DOCKER_COMPOSE_FILE" -p "$project_name" exec -T s3lockbox \
            wget -q --spider http://localhost:9000/_health 2>/dev/null; then
            break
        fi
        sleep 1
        ((retries--))
    done

    if [[ $retries -eq 0 ]]; then
        log_error "Stack $project_name failed to start"
        return 1
    fi

    # Setup bucket
    docker compose -f "$DOCKER_COMPOSE_FILE" -p "$project_name" run --rm minio-setup >/dev/null 2>&1
}

# Stop test stack
stop_test_stack() {
    local instance_id="$1"
    local project_name
    project_name=$(get_project_name "$instance_id")

    docker compose -f "$DOCKER_COMPOSE_FILE" -p "$project_name" down -v --remove-orphans >/dev/null 2>&1 || true
}

# Run test in isolated stack
run_test_in_stack() {
    local instance_id="$1"
    local suite="$2"
    local test_id="${3:-}"
    local project_name
    project_name=$(get_project_name "$instance_id")

    local env_args="-e RUN_SUITE=$suite"
    if [[ -n "$test_id" ]]; then
        env_args="$env_args -e TEST_FILTER=$test_id"
    fi

    # Run testrunner
    docker compose -f "$DOCKER_COMPOSE_FILE" -p "$project_name" run --rm \
        $env_args \
        testrunner /tests/run-all.sh 2>&1
}

# =============================================================================
# Parallel Execution
# =============================================================================

# Semaphore for parallel control
SEMAPHORE_DIR=""
cleanup_semaphore() {
    if [[ -n "$SEMAPHORE_DIR" && -d "$SEMAPHORE_DIR" ]]; then
        rm -rf "$SEMAPHORE_DIR"
    fi
}
trap cleanup_semaphore EXIT

init_semaphore() {
    SEMAPHORE_DIR=$(mktemp -d)
    for ((i=0; i<PARALLELISM; i++)); do
        touch "$SEMAPHORE_DIR/slot-$i"
    done
}

acquire_slot() {
    while true; do
        for ((i=0; i<PARALLELISM; i++)); do
            if mv "$SEMAPHORE_DIR/slot-$i" "$SEMAPHORE_DIR/slot-$i.locked" 2>/dev/null; then
                echo "$i"
                return
            fi
        done
        sleep 0.5
    done
}

release_slot() {
    local slot="$1"
    mv "$SEMAPHORE_DIR/slot-$slot.locked" "$SEMAPHORE_DIR/slot-$slot" 2>/dev/null || true
}

# Run a single test with isolation
run_single_test() {
    local suite="$1"
    local test_id="${2:-}"
    local result_file="$3"

    local slot
    slot=$(acquire_slot)
    local instance_id="${slot}-$$-$(date +%s%N)"

    local start_time
    start_time=$(date +%s)

    # Start stack
    if ! start_test_stack "$instance_id"; then
        echo "STACK_FAILED" > "$result_file"
        release_slot "$slot"
        return 1
    fi

    # Run test
    local output
    local exit_code=0
    output=$(timeout "$TIMEOUT_PER_TEST" run_test_in_stack "$instance_id" "$suite" "$test_id" 2>&1) || exit_code=$?

    local end_time
    end_time=$(date +%s)
    local duration=$((end_time - start_time))

    # Cleanup
    stop_test_stack "$instance_id"
    release_slot "$slot"

    # Write result
    {
        echo "suite:$suite"
        echo "test:${test_id:-all}"
        echo "exit_code:$exit_code"
        echo "duration:$duration"
        echo "---OUTPUT---"
        echo "$output"
    } > "$result_file"

    return $exit_code
}

# =============================================================================
# Result Collection
# =============================================================================

collect_results() {
    local results_dir="$1"

    local total=0
    local passed=0
    local failed=0
    local skipped=0

    echo ""
    echo -e "${BOLD}===============================================================================${NC}"
    echo -e "${BOLD} Parallel Test Results${NC}"
    echo -e "${BOLD}===============================================================================${NC}"
    echo ""

    for result_file in "$results_dir"/result-*.txt; do
        [[ -f "$result_file" ]] || continue
        ((total++))

        local suite test exit_code duration
        suite=$(grep "^suite:" "$result_file" | cut -d: -f2-)
        test=$(grep "^test:" "$result_file" | cut -d: -f2-)
        exit_code=$(grep "^exit_code:" "$result_file" | cut -d: -f2-)
        duration=$(grep "^duration:" "$result_file" | cut -d: -f2-)

        if [[ "$exit_code" == "0" ]]; then
            ((passed++))
            echo -e "  ${GREEN}PASS${NC} [$suite] $test (${duration}s)"
        else
            ((failed++))
            echo -e "  ${RED}FAIL${NC} [$suite] $test (${duration}s, exit=$exit_code)"

            # Show failure output
            if [[ -f "$result_file" ]]; then
                echo -e "  ${YELLOW}Output:${NC}"
                sed -n '/---OUTPUT---/,$p' "$result_file" | tail -20 | sed 's/^/    /'
            fi
        fi
    done

    echo ""
    echo -e "${BOLD}-------------------------------------------------------------------------------${NC}"
    echo -e " Total:   $total"
    echo -e " ${GREEN}Passed:  $passed${NC}"
    echo -e " ${RED}Failed:  $failed${NC}"
    echo -e "${BOLD}-------------------------------------------------------------------------------${NC}"

    [[ $failed -eq 0 ]]
}

# =============================================================================
# Main
# =============================================================================

main() {
    echo ""
    echo -e "${BOLD}===============================================================================${NC}"
    echo -e "${BOLD} S3 Lockbox Integration Tests - Parallel Runner${NC}"
    echo -e "${BOLD}===============================================================================${NC}"
    echo ""
    echo -e " Parallelism: ${CYAN}$PARALLELISM${NC}"
    echo -e " Suite:       ${CYAN}${SUITE_FILTER:-all}${NC}"
    echo -e " Test:        ${CYAN}${TEST_FILTER:-all}${NC}"
    echo ""

    # Prepare results directory
    mkdir -p "$RESULTS_DIR"
    rm -f "$RESULTS_DIR"/result-*.txt

    # Initialize semaphore
    init_semaphore

    # Get suites to run
    local suites
    mapfile -t suites < <(get_suites)

    log_info "Running ${#suites[@]} test suite(s) with parallelism $PARALLELISM"

    # Track background jobs
    local pids=()
    local test_num=0

    for suite in "${suites[@]}"; do
        ((test_num++))
        local result_file="$RESULTS_DIR/result-${test_num}.txt"

        log_info "Queueing: $suite"

        # Run in background
        run_single_test "$suite" "$TEST_FILTER" "$result_file" &
        pids+=($!)

        # Rate limit job spawning
        sleep 0.2
    done

    # Wait for all jobs
    log_info "Waiting for ${#pids[@]} tests to complete..."

    local any_failed=0
    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            any_failed=1
        fi
    done

    # Collect and display results
    if ! collect_results "$RESULTS_DIR"; then
        any_failed=1
    fi

    # Write summary
    cat > "$RESULTS_DIR/summary.json" << EOF
{
    "timestamp": "$(date -Iseconds)",
    "parallelism": $PARALLELISM,
    "suites": ${#suites[@]},
    "success": $([[ $any_failed -eq 0 ]] && echo "true" || echo "false")
}
EOF

    if [[ $any_failed -eq 0 ]]; then
        log_success "All tests passed!"
        exit 0
    else
        log_error "Some tests failed"
        exit 1
    fi
}

main "$@"
