#!/usr/bin/env bash
# Main test orchestrator
# Runs all integration tests or a specific test/suite

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load common functions
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

# =============================================================================
# Configuration
# =============================================================================

TEST_ID="${TEST_ID:-all}"
SKIP_SETUP="${SKIP_SETUP:-false}"
SKIP_CLEANUP="${SKIP_CLEANUP:-false}"
RUN_SUITE="${RUN_SUITE:-}"

# =============================================================================
# Test Suites
# =============================================================================

declare -a TEST_SUITES=(
    "test-basic-ops.sh"
    "test-multipart.sh"
    "test-listing.sh"
    "test-copy.sh"
    "test-range.sh"
    "test-integrity.sh"
    "test-edge-cases.sh"
    "test-cli.sh"
    "test-decrypt-standalone.sh"
)

# =============================================================================
# Main Functions
# =============================================================================

setup() {
    log_info "Setting up integration tests..."

    # Wait for S3 Lockbox to be ready by checking if we can list the bucket
    # Use s3api list-objects-v2 instead of s3 ls for better compatibility
    log_info "Waiting for S3 Lockbox to be ready..."
    local max_attempts=60
    for ((i=1; i<=max_attempts; i++)); do
        if $AWS s3api list-objects-v2 --bucket "${TEST_BUCKET}" > /dev/null 2>&1; then
            log_info "S3 Lockbox ready after $i attempts"
            break
        fi
        if [[ $i -eq $max_attempts ]]; then
            log_error "S3 Lockbox not ready after $max_attempts attempts"
            return 1
        fi
        sleep 2
    done

    # Create test bucket (should already exist from minio-setup)
    setup_bucket "$TEST_BUCKET"

    # Generate test files
    create_test_files "/testdata/generated"
    create_special_name_files "/testdata/special-names"

    log_info "Setup complete"
}

run_suite() {
    local suite="$1"
    local suite_path="${SCRIPT_DIR}/${suite}"

    if [[ ! -f "$suite_path" ]]; then
        log_warn "Suite not found: $suite"
        return 0
    fi

    log_suite "$suite"

    # Source the suite so test counters are shared
    # Temporarily disable errexit since test failures shouldn't exit the script
    local suite_failed=0
    set +e
    source "$suite_path"
    suite_failed=$?
    set -e

    if [[ $suite_failed -eq 0 ]]; then
        log_info "Suite $suite completed successfully"
    else
        log_warn "Suite $suite had failures"
    fi
}

run_all_suites() {
    for suite in "${TEST_SUITES[@]}"; do
        # Check if suite file exists
        if [[ -f "${SCRIPT_DIR}/${suite}" ]]; then
            run_suite "$suite"
        else
            log_warn "Suite file not found: $suite (skipping)"
        fi
    done
}

run_single_test() {
    local test_id="$1"

    log_info "Running single test: $test_id"

    # Determine which suite contains this test
    local suite=""
    case "$test_id" in
        PUT-*|GET-*|DEL-*|HEAD-*) suite="test-basic-ops.sh" ;;
        MPU-*) suite="test-multipart.sh" ;;
        BKT-*) suite="test-listing.sh" ;;
        COPY-*) suite="test-copy.sh" ;;
        INT-*) suite="test-integrity.sh" ;;
        CLI-*) suite="test-cli.sh" ;;
        DECRYPT-STANDALONE-*) suite="test-decrypt-standalone.sh" ;;
        *) log_error "Unknown test ID: $test_id"; return 1 ;;
    esac

    # Run specific test
    TEST_FILTER="$test_id" run_suite "$suite"
}

cleanup() {
    if [[ "$SKIP_CLEANUP" == "true" ]]; then
        log_info "Skipping cleanup (SKIP_CLEANUP=true)"
        return 0
    fi

    log_info "Cleaning up..."
    cleanup_test_files "/testdata"
    cleanup_prefix "$TEST_BUCKET"
    log_info "Cleanup complete"
}

print_config() {
    echo ""
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD} Integration Test Configuration${NC}"
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo " Endpoint:     $S3_ENDPOINT"
    echo " Bucket:       $TEST_BUCKET"
    echo " Test ID:      $TEST_ID"
    echo ""
    echo " Features:"
    echo "   copy_object:  ${FEATURE_COPY_OBJECT:-true}"
    echo "   conditional:  ${FEATURE_CONDITIONAL:-true}"
    echo "   versioning:   ${FEATURE_VERSIONING:-false}"
    echo "   lifecycle:    ${FEATURE_LIFECYCLE:-false}"
    echo "   aad:          ${AAD_ENABLED:-false}"
    echo "   auth:         ${AUTH_SIGV4_ENABLED:-false}"
    echo "   presign:      ${PRESIGN_ENABLED:-false}"
    echo "   rate_limit:   ${RATE_LIMIT_ENABLED:-false}"
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo ""
}

main() {
    print_config

    # Setup unless skipped
    if [[ "$SKIP_SETUP" != "true" ]]; then
        setup
    fi

    # Run tests
    if [[ -n "$RUN_SUITE" ]]; then
        # Run specific suite
        run_suite "$RUN_SUITE"
    elif [[ "$TEST_ID" != "all" ]]; then
        # Run specific test
        run_single_test "$TEST_ID"
    else
        # Run all suites
        run_all_suites
    fi

    # Print summary
    print_summary

    # Cleanup
    cleanup

    # Return appropriate exit code
    if [[ $TESTS_FAILED -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

# Run main
main "$@"
