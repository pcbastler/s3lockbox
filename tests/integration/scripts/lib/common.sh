#!/usr/bin/env bash
# Common functions for integration tests
# Provides logging, assertions, and test utilities

# Only set errexit if this is the first time being sourced
# (run-all.sh will disable errexit before sourcing test suites)
if [[ -z "${_COMMON_SH_SOURCED:-}" ]]; then
    set -euo pipefail
fi

# =============================================================================
# Configuration
# =============================================================================

S3_ENDPOINT="${S3_ENDPOINT:-http://s3lockbox:9000}"
MINIO_ENDPOINT="${MINIO_ENDPOINT:-http://minio:9000}"
TEST_BUCKET="${TEST_BUCKET:-test-bucket}"
RESULTS_DIR="${RESULTS_DIR:-/results}"
TEST_ID="${TEST_ID:-unknown}"

# AWS CLI with custom endpoint (through s3lockbox proxy - decrypts automatically)
AWS="aws --endpoint-url ${S3_ENDPOINT}"

# AWS CLI direct to MinIO (bypasses proxy - sees raw encrypted data)
AWS_MINIO="aws --endpoint-url ${MINIO_ENDPOINT}"

# =============================================================================
# Colors and Formatting
# =============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# =============================================================================
# Test Counters (only initialize once)
# =============================================================================

# Use parameter expansion to only initialize if not already set
# This allows sourcing this file multiple times without resetting counters
TESTS_RUN=${TESTS_RUN:-0}
TESTS_PASSED=${TESTS_PASSED:-0}
TESTS_FAILED=${TESTS_FAILED:-0}
TESTS_SKIPPED=${TESTS_SKIPPED:-0}
CURRENT_SUITE="${CURRENT_SUITE:-}"
# Arrays need special handling for idempotency
if [[ -z "${_COMMON_SH_SOURCED:-}" ]]; then
    FAILED_TESTS=()
    SKIPPED_TESTS=()
fi

# =============================================================================
# Logging Functions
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

log_debug() {
    if [[ "${DEBUG:-false}" == "true" ]]; then
        echo -e "${CYAN}[DEBUG]${NC} $*"
    fi
}

log_suite() {
    CURRENT_SUITE="$1"
    echo ""
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD} Suite: $1${NC}"
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
}

log_test_start() {
    local test_id="$1"
    local desc="${2:-}"
    echo -e "${CYAN}[TEST]${NC} ${test_id}: ${desc}"
}

log_pass() {
    local test_id="$1"
    local actual="${2:-}"
    local expected="${3:-}"
    echo -e "  ${GREEN}✓ PASS${NC} ${test_id}"
    if [[ -n "$actual" && -n "$expected" ]]; then
        echo -e "    ${GREEN}→ got: ${actual}, expected: ${expected}${NC}"
    fi
    TESTS_PASSED=$((TESTS_PASSED + 1))
    TESTS_RUN=$((TESTS_RUN + 1))
}

log_fail() {
    local test_id="$1"
    local actual="${2:-}"
    local expected="${3:-}"
    local reason="${4:-}"
    echo -e "  ${RED}✗ FAIL${NC} ${test_id}"
    if [[ -n "$actual" && -n "$expected" ]]; then
        echo -e "    ${RED}→ got: ${actual}, expected: ${expected}${NC}"
    fi
    if [[ -n "$reason" ]]; then
        echo -e "    ${RED}→ reason: ${reason}${NC}"
    fi
    FAILED_TESTS+=("${test_id}")
    TESTS_FAILED=$((TESTS_FAILED + 1))
    TESTS_RUN=$((TESTS_RUN + 1))
}

log_skip() {
    local test_id="$1"
    local reason="${2:-dependency failed}"
    echo -e "  ${YELLOW}⊘ SKIP${NC} ${test_id} (${reason})"
    SKIPPED_TESTS+=("${test_id}")
    TESTS_SKIPPED=$((TESTS_SKIPPED + 1))
}

# =============================================================================
# Assertion Functions
# =============================================================================

# Assert two values are equal
assert_equals() {
    local expected="$1"
    local actual="$2"
    local test_id="${3:-assertion}"

    if [[ "$expected" == "$actual" ]]; then
        log_pass "$test_id" "$actual" "$expected"
        return 0
    else
        log_fail "$test_id" "$actual" "$expected"
        return 1
    fi
}

# Assert command succeeds (exit code 0)
assert_success() {
    local test_id="$1"
    shift
    local output
    local exit_code=0

    output=$("$@" 2>&1) || exit_code=$?

    if [[ $exit_code -eq 0 ]]; then
        log_pass "$test_id"
        return 0
    else
        log_fail "$test_id" "exit=$exit_code" "exit=0" "$output"
        return 1
    fi
}

# Assert command fails (exit code non-zero)
assert_failure() {
    local test_id="$1"
    shift
    local output
    local exit_code=0

    output=$("$@" 2>&1) || exit_code=$?

    if [[ $exit_code -ne 0 ]]; then
        log_pass "$test_id" "exit=$exit_code" "exit!=0"
        return 0
    else
        log_fail "$test_id" "exit=0" "exit!=0" "command unexpectedly succeeded"
        return 1
    fi
}

# Assert HTTP status code
assert_http_status() {
    local expected_status="$1"
    local test_id="$2"
    shift 2

    local response
    local http_code
    local body

    # Use curl to get both status and body
    response=$(curl -s -w "\n%{http_code}" "$@" 2>&1) || true
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | sed '$d')

    if [[ "$http_code" == "$expected_status" ]]; then
        log_pass "$test_id" "HTTP $http_code" "HTTP $expected_status"
        return 0
    else
        log_fail "$test_id" "HTTP $http_code" "HTTP $expected_status" "$body"
        return 1
    fi
}

# Assert file content matches expected
assert_file_equals() {
    local expected_file="$1"
    local actual_file="$2"
    local test_id="${3:-file_equals}"

    if diff -q "$expected_file" "$actual_file" > /dev/null 2>&1; then
        log_pass "$test_id"
        return 0
    else
        local diff_output
        diff_output=$(diff "$expected_file" "$actual_file" 2>&1 | head -20)
        log_fail "$test_id" "files differ" "files equal" "$diff_output"
        return 1
    fi
}

# Assert file checksum matches
assert_checksum() {
    local file="$1"
    local expected_checksum="$2"
    local test_id="${3:-checksum}"

    local actual_checksum
    actual_checksum=$(sha256sum "$file" | cut -d' ' -f1)

    if [[ "$expected_checksum" == "$actual_checksum" ]]; then
        log_pass "$test_id"
        return 0
    else
        log_fail "$test_id" "$actual_checksum" "$expected_checksum"
        return 1
    fi
}

# Assert string contains substring
assert_contains() {
    local haystack="$1"
    local needle="$2"
    local test_id="${3:-contains}"

    if [[ "$haystack" == *"$needle"* ]]; then
        log_pass "$test_id"
        return 0
    else
        log_fail "$test_id" "not found" "contains '$needle'"
        return 1
    fi
}

# Assert string matches regex
assert_matches() {
    local string="$1"
    local pattern="$2"
    local test_id="${3:-matches}"

    if [[ "$string" =~ $pattern ]]; then
        log_pass "$test_id"
        return 0
    else
        log_fail "$test_id" "'$string'" "matches '$pattern'"
        return 1
    fi
}

# =============================================================================
# Test Utilities
# =============================================================================

# Generate unique key for test isolation
unique_key() {
    local prefix="${1:-test}"
    echo "${prefix}-${TEST_ID}-$$-$(date +%s%N)"
}

# Wait for service to be ready
wait_for_service() {
    local url="$1"
    local max_attempts="${2:-30}"
    local delay="${3:-2}"

    log_info "Waiting for service at $url..."
    for ((i=1; i<=max_attempts; i++)); do
        if curl -sf "$url" > /dev/null 2>&1; then
            log_info "Service ready after $i attempts"
            return 0
        fi
        sleep "$delay"
    done

    log_error "Service not ready after $max_attempts attempts"
    return 1
}

# Create test bucket if not exists
setup_bucket() {
    local bucket="${1:-$TEST_BUCKET}"
    log_info "Setting up bucket: $bucket"
    $AWS s3 mb "s3://${bucket}" 2>/dev/null || true
}

# Clean up test objects
cleanup_prefix() {
    local bucket="${1:-$TEST_BUCKET}"
    local prefix="${2:-}"

    if [[ -n "$prefix" ]]; then
        $AWS s3 rm "s3://${bucket}/${prefix}" --recursive 2>/dev/null || true
    else
        $AWS s3 rm "s3://${bucket}" --recursive 2>/dev/null || true
    fi
}

# Upload file and return key
upload_test_file() {
    local local_path="$1"
    local remote_key="${2:-$(unique_key upload)}"

    $AWS s3 cp "$local_path" "s3://${TEST_BUCKET}/${remote_key}" > /dev/null 2>&1
    echo "$remote_key"
}

# Download file
download_test_file() {
    local remote_key="$1"
    local local_path="$2"

    $AWS s3 cp "s3://${TEST_BUCKET}/${remote_key}" "$local_path" > /dev/null 2>&1
}

# Get HTTP status for S3 operation
get_s3_status() {
    local method="$1"
    local path="$2"
    shift 2

    curl -s -o /dev/null -w "%{http_code}" -X "$method" \
        "${S3_ENDPOINT}/${path}" "$@" 2>&1 || echo "000"
}

# =============================================================================
# Expectation Handling
# =============================================================================

# Load current feature configuration from environment
get_feature_config() {
    cat << EOF
copy_object: ${FEATURE_COPY_OBJECT:-true}
conditional: ${FEATURE_CONDITIONAL:-true}
versioning: ${FEATURE_VERSIONING:-false}
lifecycle: ${FEATURE_LIFECYCLE:-false}
aad: ${AAD_ENABLED:-false}
auth: ${AUTH_SIGV4_ENABLED:-false}
presign: ${PRESIGN_ENABLED:-false}
rate_limit: ${RATE_LIMIT_ENABLED:-false}
EOF
}

# Get expected status for a test from expectations.yaml
get_expected_status() {
    local test_id="$1"
    local expectations_file="${2:-/tests/expectations.yaml}"

    # Check if test has default expectation
    local default_status
    default_status=$(yq eval ".tests.\"${test_id}\".default.status // \"\"" "$expectations_file")

    if [[ -n "$default_status" ]]; then
        echo "$default_status"
        return
    fi

    # Check conditional expectation
    local when_conditions
    when_conditions=$(yq eval ".tests.\"${test_id}\".when // {}" "$expectations_file")

    if [[ "$when_conditions" != "{}" && "$when_conditions" != "null" ]]; then
        # Evaluate conditions against current config
        local condition_met=true

        # Check each condition
        for key in $(echo "$when_conditions" | yq eval 'keys | .[]' -); do
            local expected_value
            expected_value=$(echo "$when_conditions" | yq eval ".${key}" -)

            local actual_value
            case "$key" in
                copy_object) actual_value="${FEATURE_COPY_OBJECT:-true}" ;;
                conditional) actual_value="${FEATURE_CONDITIONAL:-true}" ;;
                versioning) actual_value="${FEATURE_VERSIONING:-false}" ;;
                lifecycle) actual_value="${FEATURE_LIFECYCLE:-false}" ;;
                aad) actual_value="${AAD_ENABLED:-false}" ;;
                auth) actual_value="${AUTH_SIGV4_ENABLED:-false}" ;;
                presign) actual_value="${PRESIGN_ENABLED:-false}" ;;
                rate_limit) actual_value="${RATE_LIMIT_ENABLED:-false}" ;;
                *) actual_value="" ;;
            esac

            if [[ "$expected_value" != "$actual_value" ]]; then
                condition_met=false
                break
            fi
        done

        if [[ "$condition_met" == "true" ]]; then
            yq eval ".tests.\"${test_id}\".then.status // 200" "$expectations_file"
        else
            yq eval ".tests.\"${test_id}\".else.status // 200" "$expectations_file"
        fi
    else
        echo "200"  # Default
    fi
}

# Run test with expectation checking
run_test_with_expectation() {
    local test_id="$1"
    local actual_status="$2"

    local expected_status
    expected_status=$(get_expected_status "$test_id")

    if [[ "$actual_status" == "$expected_status" ]]; then
        log_pass "$test_id" "HTTP $actual_status" "HTTP $expected_status"
        return 0
    else
        log_fail "$test_id" "HTTP $actual_status" "HTTP $expected_status"
        return 1
    fi
}

# =============================================================================
# Dependency Checking
# =============================================================================

# Track failed tests for dependency checking
declare -A FAILED_TEST_MAP

mark_test_failed() {
    local test_id="$1"
    FAILED_TEST_MAP["$test_id"]=1
}

is_test_failed() {
    local test_id="$1"
    [[ -n "${FAILED_TEST_MAP[$test_id]:-}" ]]
}

# Check if dependencies are met for a test
check_dependencies() {
    local test_id="$1"
    local deps_file="${2:-/tests/dependencies.yaml}"

    # Find which group this test belongs to
    local groups
    groups=$(yq eval '.dependencies | keys | .[]' "$deps_file")

    for group in $groups; do
        local tests_in_group
        tests_in_group=$(yq eval ".dependencies.${group}.tests[]" "$deps_file" 2>/dev/null || echo "")

        for t in $tests_in_group; do
            # Check if this test matches (support wildcards)
            if [[ "$test_id" == "$t" ]] || [[ "$t" == *"*" && "$test_id" == ${t%\*}* ]]; then
                # Found the group, now check requirements
                local requires
                requires=$(yq eval ".dependencies.${group}.requires[]" "$deps_file" 2>/dev/null || echo "")

                for req in $requires; do
                    if is_test_failed "$req"; then
                        return 1  # Dependency failed
                    fi
                done
                return 0  # All dependencies met
            fi
        done
    done

    return 0  # No dependencies defined
}

# =============================================================================
# Test Summary
# =============================================================================

print_summary() {
    echo ""
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD} Test Summary${NC}"
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
    echo -e " Total:   ${TESTS_RUN}"
    echo -e " ${GREEN}Passed:  ${TESTS_PASSED}${NC}"
    echo -e " ${RED}Failed:  ${TESTS_FAILED}${NC}"
    echo -e " ${YELLOW}Skipped: ${TESTS_SKIPPED}${NC}"
    echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"

    if [[ ${#FAILED_TESTS[@]} -gt 0 ]]; then
        echo ""
        echo -e "${RED}Failed Tests:${NC}"
        for t in "${FAILED_TESTS[@]}"; do
            echo -e "  - $t"
        done
    fi

    # Write results to file
    local result_file="${RESULTS_DIR}/result-${TEST_ID}.json"
    cat > "$result_file" << EOF
{
    "test_id": "${TEST_ID}",
    "timestamp": "$(date -Iseconds)",
    "total": ${TESTS_RUN},
    "passed": ${TESTS_PASSED},
    "failed": ${TESTS_FAILED},
    "skipped": ${TESTS_SKIPPED},
    "success": $([[ $TESTS_FAILED -eq 0 ]] && echo "true" || echo "false")
}
EOF

    if [[ $TESTS_FAILED -gt 0 ]]; then
        return 1
    fi
    return 0
}

# =============================================================================
# Cleanup Handler
# =============================================================================

cleanup_on_exit() {
    local exit_code=$?
    log_info "Cleaning up test artifacts..."

    # Clean up any test files created in /tmp
    # Match patterns used by tests: test-*, PUT-*, GET-*, CLI-*, etc.
    rm -rf /tmp/test-* 2>/dev/null || true
    rm -rf /tmp/PUT-* 2>/dev/null || true
    rm -rf /tmp/GET-* 2>/dev/null || true
    rm -rf /tmp/DEL-* 2>/dev/null || true
    rm -rf /tmp/HEAD-* 2>/dev/null || true
    rm -rf /tmp/CLI-* 2>/dev/null || true
    rm -rf /tmp/MPU-* 2>/dev/null || true
    rm -rf /tmp/BKT-* 2>/dev/null || true
    rm -rf /tmp/COPY-* 2>/dev/null || true
    rm -rf /tmp/INT-* 2>/dev/null || true
    rm -rf /tmp/EDGE-* 2>/dev/null || true

    # Clean up testdata directory
    rm -rf /testdata/test-* 2>/dev/null || true
    rm -rf /testdata/generated 2>/dev/null || true
    rm -rf /testdata/special-names 2>/dev/null || true

    # Clean up S3 objects if needed
    if [[ "${CLEANUP_S3:-true}" == "true" ]]; then
        cleanup_prefix "$TEST_BUCKET" 2>/dev/null || true
    fi

    exit $exit_code
}

# Set trap for cleanup (only once)
if [[ -z "${_COMMON_SH_SOURCED:-}" ]]; then
    trap cleanup_on_exit EXIT
fi

# Mark that common.sh has been sourced
_COMMON_SH_SOURCED=1
