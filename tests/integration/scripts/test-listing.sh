#!/usr/bin/env bash
# Bucket Listing Tests

# Note: Script is sourced by run-all.sh, errexit handled there

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

TEST_FILTER="${TEST_FILTER:-}"

should_run() {
    local test_id="$1"
    [[ -z "$TEST_FILTER" ]] || [[ "$test_id" == "$TEST_FILTER" ]]
}

# =============================================================================
# Bucket Listing Tests
# =============================================================================

test_bkt_001() {
    local test_id="BKT-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "List empty bucket/prefix"

    local prefix
    prefix=$(unique_key "bkt001")

    # List empty prefix
    local count
    count=$($AWS s3 ls "s3://${TEST_BUCKET}/${prefix}/" 2>/dev/null | wc -l)

    if [[ "$count" == "0" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "expected empty, got $count objects"
    fi
}

test_bkt_002() {
    local test_id="BKT-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "List few objects"

    local prefix
    prefix=$(unique_key "bkt002")

    # Create 5 files
    for i in 1 2 3 4 5; do
        echo "file $i" | $AWS s3 cp - "s3://${TEST_BUCKET}/${prefix}/file${i}.txt" > /dev/null 2>&1
    done

    # List
    local count
    count=$($AWS s3 ls "s3://${TEST_BUCKET}/${prefix}/" 2>/dev/null | wc -l)

    if [[ "$count" == "5" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "count=$count" "expected=5"
    fi

    # Cleanup
    $AWS s3 rm "s3://${TEST_BUCKET}/${prefix}/" --recursive > /dev/null 2>&1 || true
}

test_bkt_004() {
    local test_id="BKT-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "List with prefix filter"

    local prefix
    prefix=$(unique_key "bkt004")

    # Create files with different prefixes
    echo "a" | $AWS s3 cp - "s3://${TEST_BUCKET}/${prefix}/logs/app.log" > /dev/null 2>&1
    echo "b" | $AWS s3 cp - "s3://${TEST_BUCKET}/${prefix}/logs/error.log" > /dev/null 2>&1
    echo "c" | $AWS s3 cp - "s3://${TEST_BUCKET}/${prefix}/data/file.txt" > /dev/null 2>&1

    # List only logs
    local count
    count=$($AWS s3 ls "s3://${TEST_BUCKET}/${prefix}/logs/" 2>/dev/null | wc -l)

    if [[ "$count" == "2" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "count=$count" "expected=2"
    fi

    # Cleanup
    $AWS s3 rm "s3://${TEST_BUCKET}/${prefix}/" --recursive > /dev/null 2>&1 || true
}

test_bkt_010() {
    local test_id="BKT-010"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Head bucket"

    if $AWS s3api head-bucket --bucket "${TEST_BUCKET}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "head-bucket failed"
    fi
}

test_bkt_012() {
    local test_id="BKT-012"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "List buckets"

    local response
    response=$($AWS s3 ls 2>&1)

    if echo "$response" | grep -q "${TEST_BUCKET}"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "test bucket not in list"
    fi
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Bucket Listing"

    test_bkt_001
    test_bkt_002
    test_bkt_004
    test_bkt_010
    test_bkt_012

    return 0
}

main "$@"
