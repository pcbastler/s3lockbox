#!/usr/bin/env bash
# Range Request Tests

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
# Range Request Tests
# =============================================================================

test_get_007() {
    local test_id="GET-007"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Range request: first 100 bytes"

    local key
    key=$(unique_key "range007")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file with known pattern
    generate_pattern_file "$testfile" 10000
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Get first 100 bytes
    curl -s -r 0-99 "${S3_ENDPOINT}/${TEST_BUCKET}/${key}" > "$download" 2>/dev/null

    # Verify size
    local size
    size=$(file_size "$download")

    if [[ "$size" == "100" ]]; then
        # Verify content matches first 100 bytes of original
        local original_head
        original_head=$(head -c 100 "$testfile" | sha256sum | cut -d' ' -f1)
        local download_checksum
        download_checksum=$(sha256sum "$download" | cut -d' ' -f1)

        if [[ "$original_head" == "$download_checksum" ]]; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch"
        fi
    else
        log_fail "$test_id" "size=$size" "expected=100"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_008() {
    local test_id="GET-008"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Range request: last 100 bytes"

    local key
    key=$(unique_key "range008")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file
    generate_pattern_file "$testfile" 10000
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Get last 100 bytes (suffix range)
    curl -s -r -100 "${S3_ENDPOINT}/${TEST_BUCKET}/${key}" > "$download" 2>/dev/null

    local size
    size=$(file_size "$download")

    if [[ "$size" == "100" ]]; then
        # Verify content matches last 100 bytes
        local original_tail
        original_tail=$(tail -c 100 "$testfile" | sha256sum | cut -d' ' -f1)
        local download_checksum
        download_checksum=$(sha256sum "$download" | cut -d' ' -f1)

        if [[ "$original_tail" == "$download_checksum" ]]; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch"
        fi
    else
        log_fail "$test_id" "size=$size" "expected=100"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_009() {
    local test_id="GET-009"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Range request: middle section"

    local key
    key=$(unique_key "range009")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file
    generate_pattern_file "$testfile" 10000
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Get bytes 1000-2000
    curl -s -r 1000-1999 "${S3_ENDPOINT}/${TEST_BUCKET}/${key}" > "$download" 2>/dev/null

    local size
    size=$(file_size "$download")

    if [[ "$size" == "1000" ]]; then
        # Extract same range from original
        local expected="/tmp/${test_id}-expected-$$.bin"
        dd if="$testfile" bs=1 skip=1000 count=1000 of="$expected" 2>/dev/null

        if files_identical "$expected" "$download"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch"
        fi
        rm -f "$expected"
    else
        log_fail "$test_id" "size=$size" "expected=1000"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_010() {
    local test_id="GET-010"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Range request: on 4KB segment boundary"

    local key
    key=$(unique_key "range010")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file spanning multiple segments
    generate_pattern_file "$testfile" $((4096 * 3))  # 3 segments
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Get exactly one segment (bytes 4096-8191)
    curl -s -r 4096-8191 "${S3_ENDPOINT}/${TEST_BUCKET}/${key}" > "$download" 2>/dev/null

    local size
    size=$(file_size "$download")

    if [[ "$size" == "4096" ]]; then
        # Extract same range from original
        local expected="/tmp/${test_id}-expected-$$.bin"
        dd if="$testfile" bs=1 skip=4096 count=4096 of="$expected" 2>/dev/null

        if files_identical "$expected" "$download"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch at segment boundary"
        fi
        rm -f "$expected"
    else
        log_fail "$test_id" "size=$size" "expected=4096"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_011() {
    local test_id="GET-011"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Range request: across segment boundary"

    local key
    key=$(unique_key "range011")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file spanning multiple segments
    generate_pattern_file "$testfile" $((4096 * 3))
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Get bytes that span a segment boundary (4000-4200)
    curl -s -r 4000-4199 "${S3_ENDPOINT}/${TEST_BUCKET}/${key}" > "$download" 2>/dev/null

    local size
    size=$(file_size "$download")

    if [[ "$size" == "200" ]]; then
        # Extract same range from original
        local expected="/tmp/${test_id}-expected-$$.bin"
        dd if="$testfile" bs=1 skip=4000 count=200 of="$expected" 2>/dev/null

        if files_identical "$expected" "$download"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch across segment boundary"
        fi
        rm -f "$expected"
    else
        log_fail "$test_id" "size=$size" "expected=200"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Range Requests"

    test_get_007
    test_get_008
    test_get_009
    test_get_010
    test_get_011

    return 0
}

main "$@"
