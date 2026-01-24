#!/usr/bin/env bash
# CopyObject Tests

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
# Copy Tests
# =============================================================================

test_copy_001() {
    local test_id="COPY-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Copy small file"

    # Check dependencies
    if ! check_dependencies "$test_id"; then
        log_skip "$test_id" "dependency failed"
        return 0
    fi

    local src_key
    src_key=$(unique_key "copy001-src")
    local dst_key
    dst_key=$(unique_key "copy001-dst")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create and upload source
    generate_pattern_file "$testfile" $SIZE_100KB
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${src_key}" > /dev/null 2>&1

    # Get expected status based on feature config
    local expected_status
    expected_status=$(get_expected_status "$test_id")

    # Copy
    local exit_code=0
    $AWS s3 cp "s3://${TEST_BUCKET}/${src_key}" "s3://${TEST_BUCKET}/${dst_key}" > /dev/null 2>&1 || exit_code=$?

    if [[ "$expected_status" == "200" ]]; then
        if [[ $exit_code -eq 0 ]]; then
            # Verify copy
            $AWS s3 cp "s3://${TEST_BUCKET}/${dst_key}" "$download" > /dev/null 2>&1
            local download_checksum
            download_checksum=$(calc_sha256 "$download")
            if [[ "$original_checksum" == "$download_checksum" ]]; then
                log_pass "$test_id"
            else
                log_fail "$test_id" "copied file corrupted"
            fi
        else
            log_fail "$test_id" "copy failed" "expected success"
        fi
    else
        # Expected to fail (copy disabled)
        if [[ $exit_code -ne 0 ]]; then
            log_pass "$test_id" "copy disabled (expected)"
        else
            log_fail "$test_id" "copy succeeded" "expected failure (feature disabled)"
        fi
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${src_key}" > /dev/null 2>&1 || true
    $AWS s3 rm "s3://${TEST_BUCKET}/${dst_key}" > /dev/null 2>&1 || true
}

test_copy_004() {
    local test_id="COPY-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Rename file (copy + delete source)"

    if ! check_dependencies "$test_id"; then
        log_skip "$test_id" "dependency failed"
        return 0
    fi

    local src_key
    src_key=$(unique_key "copy004-old")
    local dst_key
    dst_key=$(unique_key "copy004-new")
    local testfile="/tmp/${test_id}-$$.txt"

    echo "rename test" > "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${src_key}" > /dev/null 2>&1

    local expected_status
    expected_status=$(get_expected_status "$test_id")

    # Rename = copy + delete
    local exit_code=0
    $AWS s3 mv "s3://${TEST_BUCKET}/${src_key}" "s3://${TEST_BUCKET}/${dst_key}" > /dev/null 2>&1 || exit_code=$?

    if [[ "$expected_status" == "200" ]]; then
        if [[ $exit_code -eq 0 ]]; then
            # Verify source deleted and dest exists
            if ! $AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${src_key}" > /dev/null 2>&1; then
                if $AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${dst_key}" > /dev/null 2>&1; then
                    log_pass "$test_id"
                else
                    log_fail "$test_id" "destination not found"
                fi
            else
                log_fail "$test_id" "source not deleted"
            fi
        else
            log_fail "$test_id" "rename failed"
        fi
    else
        if [[ $exit_code -ne 0 ]]; then
            log_pass "$test_id" "copy disabled (expected)"
        else
            log_fail "$test_id" "rename succeeded" "expected failure"
        fi
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${src_key}" > /dev/null 2>&1 || true
    $AWS s3 rm "s3://${TEST_BUCKET}/${dst_key}" > /dev/null 2>&1 || true
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "CopyObject"

    test_copy_001
    test_copy_004

    return 0
}

main "$@"
