#!/usr/bin/env bash
# Multipart Upload Tests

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
# Multipart Upload Tests
# =============================================================================

test_mpu_001() {
    local test_id="MPU-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Initiate multipart upload"

    local key
    key=$(unique_key "mpu001")

    # Initiate multipart upload
    local response
    response=$($AWS s3api create-multipart-upload \
        --bucket "${TEST_BUCKET}" \
        --key "${key}" 2>&1)

    local upload_id
    upload_id=$(echo "$response" | jq -r '.UploadId // ""')

    if [[ -n "$upload_id" && "$upload_id" != "null" ]]; then
        log_pass "$test_id"
        # Cleanup: abort the upload
        $AWS s3api abort-multipart-upload \
            --bucket "${TEST_BUCKET}" \
            --key "${key}" \
            --upload-id "$upload_id" > /dev/null 2>&1 || true
    else
        log_fail "$test_id" "no upload ID returned"
    fi
}

test_mpu_006() {
    local test_id="MPU-006"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Complete multipart upload"

    local key
    key=$(unique_key "mpu006")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create 6MB file (2 parts of 5MB + 1MB)
    generate_pattern_file "$testfile" $((6 * 1024 * 1024))
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload using multipart (aws s3 cp handles this automatically for large files)
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download and verify
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "checksum mismatch after multipart upload"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_mpu_007() {
    local test_id="MPU-007"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Abort multipart upload"

    local key
    key=$(unique_key "mpu007")

    # Initiate multipart upload
    local response
    response=$($AWS s3api create-multipart-upload \
        --bucket "${TEST_BUCKET}" \
        --key "${key}" 2>&1)

    local upload_id
    upload_id=$(echo "$response" | jq -r '.UploadId // ""')

    if [[ -z "$upload_id" || "$upload_id" == "null" ]]; then
        log_fail "$test_id" "could not initiate upload"
        return 1
    fi

    # Abort the upload
    if $AWS s3api abort-multipart-upload \
        --bucket "${TEST_BUCKET}" \
        --key "${key}" \
        --upload-id "$upload_id" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "abort failed"
    fi
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Multipart Upload"

    test_mpu_001
    test_mpu_006
    test_mpu_007

    return 0
}

main "$@"
