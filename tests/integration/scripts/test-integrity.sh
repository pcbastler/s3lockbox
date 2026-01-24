#!/usr/bin/env bash
# Data Integrity Tests
# Verifies that data is correctly encrypted, stored, and decrypted

# Note: Script is sourced by run-all.sh, errexit handled there

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

TEST_FILTER="${TEST_FILTER:-}"

should_run() {
    local test_id="$1"
    if [[ -z "$TEST_FILTER" ]]; then
        return 0
    fi
    [[ "$test_id" == "$TEST_FILTER" ]]
}

# =============================================================================
# Integrity Tests
# =============================================================================

test_int_001() {
    local test_id="INT-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload/download roundtrip - byte identical"

    local key
    key=$(unique_key "int001")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create random file
    generate_random_file "$testfile" 10240
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Verify
    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "checksum mismatch" "checksums should match"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_002() {
    local test_id="INT-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Binary file with all byte values (0x00-0xFF)"

    local key
    key=$(unique_key "int002")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file with all byte values
    for i in $(seq 0 255); do
        printf "\\x$(printf '%02x' $i)"
    done > "$testfile"

    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Verify
    if files_identical "$testfile" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "files differ" "files should be identical"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_003() {
    local test_id="INT-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Large file checksum (1MB)"

    local key
    key=$(unique_key "int003")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create 1MB file
    generate_random_file "$testfile" $SIZE_1MB
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Verify
    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "$download_checksum" "$original_checksum"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_004() {
    local test_id="INT-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Unicode content preserved"

    local key
    key=$(unique_key "int004")
    local testfile="/tmp/${test_id}-$$.txt"
    local download="/tmp/${test_id}-download-$$.txt"

    # Create unicode file
    generate_unicode_file "$testfile"
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Verify
    if files_identical "$testfile" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "unicode content corrupted"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_005() {
    local test_id="INT-005"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Metadata roundtrip"

    local key
    key=$(unique_key "int005")
    local testfile="/tmp/${test_id}-$$.txt"

    echo "metadata test" > "$testfile"

    # Upload with metadata
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" \
        --metadata "test-key=test-value,another=data" > /dev/null 2>&1

    # Get metadata
    local response
    response=$($AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" 2>&1)

    local metadata
    metadata=$(echo "$response" | jq -r '.Metadata // {}')

    # Check if metadata exists (case-insensitive keys)
    if echo "$metadata" | grep -qi "test-key\|test_key"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "metadata not preserved" "metadata: $metadata"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_006() {
    local test_id="INT-006"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Content-Type preserved"

    local key
    key=$(unique_key "int006")
    local testfile="/tmp/${test_id}-$$.html"

    echo "<html></html>" > "$testfile"

    # Upload with content-type
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" \
        --content-type "text/html; charset=utf-8" > /dev/null 2>&1

    # Get content-type
    local response
    response=$($AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" 2>&1)

    local content_type
    content_type=$(echo "$response" | jq -r '.ContentType // ""')

    if [[ "$content_type" == *"text/html"* ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "ContentType=$content_type" "expected=text/html"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_int_segment_boundary() {
    local test_id="INT-SEGMENT"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Data integrity across segment boundaries (4KB)"

    local key
    key=$(unique_key "int-segment")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file that spans multiple 4KB segments
    local size=$((4096 * 3 + 1234))  # 3 full segments + partial
    generate_pattern_file "$testfile" $size
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Verify
    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "segment boundary corruption"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Data Integrity"

    test_int_001
    test_int_002
    test_int_003
    test_int_004
    test_int_005
    test_int_006
    test_int_segment_boundary

    return 0
}

main "$@"
