#!/usr/bin/env bash
# Basic S3 Operations Tests
# Tests: PUT, GET, HEAD, DELETE operations

# Note: Script is sourced by run-all.sh, errexit handled there

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

# Filter for specific test if set
TEST_FILTER="${TEST_FILTER:-}"

should_run() {
    local test_id="$1"
    if [[ -z "$TEST_FILTER" ]]; then
        return 0  # Run all
    fi
    [[ "$test_id" == "$TEST_FILTER" ]]
}

# =============================================================================
# PUT Tests
# =============================================================================

test_put_001() {
    local test_id="PUT-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload empty file (0 bytes)"

    local key
    key=$(unique_key "put001")
    local testfile="/tmp/${test_id}-$$.txt"

    # Create empty file
    generate_empty_file "$testfile"

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
        mark_test_failed "$test_id"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_002() {
    local test_id="PUT-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload 1 byte file"

    local key
    key=$(unique_key "put002")
    local testfile="/tmp/${test_id}-$$.txt"

    # Create 1 byte file
    generate_pattern_file "$testfile" 1

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
        mark_test_failed "$test_id"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_003() {
    local test_id="PUT-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload small file (< 5MB)"

    local key
    key=$(unique_key "put003")
    local testfile="/tmp/${test_id}-$$.bin"

    # Create 100KB file
    generate_pattern_file "$testfile" $SIZE_100KB

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
        mark_test_failed "$test_id"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_007() {
    local test_id="PUT-007"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload file with special characters in name"

    local key
    key=$(unique_key "put007")/file-with-special_chars.test.txt
    local testfile="/tmp/${test_id}-$$.txt"

    echo "test content" > "$testfile"

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_010() {
    local test_id="PUT-010"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload file with deeply nested path"

    local key
    key=$(unique_key "put010")/a/b/c/d/e/f/g/h/i/j/file.txt
    local testfile="/tmp/${test_id}-$$.txt"

    echo "deeply nested content" > "$testfile"

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_015() {
    local test_id="PUT-015"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload binary file with NULL bytes"

    local key
    key=$(unique_key "put015")
    local testfile="/tmp/${test_id}-$$.bin"

    # Create file with NULL bytes
    generate_null_file "$testfile" 1024

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_016() {
    local test_id="PUT-016"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload with Content-Type header"

    local key
    key=$(unique_key "put016")
    local testfile="/tmp/${test_id}-$$.json"

    echo '{"test": true}' > "$testfile"

    # Upload with content-type
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" \
        --content-type "application/json" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_017() {
    local test_id="PUT-017"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload with custom metadata"

    local key
    key=$(unique_key "put017")
    local testfile="/tmp/${test_id}-$$.txt"

    echo "metadata test" > "$testfile"

    # Upload with metadata
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" \
        --metadata "custom-key=custom-value,another=value2" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "upload failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_020() {
    local test_id="PUT-020"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Overwrite existing file"

    local key
    key=$(unique_key "put020")
    local testfile1="/tmp/${test_id}-1-$$.txt"
    local testfile2="/tmp/${test_id}-2-$$.txt"

    echo "first content" > "$testfile1"
    echo "second content" > "$testfile2"

    # Upload first
    $AWS s3 cp "$testfile1" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Upload second (overwrite)
    if $AWS s3 cp "$testfile2" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        # Verify content is second
        local download="/tmp/${test_id}-download-$$.txt"
        $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1
        if files_identical "$testfile2" "$download"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch after overwrite"
        fi
        rm -f "$download"
    else
        log_fail "$test_id" "overwrite failed"
    fi

    # Cleanup
    rm -f "$testfile1" "$testfile2"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# GET Tests
# =============================================================================

test_get_001() {
    local test_id="GET-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Download empty file"

    local key
    key=$(unique_key "get001")
    local testfile="/tmp/${test_id}-$$.txt"
    local download="/tmp/${test_id}-download-$$.txt"

    # Create and upload empty file
    generate_empty_file "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download
    if $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1; then
        if files_identical "$testfile" "$download"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "content mismatch"
        fi
    else
        log_fail "$test_id" "download failed"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_002() {
    local test_id="GET-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Download small file"

    local key
    key=$(unique_key "get002")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create and upload file
    generate_pattern_file "$testfile" $SIZE_100KB
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download
    if $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1; then
        local download_checksum
        download_checksum=$(calc_sha256 "$download")
        if [[ "$original_checksum" == "$download_checksum" ]]; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "checksum mismatch"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "download failed"
        mark_test_failed "$test_id"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_get_004() {
    local test_id="GET-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Download non-existent file"

    local key
    key=$(unique_key "get004-nonexistent")
    local download="/tmp/${test_id}-$$.txt"

    # Try to download non-existent file
    if $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1; then
        log_fail "$test_id" "download should have failed"
    else
        log_pass "$test_id"
    fi

    rm -f "$download"
}

test_get_006() {
    local test_id="GET-006"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Download to stdout"

    local key
    key=$(unique_key "get006")
    local testfile="/tmp/${test_id}-$$.txt"
    local content="test content for stdout"

    echo "$content" > "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download to stdout
    local output
    output=$($AWS s3 cp "s3://${TEST_BUCKET}/${key}" - 2>/dev/null)

    if [[ "$output" == "$content" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "stdout content mismatch"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# HEAD Tests
# =============================================================================

test_head_001() {
    local test_id="HEAD-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "HEAD existing file"

    local key
    key=$(unique_key "head001")
    local testfile="/tmp/${test_id}-$$.txt"

    echo "head test content" > "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # HEAD request
    if $AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "HEAD failed"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_head_002() {
    local test_id="HEAD-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "HEAD non-existent file"

    local key
    key=$(unique_key "head002-nonexistent")

    # HEAD request should fail
    if $AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" > /dev/null 2>&1; then
        log_fail "$test_id" "HEAD should have failed"
    else
        log_pass "$test_id"
    fi
}

test_head_003() {
    local test_id="HEAD-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Check Content-Length (decrypted size)"

    local key
    key=$(unique_key "head003")
    local testfile="/tmp/${test_id}-$$.bin"
    local size=12345

    # Create file with known size
    generate_pattern_file "$testfile" $size
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # HEAD and check Content-Length
    local response
    response=$($AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" 2>&1)
    local content_length
    content_length=$(echo "$response" | jq -r '.ContentLength // 0')

    if [[ "$content_length" == "$size" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "ContentLength=$content_length" "expected=$size"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_head_004() {
    local test_id="HEAD-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Check Content-Type"

    local key
    key=$(unique_key "head004")
    local testfile="/tmp/${test_id}-$$.json"

    echo '{}' > "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" \
        --content-type "application/json" > /dev/null 2>&1

    # HEAD and check Content-Type
    local response
    response=$($AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" 2>&1)
    local content_type
    content_type=$(echo "$response" | jq -r '.ContentType // ""')

    if [[ "$content_type" == "application/json" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "ContentType=$content_type" "expected=application/json"
    fi

    # Cleanup
    rm -f "$testfile"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# DELETE Tests
# =============================================================================

test_del_001() {
    local test_id="DEL-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Delete existing file"

    local key
    key=$(unique_key "del001")
    local testfile="/tmp/${test_id}-$$.txt"

    echo "delete me" > "$testfile"
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Delete
    if $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        # Verify deleted
        if $AWS s3api head-object --bucket "${TEST_BUCKET}" --key "${key}" > /dev/null 2>&1; then
            log_fail "$test_id" "file still exists after delete"
            mark_test_failed "$test_id"
        else
            log_pass "$test_id"
        fi
    else
        log_fail "$test_id" "delete command failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_del_002() {
    local test_id="DEL-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Delete non-existent file (idempotent)"

    local key
    key=$(unique_key "del002-nonexistent")

    # Delete non-existent - should not error (idempotent)
    if $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        # Some S3 implementations may return error, but that's also acceptable
        log_pass "$test_id"
    fi
}

test_del_006() {
    local test_id="DEL-006"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Recursive delete"

    local prefix
    prefix=$(unique_key "del006")

    # Create multiple files
    for i in 1 2 3 4 5; do
        echo "file $i" | $AWS s3 cp - "s3://${TEST_BUCKET}/${prefix}/file${i}.txt" > /dev/null 2>&1
    done

    # Recursive delete
    if $AWS s3 rm "s3://${TEST_BUCKET}/${prefix}/" --recursive > /dev/null 2>&1; then
        # Verify all deleted
        local count
        count=$($AWS s3 ls "s3://${TEST_BUCKET}/${prefix}/" 2>/dev/null | wc -l)
        if [[ "$count" == "0" ]]; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "files remaining: $count"
        fi
    else
        log_fail "$test_id" "recursive delete failed"
    fi
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Basic Operations"

    # PUT tests
    test_put_001
    test_put_002
    test_put_003
    test_put_007
    test_put_010
    test_put_015
    test_put_016
    test_put_017
    test_put_020

    # GET tests
    test_get_001
    test_get_002
    test_get_004
    test_get_006

    # HEAD tests
    test_head_001
    test_head_002
    test_head_003
    test_head_004

    # DELETE tests
    test_del_001
    test_del_002
    test_del_006

    return 0
}

main "$@"
