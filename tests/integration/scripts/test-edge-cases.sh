#!/usr/bin/env bash
# Edge Cases and Boundary Condition Tests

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
# Edge Case Tests
# =============================================================================

test_put_004() {
    local test_id="PUT-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload exactly 5MB file (multipart threshold)"

    local key
    key=$(unique_key "edge004")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create exactly 5MB file
    generate_pattern_file "$testfile" $SIZE_5MB
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download and verify
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1
    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "checksum mismatch at 5MB boundary"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_put_005() {
    local test_id="PUT-005"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload 5MB + 1 byte (just over multipart threshold)"

    local key
    key=$(unique_key "edge005")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create 5MB + 1 byte file
    generate_pattern_file "$testfile" $SIZE_5MB_PLUS_1
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1

    # Download and verify
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1
    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "checksum mismatch at 5MB+1 boundary"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_segment_4kb() {
    local test_id="EDGE-4KB"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "File exactly 4KB (one Tink segment)"

    local key
    key=$(unique_key "edge-4kb")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create exactly 4KB file (one segment)
    generate_pattern_file "$testfile" $SIZE_4KB
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    if files_identical "$testfile" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "corruption at 4KB segment boundary"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_segment_4kb_plus_1() {
    local test_id="EDGE-4KB+1"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "File 4KB + 1 byte (one full segment + 1 byte)"

    local key
    key=$(unique_key "edge-4kb-plus")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create 4KB + 1 byte file
    generate_pattern_file "$testfile" $SIZE_4KB_PLUS_1
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    if files_identical "$testfile" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "corruption at 4KB+1 boundary"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_long_key_name() {
    local test_id="EDGE-LONGKEY"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Very long key name (500+ chars)"

    # Generate long key name
    local base_prefix
    base_prefix=$(unique_key "long")
    local long_segment
    long_segment=$(printf 'a%.0s' {1..100})
    local key="${base_prefix}/${long_segment}/${long_segment}/${long_segment}/${long_segment}/file.txt"

    local testfile="/tmp/${test_id}-$$.txt"
    echo "long key test" > "$testfile"

    # Upload
    if $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1; then
        # Download and verify
        local download="/tmp/${test_id}-download-$$.txt"
        if $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1; then
            if files_identical "$testfile" "$download"; then
                log_pass "$test_id"
            else
                log_fail "$test_id" "content mismatch"
            fi
            rm -f "$download"
        else
            log_fail "$test_id" "download failed"
        fi
        $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
    else
        log_fail "$test_id" "upload failed"
    fi

    rm -f "$testfile"
}

test_special_chars_in_content() {
    local test_id="EDGE-SPECIALCONTENT"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "File with all special characters in content"

    local key
    key=$(unique_key "special-content")
    local testfile="/tmp/${test_id}-$$.txt"
    local download="/tmp/${test_id}-download-$$.txt"

    # Create file with special characters
    cat > "$testfile" << 'EOF'
Special chars: !@#$%^&*()_+-=[]{}|;':",.<>?/\`~
Quotes: "double" 'single' `backtick`
Newlines:

Tabs:		between
Null: (binary zero would go here if we could)
Unicode: äöü ñ ç 日本語 한국어 العربية
Emoji: 🎉 🚀 💻 🔒 ⚠️
Math: ∑ ∏ ∫ √ ∞ ≤ ≥ ≠ ±
EOF

    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and download
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    if files_identical "$testfile" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "special content corrupted"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_concurrent_upload_same_key() {
    local test_id="EDGE-CONCURRENT"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Concurrent uploads to same key"

    local key
    key=$(unique_key "concurrent")

    # Create two different files
    local file1="/tmp/${test_id}-1-$$.txt"
    local file2="/tmp/${test_id}-2-$$.txt"
    echo "content from upload 1" > "$file1"
    echo "content from upload 2" > "$file2"

    # Start both uploads in background
    $AWS s3 cp "$file1" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 &
    local pid1=$!
    $AWS s3 cp "$file2" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 &
    local pid2=$!

    # Wait for both to complete
    wait $pid1 || true
    wait $pid2 || true

    # Download - should have one or the other, but not corrupt
    local download="/tmp/${test_id}-download-$$.txt"
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    # Check it matches one of the originals
    if files_identical "$file1" "$download" || files_identical "$file2" "$download"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "downloaded file matches neither upload"
    fi

    # Cleanup
    rm -f "$file1" "$file2" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

test_upload_download_immediately() {
    local test_id="EDGE-IMMEDIATE"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Upload and immediately download"

    local key
    key=$(unique_key "immediate")
    local testfile="/tmp/${test_id}-$$.bin"
    local download="/tmp/${test_id}-download-$$.bin"

    # Create file
    generate_random_file "$testfile" 10240
    local original_checksum
    original_checksum=$(calc_sha256 "$testfile")

    # Upload and immediately download (no delay)
    $AWS s3 cp "$testfile" "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1
    $AWS s3 cp "s3://${TEST_BUCKET}/${key}" "$download" > /dev/null 2>&1

    local download_checksum
    download_checksum=$(calc_sha256 "$download")

    if [[ "$original_checksum" == "$download_checksum" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "immediate download corrupted"
    fi

    # Cleanup
    rm -f "$testfile" "$download"
    $AWS s3 rm "s3://${TEST_BUCKET}/${key}" > /dev/null 2>&1 || true
}

# =============================================================================
# Run All Tests
# =============================================================================

main() {
    log_suite "Edge Cases"

    test_put_004
    test_put_005
    test_segment_4kb
    test_segment_4kb_plus_1
    test_long_key_name
    test_special_chars_in_content
    test_concurrent_upload_same_key
    test_upload_download_immediately

    return 0
}

main "$@"
