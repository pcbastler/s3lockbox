#!/usr/bin/env bash
# S3 Lockbox Standalone Decrypt Tool Tests
# Tests the s3lockbox-decrypt standalone binary

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

# CLI binary paths
S3LOCKBOX="${S3LOCKBOX:-/usr/local/bin/s3lockbox}"
S3LOCKBOX_DECRYPT="${S3LOCKBOX_DECRYPT:-/usr/local/bin/s3lockbox-decrypt}"

# Config file for CLI (uses same keyset as proxy)
CLI_CONFIG="/tests/configs/cli-config.yaml"
KEYSET_PATH="/keys/keyset.json"

# Filter for specific test if set
TEST_FILTER="${TEST_FILTER:-}"

should_run() {
    local test_id="$1"
    if [[ -z "$TEST_FILTER" ]]; then
        return 0
    fi
    [[ "$test_id" == "$TEST_FILTER" ]]
}

# Check if binaries are available
check_binaries_available() {
    if [[ ! -x "$S3LOCKBOX" ]]; then
        log_warn "s3lockbox CLI not found at $S3LOCKBOX - skipping tests"
        return 1
    fi
    if [[ ! -x "$S3LOCKBOX_DECRYPT" ]]; then
        log_warn "s3lockbox-decrypt CLI not found at $S3LOCKBOX_DECRYPT - skipping tests"
        return 1
    fi
    return 0
}

# =============================================================================
# Basic Decrypt Tests
# =============================================================================

test_decrypt_standalone_001() {
    local test_id="DECRYPT-STANDALONE-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt single file"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"
    local content="Standalone decrypt test content"

    echo "$content" > "$testfile"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with standalone tool
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" "$encrypted" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "standalone decrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify content matches
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "decrypted content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_decrypt_standalone_002() {
    local test_id="DECRYPT-STANDALONE-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt to stdout"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local content="Stdout test content"

    echo "$content" > "$testfile"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt to stdout
    local output
    output=$($S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" "$encrypted" - 2>/dev/null)

    if [[ "$output" == "$content" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "stdout content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted"
}

test_decrypt_standalone_003() {
    local test_id="DECRYPT-STANDALONE-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt from stdin"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local content="Stdin test content"

    echo "$content" > "$testfile"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt from stdin
    local output
    output=$(cat "$encrypted" | $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" - - 2>/dev/null)

    if [[ "$output" == "$content" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "stdin/stdout content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted"
}

test_decrypt_standalone_004() {
    local test_id="DECRYPT-STANDALONE-004"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt recursive"

    local srcdir="/tmp/${test_id}-src-$$"
    local encdir="/tmp/${test_id}-enc-$$"
    local decdir="/tmp/${test_id}-dec-$$"

    mkdir -p "$srcdir/sub"
    echo "file1 content" > "$srcdir/a.txt"
    echo "file2 content" > "$srcdir/sub/b.txt"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt -r "$srcdir/" "$encdir/" 2>/dev/null; then
        log_fail "$test_id" "recursive encrypt failed"
        mark_test_failed "$test_id"
        rm -rf "$srcdir"
        return
    fi

    # Decrypt with standalone tool
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" -r "$encdir/" "$decdir/" 2>/dev/null; then
        log_fail "$test_id" "recursive decrypt failed"
        mark_test_failed "$test_id"
        rm -rf "$srcdir" "$encdir"
        return
    fi

    # Verify files
    if diff -q "$srcdir/a.txt" "$decdir/a.txt" > /dev/null 2>&1 && \
       diff -q "$srcdir/sub/b.txt" "$decdir/sub/b.txt" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "recursive roundtrip mismatch"
        mark_test_failed "$test_id"
    fi

    rm -rf "$srcdir" "$encdir" "$decdir"
}

test_decrypt_standalone_005() {
    local test_id="DECRYPT-STANDALONE-005"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt large file (multi-segment)"

    local testfile="/tmp/${test_id}-$$.bin"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.bin"

    # Create 100KB file (multiple segments)
    dd if=/dev/urandom of="$testfile" bs=1024 count=100 2>/dev/null

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with standalone tool
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" "$encrypted" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "decrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify content matches
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "large file content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_decrypt_standalone_006() {
    local test_id="DECRYPT-STANDALONE-006"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt with config file"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"
    local content="Config file test"

    echo "$content" > "$testfile"

    # Encrypt with s3lockbox using config
    if ! $S3LOCKBOX -c "$CLI_CONFIG" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with standalone tool using config
    if ! $S3LOCKBOX_DECRYPT -c "$CLI_CONFIG" "$encrypted" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "decrypt with config failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify content matches
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "config file decrypt mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_decrypt_standalone_007() {
    local test_id="DECRYPT-STANDALONE-007"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt version command"

    local output
    output=$($S3LOCKBOX_DECRYPT version 2>/dev/null)

    # Should show "S3 Lockbox Decrypt" and version number
    if echo "$output" | grep -qiE "(lockbox.*decrypt|[0-9]+\.[0-9]+)"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "version output unexpected"
        mark_test_failed "$test_id"
    fi
}

test_decrypt_standalone_008() {
    local test_id="DECRYPT-STANDALONE-008"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt empty file"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"

    # Create empty file
    touch "$testfile"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt empty file failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with standalone tool
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" "$encrypted" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "decrypt empty file failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify decrypted file is also empty
    if [[ ! -s "$decrypted" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "empty file decrypt mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_decrypt_standalone_009() {
    local test_id="DECRYPT-STANDALONE-009"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt with -i/-o flags"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"
    local content="Input/output flag test"

    echo "$content" > "$testfile"

    # Encrypt with s3lockbox
    if ! $S3LOCKBOX -k "$KEYSET_PATH" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with -i and -o flags
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" -i "$encrypted" -o "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "decrypt with -i/-o flags failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify content matches
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "content mismatch with -i/-o flags"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_decrypt_standalone_010() {
    local test_id="DECRYPT-STANDALONE-010"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Standalone decrypt error without keyset"

    local testfile="/tmp/${test_id}-$$.txt"
    echo "test" > "$testfile"

    # Try to decrypt without keyset - should fail
    if $S3LOCKBOX_DECRYPT "$testfile" - 2>/dev/null; then
        log_fail "$test_id" "should have failed without keyset"
        mark_test_failed "$test_id"
    else
        log_pass "$test_id"
    fi

    rm -f "$testfile"
}

# =============================================================================
# Cross-compatibility Tests
# =============================================================================

test_decrypt_standalone_011() {
    local test_id="DECRYPT-STANDALONE-011"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "Decrypt S3-uploaded file with standalone tool"

    local key
    key=$(unique_key "decrypt-standalone-s3")
    local testfile="/tmp/${test_id}-$$.txt"
    local downloaded="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"
    local content="S3 upload decrypt test"

    echo "$content" > "$testfile"

    # Upload via CLI (encrypts and stores in S3)
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Download raw (encrypted) via CLI with -u flag
    if ! $S3LOCKBOX -c "$CLI_CONFIG" get -u "${TEST_BUCKET}/${key}" "$downloaded" 2>/dev/null; then
        log_fail "$test_id" "raw get failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Decrypt with standalone tool
    if ! $S3LOCKBOX_DECRYPT -k "$KEYSET_PATH" "$downloaded" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "standalone decrypt of S3 file failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$downloaded"
        return
    fi

    # Verify content matches
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "S3 file content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$downloaded" "$decrypted"
}

# =============================================================================
# Run All Tests
# =============================================================================

run_decrypt_standalone_tests() {
    log_suite "Standalone Decrypt Tool"

    if ! check_binaries_available; then
        log_warn "Skipping standalone decrypt tests - binaries not available"
        return 0
    fi

    # Basic tests
    test_decrypt_standalone_001
    test_decrypt_standalone_002
    test_decrypt_standalone_003
    test_decrypt_standalone_004
    test_decrypt_standalone_005
    test_decrypt_standalone_006
    test_decrypt_standalone_007
    test_decrypt_standalone_008
    test_decrypt_standalone_009
    test_decrypt_standalone_010

    # Cross-compatibility test (requires S3/MinIO)
    test_decrypt_standalone_011
}

# Run tests (when sourced by run-all.sh or executed directly)
run_decrypt_standalone_tests
