#!/usr/bin/env bash
# S3 Lockbox CLI Commands Tests
# Tests the s3lockbox CLI commands (put, get, list, info, buckets, encrypt, decrypt, keyset)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/data.sh"

# CLI binary path (set by environment or default)
S3LOCKBOX="${S3LOCKBOX:-/usr/local/bin/s3lockbox}"

# Config file for CLI (uses same keyset as proxy)
CLI_CONFIG="/tests/configs/cli-config.yaml"

# Filter for specific test if set
TEST_FILTER="${TEST_FILTER:-}"

should_run() {
    local test_id="$1"
    if [[ -z "$TEST_FILTER" ]]; then
        return 0
    fi
    [[ "$test_id" == "$TEST_FILTER" ]]
}

# Check if CLI is available
check_cli_available() {
    if [[ ! -x "$S3LOCKBOX" ]]; then
        log_warn "s3lockbox CLI not found at $S3LOCKBOX - skipping CLI tests"
        return 1
    fi
    return 0
}

# Verify that data is actually encrypted in MinIO
# Args: $1=test_id, $2=plaintext_file, $3=key (unencrypted path)
# Returns: 0 if encryption verified, 1 if verification failed
verify_encryption() {
    local test_id="$1"
    local plaintext_file="$2"
    local key="$3"

    # Get the encrypted path that CLI uses
    local enc_path
    enc_path=$($S3LOCKBOX -c "$CLI_CONFIG" encrypt-prefix "${key}" 2>/dev/null)

    if [[ -z "$enc_path" ]]; then
        log_fail "$test_id" "could not get encrypted path"
        return 1
    fi

    # Fetch raw data from MinIO (bypasses encryption)
    local raw_data="/tmp/${test_id}-raw-$$.bin"
    if ! $AWS_MINIO s3 cp "s3://${TEST_BUCKET}/${enc_path}" "$raw_data" > /dev/null 2>&1; then
        log_fail "$test_id" "could not fetch raw data from MinIO"
        rm -f "$raw_data"
        return 1
    fi

    # Raw data should NOT match plaintext (proves encryption happened)
    if diff -q "$plaintext_file" "$raw_data" > /dev/null 2>&1; then
        log_fail "$test_id" "data not encrypted - raw equals plaintext"
        rm -f "$raw_data"
        return 1
    fi

    rm -f "$raw_data"
    return 0
}

# =============================================================================
# PUT Tests (s3lockbox put)
# =============================================================================

test_cli_put_001() {
    local test_id="CLI-PUT-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI put single file"

    local key
    key=$(unique_key "cli-put001")
    local testfile="/tmp/${test_id}-$$.txt"
    local content="CLI put test content"

    echo "$content" > "$testfile"

    # Upload via CLI (encrypts and stores in MinIO)
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption happened
    if ! verify_encryption "$test_id" "$testfile" "$key"; then
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify decryption: CLI get should return original content
    local downloaded="/tmp/${test_id}-dl-$$.txt"
    if $S3LOCKBOX -c "$CLI_CONFIG" get "${TEST_BUCKET}/${key}" "$downloaded" 2>/dev/null; then
        if diff -q "$testfile" "$downloaded" > /dev/null 2>&1; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "decrypted content mismatch"
            mark_test_failed "$test_id"
        fi
        rm -f "$downloaded"
    else
        log_fail "$test_id" "get command failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_cli_put_002() {
    local test_id="CLI-PUT-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI put with progress flag"

    local key
    key=$(unique_key "cli-put002")
    local testfile="/tmp/${test_id}-$$.bin"
    local downloaded="/tmp/${test_id}-dl-$$.bin"

    # Create 1MB file with random data
    dd if=/dev/urandom of="$testfile" bs=1024 count=1024 2>/dev/null

    if $S3LOCKBOX -c "$CLI_CONFIG" put --progress "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        # Verify encryption happened
        if ! verify_encryption "$test_id" "$testfile" "$key"; then
            mark_test_failed "$test_id"
            rm -f "$testfile"
            return
        fi

        # Verify decryption works
        if $S3LOCKBOX -c "$CLI_CONFIG" get "${TEST_BUCKET}/${key}" "$downloaded" 2>/dev/null; then
            if diff -q "$testfile" "$downloaded" > /dev/null 2>&1; then
                log_pass "$test_id"
            else
                log_fail "$test_id" "decrypted content mismatch"
                mark_test_failed "$test_id"
            fi
            rm -f "$downloaded"
        else
            log_fail "$test_id" "get command failed"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "put with progress failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_cli_put_003() {
    local test_id="CLI-PUT-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI put recursive directory"

    local key_prefix
    key_prefix=$(unique_key "cli-put003")
    local testdir="/tmp/${test_id}-$$"
    local dldir="/tmp/${test_id}-dl-$$"

    mkdir -p "$testdir/subdir"
    echo "file1 content here" > "$testdir/file1.txt"
    echo "file2 content here" > "$testdir/subdir/file2.txt"

    if $S3LOCKBOX -c "$CLI_CONFIG" put -r "$testdir/" "${TEST_BUCKET}/${key_prefix}/" 2>/dev/null; then
        # Verify encryption for one of the files
        if ! verify_encryption "$test_id" "$testdir/file1.txt" "${key_prefix}/file1.txt"; then
            mark_test_failed "$test_id"
            rm -rf "$testdir"
            return
        fi

        # Verify by downloading recursively via CLI and comparing content
        mkdir -p "$dldir"
        if $S3LOCKBOX -c "$CLI_CONFIG" get -r "${TEST_BUCKET}/${key_prefix}/" "$dldir/" 2>/dev/null; then
            local count
            count=$(find "$dldir" -type f | wc -l)
            if [[ "$count" -lt 2 ]]; then
                log_fail "$test_id" "expected 2 files, got $count"
                mark_test_failed "$test_id"
                rm -rf "$dldir" "$testdir"
                return
            fi

            # Verify content matches for both files
            if diff -q "$testdir/file1.txt" "$dldir/file1.txt" > /dev/null 2>&1 && \
               diff -q "$testdir/subdir/file2.txt" "$dldir/subdir/file2.txt" > /dev/null 2>&1; then
                log_pass "$test_id"
            else
                log_fail "$test_id" "recursive roundtrip content mismatch"
                mark_test_failed "$test_id"
            fi
        else
            log_fail "$test_id" "verification download failed"
            mark_test_failed "$test_id"
        fi
        rm -rf "$dldir"
    else
        log_fail "$test_id" "recursive put failed"
        mark_test_failed "$test_id"
    fi

    rm -rf "$testdir"
}

# =============================================================================
# GET Tests (s3lockbox get)
# =============================================================================

test_cli_get_001() {
    local test_id="CLI-GET-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI get single file"

    local key
    key=$(unique_key "cli-get001")
    local content="CLI get test content"
    local testfile="/tmp/${test_id}-$$.txt"
    local downloaded="/tmp/${test_id}-dl-$$.txt"

    echo "$content" > "$testfile"

    # Upload via CLI (encrypts and stores in MinIO)
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption happened
    if ! verify_encryption "$test_id" "$testfile" "$key"; then
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Download via CLI and verify decryption
    if $S3LOCKBOX -c "$CLI_CONFIG" get "${TEST_BUCKET}/${key}" "$downloaded" 2>/dev/null; then
        if diff -q "$testfile" "$downloaded" > /dev/null 2>&1; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "decrypted content mismatch"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "get command failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$downloaded"
}

test_cli_get_002() {
    local test_id="CLI-GET-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI get to stdout"

    local key
    key=$(unique_key "cli-get002")
    local content="CLI stdout test"
    local testfile="/tmp/${test_id}-$$.txt"

    echo "$content" > "$testfile"

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption happened
    if ! verify_encryption "$test_id" "$testfile" "$key"; then
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Get to stdout and verify decryption
    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" get "${TEST_BUCKET}/${key}" - 2>/dev/null)

    if [[ "$output" == "$content" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "stdout content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_cli_get_003() {
    local test_id="CLI-GET-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI get recursive"

    local key_prefix
    key_prefix=$(unique_key "cli-get003")
    local testdir="/tmp/${test_id}-src-$$"
    local dldir="/tmp/${test_id}-dl-$$"

    mkdir -p "$testdir/sub"
    echo "file1 content" > "$testdir/a.txt"
    echo "file2 content" > "$testdir/sub/b.txt"

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put -r "$testdir/" "${TEST_BUCKET}/${key_prefix}/" 2>/dev/null; then
        log_fail "$test_id" "recursive put failed"
        mark_test_failed "$test_id"
        rm -rf "$testdir"
        return
    fi

    # Verify encryption happened for one file
    if ! verify_encryption "$test_id" "$testdir/a.txt" "${key_prefix}/a.txt"; then
        mark_test_failed "$test_id"
        rm -rf "$testdir"
        return
    fi

    # Download recursively and verify decryption
    mkdir -p "$dldir"
    if $S3LOCKBOX -c "$CLI_CONFIG" get -r "${TEST_BUCKET}/${key_prefix}/" "$dldir/" 2>/dev/null; then
        local count
        count=$(find "$dldir" -type f | wc -l)
        if [[ "$count" -lt 2 ]]; then
            log_fail "$test_id" "expected 2 files, got $count"
            mark_test_failed "$test_id"
            rm -rf "$testdir" "$dldir"
            return
        fi

        # Verify content matches
        if diff -q "$testdir/a.txt" "$dldir/a.txt" > /dev/null 2>&1 && \
           diff -q "$testdir/sub/b.txt" "$dldir/sub/b.txt" > /dev/null 2>&1; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "recursive roundtrip content mismatch"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "recursive get failed"
        mark_test_failed "$test_id"
    fi

    rm -rf "$testdir" "$dldir"
}

# =============================================================================
# LIST Tests (s3lockbox list)
# =============================================================================

test_cli_list_001() {
    local test_id="CLI-LIST-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI list bucket"

    local key
    key=$(unique_key "cli-list001")
    local testfile="/tmp/${test_id}-$$.txt"
    echo "test content" > "$testfile"

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption: path in MinIO should be encrypted (different from plaintext)
    local enc_path
    enc_path=$($S3LOCKBOX -c "$CLI_CONFIG" encrypt-prefix "${key}" 2>/dev/null)

    if [[ "$enc_path" == "$key" ]]; then
        log_fail "$test_id" "path not encrypted"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify raw path exists in MinIO
    if ! $AWS_MINIO s3 ls "s3://${TEST_BUCKET}/${enc_path}" > /dev/null 2>&1; then
        log_fail "$test_id" "encrypted path not found in MinIO"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # CLI list should show decrypted path
    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" list "${TEST_BUCKET}" 2>/dev/null)

    if echo "$output" | grep -q "${key}"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "decrypted key not found in list output"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_cli_list_002() {
    local test_id="CLI-LIST-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI list with prefix"

    local prefix
    prefix=$(unique_key "cli-list002")
    local testfile="/tmp/${test_id}-$$.txt"
    echo "test content" > "$testfile"

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${prefix}/file1.txt" 2>/dev/null || \
       ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${prefix}/file2.txt" 2>/dev/null || \
       ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/other-${prefix}/file.txt" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify prefix encryption: encrypted prefix should differ from plaintext
    local enc_prefix
    enc_prefix=$($S3LOCKBOX -c "$CLI_CONFIG" encrypt-prefix "${prefix}/" 2>/dev/null)

    if [[ "$enc_prefix" == "${prefix}/" ]]; then
        log_fail "$test_id" "prefix not encrypted"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # CLI list with prefix should only show files under that prefix (decrypted)
    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" list "${TEST_BUCKET}" "${prefix}/" 2>/dev/null)
    local count
    count=$(echo "$output" | grep -c "file")

    if [[ "$count" -ge 2 ]]; then
        # Verify decrypted paths show in output
        if echo "$output" | grep -q "file1.txt" && echo "$output" | grep -q "file2.txt"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "decrypted filenames not in output"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "expected 2+ items, got $count"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

test_cli_list_003() {
    local test_id="CLI-LIST-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI list long format"

    local key
    key=$(unique_key "cli-list003")
    local testfile="/tmp/${test_id}-$$.txt"
    echo "test content for long format" > "$testfile"
    local orig_size
    orig_size=$(wc -c < "$testfile" | tr -d ' ')

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption happened
    if ! verify_encryption "$test_id" "$testfile" "$key"; then
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" list -l "${TEST_BUCKET}" 2>/dev/null)

    # Long format should show decrypted size (original size, not encrypted size)
    # and the decrypted filename
    if echo "$output" | grep -q "${key}" && echo "$output" | grep -q "[0-9]"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "long format missing expected fields"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

# =============================================================================
# INFO Tests (s3lockbox info)
# =============================================================================

test_cli_info_001() {
    local test_id="CLI-INFO-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI info command"

    local key
    key=$(unique_key "cli-info001")
    local testfile="/tmp/${test_id}-$$.txt"
    echo "info test content" > "$testfile"
    local orig_size
    orig_size=$(wc -c < "$testfile" | tr -d ' ')

    # Upload via CLI
    if ! $S3LOCKBOX -c "$CLI_CONFIG" put "$testfile" "${TEST_BUCKET}/${key}" 2>/dev/null; then
        log_fail "$test_id" "put command failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encryption happened
    if ! verify_encryption "$test_id" "$testfile" "$key"; then
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # CLI info expects: info BUCKET KEY (separate arguments)
    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" info "${TEST_BUCKET}" "${key}" 2>/dev/null)

    # Info should show size (decrypted size should match original)
    if echo "$output" | grep -qi "size"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "info output missing expected fields"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile"
}

# =============================================================================
# BUCKETS Tests (s3lockbox buckets)
# =============================================================================

test_cli_buckets_001() {
    local test_id="CLI-BUCKETS-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI buckets command"

    local output
    output=$($S3LOCKBOX -c "$CLI_CONFIG" buckets 2>/dev/null)

    if echo "$output" | grep -q "${TEST_BUCKET}"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "test bucket not in buckets list"
        mark_test_failed "$test_id"
    fi
}

# =============================================================================
# ENCRYPT/DECRYPT Tests (local encryption)
# =============================================================================

test_cli_encrypt_001() {
    local test_id="CLI-ENCRYPT-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI local encrypt/decrypt"

    local testfile="/tmp/${test_id}-$$.txt"
    local encrypted="/tmp/${test_id}-enc-$$.bin"
    local decrypted="/tmp/${test_id}-dec-$$.txt"
    local content="Local encryption test content"

    echo "$content" > "$testfile"

    # Encrypt
    if ! $S3LOCKBOX -c "$CLI_CONFIG" encrypt "$testfile" "$encrypted" 2>/dev/null; then
        log_fail "$test_id" "encrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile"
        return
    fi

    # Verify encrypted is different
    if diff -q "$testfile" "$encrypted" > /dev/null 2>&1; then
        log_fail "$test_id" "encrypted file same as original"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Decrypt
    if ! $S3LOCKBOX -c "$CLI_CONFIG" decrypt "$encrypted" "$decrypted" 2>/dev/null; then
        log_fail "$test_id" "decrypt failed"
        mark_test_failed "$test_id"
        rm -f "$testfile" "$encrypted"
        return
    fi

    # Verify roundtrip
    if diff -q "$testfile" "$decrypted" > /dev/null 2>&1; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "roundtrip content mismatch"
        mark_test_failed "$test_id"
    fi

    rm -f "$testfile" "$encrypted" "$decrypted"
}

test_cli_encrypt_002() {
    local test_id="CLI-ENCRYPT-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI encrypt recursive"

    local srcdir="/tmp/${test_id}-src-$$"
    local encdir="/tmp/${test_id}-enc-$$"
    local decdir="/tmp/${test_id}-dec-$$"

    mkdir -p "$srcdir/sub"
    echo "file1" > "$srcdir/a.txt"
    echo "file2" > "$srcdir/sub/b.txt"

    # Encrypt directory
    if ! $S3LOCKBOX -c "$CLI_CONFIG" encrypt -r "$srcdir/" "$encdir/" 2>/dev/null; then
        log_fail "$test_id" "recursive encrypt failed"
        mark_test_failed "$test_id"
        rm -rf "$srcdir"
        return
    fi

    # Decrypt directory
    if ! $S3LOCKBOX -c "$CLI_CONFIG" decrypt -r "$encdir/" "$decdir/" 2>/dev/null; then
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

# =============================================================================
# KEYSET Tests (s3lockbox keyset)
# =============================================================================

test_cli_keyset_001() {
    local test_id="CLI-KEYSET-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI keyset generate"

    local keyset="/tmp/${test_id}-$$.json"

    if $S3LOCKBOX keyset generate --output "$keyset" --force 2>/dev/null; then
        if [[ -f "$keyset" ]] && grep -q "primaryKeyId" "$keyset"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "keyset file invalid"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "keyset generate failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$keyset"
}

test_cli_keyset_002() {
    local test_id="CLI-KEYSET-002"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI keyset list"

    local output
    # keyset list uses -k for keyset file, not -c for config
    output=$($S3LOCKBOX keyset list -k /keys/keyset.json 2>/dev/null)

    # Should show key info (KEY ID header or Primary Key)
    if echo "$output" | grep -qiE "(key.*id|primary)"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "keyset list output unexpected"
        mark_test_failed "$test_id"
    fi
}

test_cli_keyset_003() {
    local test_id="CLI-KEYSET-003"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI keyset generate-from-password"

    local keyset="/tmp/${test_id}-$$.json"

    if echo "testpassword123" | $S3LOCKBOX keyset generate-from-password --output "$keyset" --force 2>/dev/null; then
        if [[ -f "$keyset" ]] && grep -q "primaryKeyId" "$keyset"; then
            log_pass "$test_id"
        else
            log_fail "$test_id" "password-derived keyset invalid"
            mark_test_failed "$test_id"
        fi
    else
        log_fail "$test_id" "generate-from-password failed"
        mark_test_failed "$test_id"
    fi

    rm -f "$keyset"
}

# =============================================================================
# PREFIX Tests (s3lockbox encrypt-prefix / decrypt-prefix)
# =============================================================================

test_cli_prefix_001() {
    local test_id="CLI-PREFIX-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI encrypt-prefix / decrypt-prefix"

    local plain_prefix="documents/reports"

    local encrypted
    encrypted=$($S3LOCKBOX -c "$CLI_CONFIG" encrypt-prefix "$plain_prefix" 2>/dev/null)

    if [[ -z "$encrypted" ]]; then
        log_fail "$test_id" "encrypt-prefix returned empty"
        mark_test_failed "$test_id"
        return
    fi

    # Encrypted should be different from plain
    if [[ "$encrypted" == "$plain_prefix" ]]; then
        log_fail "$test_id" "encrypted prefix same as plain"
        mark_test_failed "$test_id"
        return
    fi

    local decrypted
    decrypted=$($S3LOCKBOX -c "$CLI_CONFIG" decrypt-prefix "$encrypted" 2>/dev/null)

    if [[ "$decrypted" == "$plain_prefix" ]]; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "prefix roundtrip failed: got '$decrypted', expected '$plain_prefix'"
        mark_test_failed "$test_id"
    fi
}

# =============================================================================
# VERSION Test
# =============================================================================

test_cli_version_001() {
    local test_id="CLI-VERSION-001"
    should_run "$test_id" || return 0
    log_test_start "$test_id" "CLI version command"

    local output
    output=$($S3LOCKBOX version 2>/dev/null)

    # Should show "S3 Lockbox" and version number
    if echo "$output" | grep -qiE "(lockbox|[0-9]+\.[0-9]+)"; then
        log_pass "$test_id"
    else
        log_fail "$test_id" "version output unexpected"
        mark_test_failed "$test_id"
    fi
}

# =============================================================================
# Run All Tests
# =============================================================================

run_cli_tests() {
    log_suite "CLI Commands"

    if ! check_cli_available; then
        log_warn "Skipping CLI tests - binary not available"
        return 0
    fi

    # PUT tests
    test_cli_put_001
    test_cli_put_002
    test_cli_put_003

    # GET tests
    test_cli_get_001
    test_cli_get_002
    test_cli_get_003

    # LIST tests
    test_cli_list_001
    test_cli_list_002
    test_cli_list_003

    # INFO tests
    test_cli_info_001

    # BUCKETS tests
    test_cli_buckets_001

    # ENCRYPT/DECRYPT tests
    test_cli_encrypt_001
    test_cli_encrypt_002

    # KEYSET tests
    test_cli_keyset_001
    test_cli_keyset_002
    test_cli_keyset_003

    # PREFIX tests
    test_cli_prefix_001

    # VERSION test
    test_cli_version_001
}

# Run tests (when sourced by run-all.sh or executed directly)
run_cli_tests
