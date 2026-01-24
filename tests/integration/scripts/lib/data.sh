#!/usr/bin/env bash
# Test data generation utilities

# Only set errexit if not already in a controlled environment
# (run-all.sh will disable errexit before sourcing test suites)
if [[ -z "${_COMMON_SH_SOURCED:-}" ]]; then
    set -euo pipefail
fi

# =============================================================================
# File Size Constants
# =============================================================================

SIZE_1B=1
SIZE_1KB=1024
SIZE_4KB=4096           # Tink segment size
SIZE_4KB_PLUS_1=4097    # Just over segment boundary
SIZE_100KB=102400
SIZE_1MB=1048576
SIZE_5MB=5242880        # Multipart threshold
SIZE_5MB_PLUS_1=5242881
SIZE_10MB=10485760
SIZE_100MB=104857600

# =============================================================================
# File Generation Functions
# =============================================================================

# Generate file with random content
generate_random_file() {
    local path="$1"
    local size="$2"

    dd if=/dev/urandom of="$path" bs=1 count="$size" 2>/dev/null
}

# Generate file with pattern content (for easy verification)
generate_pattern_file() {
    local path="$1"
    local size="$2"

    # Use dd from /dev/urandom for speed, then replace with pattern
    # This is faster than looping for large files
    if [[ $size -le 1024 ]]; then
        # For small files, use simple pattern
        local pattern="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        local pattern_len=${#pattern}
        local full=$((size / pattern_len))
        local rem=$((size % pattern_len))
        {
            for ((i=0; i<full; i++)); do printf '%s' "$pattern"; done
            printf '%s' "${pattern:0:$rem}"
        } > "$path"
    else
        # For larger files, use dd with urandom (content verification will use checksums anyway)
        dd if=/dev/urandom of="$path" bs=4096 count=$((size / 4096 + 1)) 2>/dev/null
        truncate -s "$size" "$path"
    fi
}

# Generate file with specific byte pattern
generate_byte_pattern() {
    local path="$1"
    local size="$2"
    local byte="${3:-00}"  # Hex byte, default 0x00

    printf "\\x${byte}%.0s" $(seq 1 "$size") > "$path"
}

# Generate empty file
generate_empty_file() {
    local path="$1"
    > "$path"
}

# Generate file with NULL bytes
generate_null_file() {
    local path="$1"
    local size="$2"

    dd if=/dev/zero of="$path" bs=1 count="$size" 2>/dev/null
}

# Generate file with mixed content (text + binary)
generate_mixed_file() {
    local path="$1"
    local size="$2"

    # Start with text
    echo "This is a test file with mixed content." > "$path"
    echo "It contains both text and binary data." >> "$path"

    # Add some binary data
    local remaining=$((size - $(wc -c < "$path")))
    if [[ $remaining -gt 0 ]]; then
        dd if=/dev/urandom bs=1 count="$remaining" 2>/dev/null >> "$path"
    fi
}

# Generate JSON file
generate_json_file() {
    local path="$1"
    local entries="${2:-10}"

    echo "{" > "$path"
    echo '  "testData": [' >> "$path"

    for ((i=1; i<=entries; i++)); do
        local comma=""
        [[ $i -lt $entries ]] && comma=","
        echo "    {\"id\": $i, \"value\": \"test-$i\", \"random\": \"$(head -c 20 /dev/urandom | base64)\"}${comma}" >> "$path"
    done

    echo "  ]" >> "$path"
    echo "}" >> "$path"
}

# Generate file with Unicode content
generate_unicode_file() {
    local path="$1"

    cat > "$path" << 'EOF'
This file contains Unicode characters for testing.

ASCII: Hello World!
German: Grüß Gott! Größe
French: Café, résumé
Spanish: ¡Hola! ¿Qué tal?
Russian: Привет мир
Japanese: こんにちは世界
Chinese: 你好世界
Korean: 안녕하세요
Arabic: مرحبا بالعالم
Hebrew: שלום עולם
Greek: Γειά σου κόσμε
Thai: สวัสดีโลก
Emoji: 🔐 🚀 💾 📁 ✅ ❌ 🎉

Mathematical: ∑ ∏ ∫ √ ∞ ≤ ≥ ≠
Currency: $ € £ ¥ ₿
Arrows: → ← ↑ ↓ ↔ ⇒
Box drawing: ┌─┬─┐ │ │ │ └─┴─┘

End of Unicode test file.
EOF
}

# =============================================================================
# Standard Test Files
# =============================================================================

# Create all standard test files in a directory
create_test_files() {
    local dir="${1:-/testdata/generated}"
    mkdir -p "$dir"

    log_info "Generating test files in $dir..."

    # Empty and tiny files
    generate_empty_file "$dir/empty.txt"
    generate_pattern_file "$dir/1byte.bin" 1

    # Small files
    generate_pattern_file "$dir/1kb.bin" $SIZE_1KB
    generate_pattern_file "$dir/4kb.bin" $SIZE_4KB
    generate_pattern_file "$dir/4kb-plus-1.bin" $SIZE_4KB_PLUS_1
    generate_pattern_file "$dir/100kb.bin" $SIZE_100KB

    # Medium files
    generate_pattern_file "$dir/1mb.bin" $SIZE_1MB

    # Large files (multipart)
    generate_pattern_file "$dir/5mb.bin" $SIZE_5MB
    generate_pattern_file "$dir/5mb-plus-1.bin" $SIZE_5MB_PLUS_1
    generate_pattern_file "$dir/10mb.bin" $SIZE_10MB

    # Special content
    generate_null_file "$dir/null-bytes.bin" 1024
    generate_mixed_file "$dir/mixed.bin" 10240
    generate_json_file "$dir/data.json" 100
    generate_unicode_file "$dir/unicode.txt"

    # Binary file with random content
    generate_random_file "$dir/random.bin" 10240

    log_info "Test files generated successfully"
}

# Create files with special names
create_special_name_files() {
    local dir="${1:-/testdata/special-names}"
    mkdir -p "$dir"

    log_info "Generating files with special names in $dir..."

    # Spaces
    echo "content" > "$dir/file with spaces.txt"

    # Unicode names
    echo "content" > "$dir/über.txt"
    echo "content" > "$dir/日本語ファイル.txt"
    echo "content" > "$dir/файл.txt"

    # Special characters (URL-safe)
    echo "content" > "$dir/file-with-dash.txt"
    echo "content" > "$dir/file_with_underscore.txt"
    echo "content" > "$dir/file.multiple.dots.txt"

    # Numbers and mixed
    echo "content" > "$dir/123.txt"
    echo "content" > "$dir/file123name.txt"

    # Long name (but not too long)
    local long_name
    long_name=$(printf 'a%.0s' {1..200})
    echo "content" > "$dir/${long_name}.txt"

    log_info "Special name files generated successfully"
}

# Create deeply nested files
create_nested_files() {
    local dir="${1:-/testdata/nested}"
    local depth="${2:-10}"

    log_info "Generating nested directory structure (depth=$depth) in $dir..."

    local current_path="$dir"
    for ((i=1; i<=depth; i++)); do
        current_path="${current_path}/level${i}"
        mkdir -p "$current_path"
        echo "content at level $i" > "${current_path}/file.txt"
    done

    log_info "Nested files generated successfully"
}

# =============================================================================
# Checksum Utilities
# =============================================================================

# Calculate SHA256 checksum
calc_sha256() {
    local file="$1"
    sha256sum "$file" | cut -d' ' -f1
}

# Calculate MD5 checksum
calc_md5() {
    local file="$1"
    md5sum "$file" | cut -d' ' -f1
}

# Verify file checksum
verify_checksum() {
    local file="$1"
    local expected="$2"
    local algo="${3:-sha256}"

    local actual
    case "$algo" in
        sha256) actual=$(calc_sha256 "$file") ;;
        md5) actual=$(calc_md5 "$file") ;;
        *) echo "Unknown algorithm: $algo" >&2; return 1 ;;
    esac

    [[ "$actual" == "$expected" ]]
}

# =============================================================================
# Cleanup Utilities
# =============================================================================

# Remove all generated test files
cleanup_test_files() {
    local dir="${1:-/testdata}"
    log_info "Cleaning up test files in $dir..."
    rm -rf "$dir"/* 2>/dev/null || true
}

# Create temporary file and return path
create_temp_file() {
    local prefix="${1:-test}"
    local size="${2:-1024}"

    local temp_file
    temp_file=$(mktemp "/tmp/${prefix}-XXXXXX")

    if [[ $size -gt 0 ]]; then
        generate_pattern_file "$temp_file" "$size"
    fi

    echo "$temp_file"
}

# =============================================================================
# Comparison Utilities
# =============================================================================

# Compare two files byte-by-byte
files_identical() {
    local file1="$1"
    local file2="$2"

    cmp -s "$file1" "$file2"
}

# Get file size in bytes
file_size() {
    local file="$1"
    stat -c%s "$file" 2>/dev/null || stat -f%z "$file" 2>/dev/null
}
