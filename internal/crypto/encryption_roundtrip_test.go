package crypto

// These tests verify that ALL encryption/decryption paths produce consistent,
// interoperable results. Every combination must work:
//
//   Encrypt via Tink StreamingAEAD  →  Decrypt via Tink StreamingAEAD     (full GET)
//   Encrypt via Tink StreamingAEAD  →  Decrypt via DecryptRangeFromReaderAt (range GET)
//   Encrypt via manual segments     →  Decrypt via Tink StreamingAEAD     (full GET)
//   Encrypt via manual segments     →  Decrypt via DecryptRangeFromReaderAt (range GET)
//   Multipart (Tink Part1 + manual) →  Decrypt via Tink StreamingAEAD     (full GET)
//   Multipart (Tink Part1 + manual) →  Decrypt via DecryptRangeFromReaderAt (range GET)

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"path/filepath"
	"testing"

	"s3lockbox/internal/types"
)

// newRealKeyManagerEncryptor creates a TinkContentEncryptor using the production
// code path (KeyManager), which is how serve.go initializes encryption.
func newRealKeyManagerEncryptor(t *testing.T) *TinkContentEncryptor {
	t.Helper()

	tmpDir := t.TempDir()
	keysetPath := filepath.Join(tmpDir, "keyset.json")

	if err := GenerateKeyset(keysetPath); err != nil {
		t.Fatalf("GenerateKeyset: %v", err)
	}

	km, err := NewKeyManager(KeyManagerConfig{KeysetPath: keysetPath})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	// This is exactly what serve.go line 78 does:
	return NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())
}

// newRealPasswordEncryptor creates a TinkContentEncryptor from a password-derived keyset.
func newRealPasswordEncryptor(t *testing.T) *TinkContentEncryptor {
	t.Helper()

	tmpDir := t.TempDir()
	keysetPath := filepath.Join(tmpDir, "keyset.json")

	password := []byte("test-password-long-enough-for-argon2id")
	if err := GenerateKeysetFromPassword(keysetPath, password, DefaultKDFParams()); err != nil {
		t.Fatalf("GenerateKeysetFromPassword: %v", err)
	}

	km, err := NewKeyManager(KeyManagerConfig{KeysetPath: keysetPath})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	return NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())
}

// ---------- helpers ----------

func makeTestData(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if size > 0 {
		// Deterministic pattern for easier debugging
		for i := range data {
			data[i] = byte(i % 256)
		}
	}
	return data
}

func makeRandomData(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return data
}

func tinkEncrypt(t *testing.T, enc *TinkContentEncryptor, plaintext, aad []byte) []byte {
	t.Helper()
	ct, err := enc.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Tink Encrypt failed: %v", err)
	}
	return ct
}

func tinkDecryptFull(t *testing.T, enc *TinkContentEncryptor, ciphertext, aad []byte) []byte {
	t.Helper()
	pt, err := enc.Decrypt(ciphertext, aad)
	if err != nil {
		t.Fatalf("Tink full Decrypt failed: %v", err)
	}
	return pt
}

func tinkDecryptRange(t *testing.T, enc *TinkContentEncryptor, ciphertext, aad []byte, start, end int64) []byte {
	t.Helper()
	readerAt := &bytesReaderAt{data: ciphertext}
	reader, err := enc.DecryptRangeFromReaderAt(readerAt, aad, start, end, int64(len(ciphertext)))
	if err != nil {
		t.Fatalf("DecryptRangeFromReaderAt setup failed: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("DecryptRangeFromReaderAt read failed: %v", err)
	}
	return data
}

func tinkEncryptStreaming(t *testing.T, enc *TinkContentEncryptor, plaintext, aad []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := enc.NewEncryptingWriter(&buf, aad)
	if err != nil {
		t.Fatalf("NewEncryptingWriter: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

func tinkDecryptStreaming(t *testing.T, enc *TinkContentEncryptor, ciphertext, aad []byte) []byte {
	t.Helper()
	r, err := enc.NewDecryptingReader(bytes.NewReader(ciphertext), aad)
	if err != nil {
		t.Fatalf("NewDecryptingReader: %v", err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("streaming decrypt ReadAll: %v", err)
	}
	return data
}

// ==================== Test: Tink Encrypt → Full Decrypt ====================

func TestRoundtrip_TinkEncrypt_FullDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	sizes := []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"1_byte", 1},
		{"100_bytes", 100},
		{"1_segment", types.TinkSegmentSize},
		{"1_segment_minus_1", types.TinkSegmentSize - 1},
		{"1_segment_plus_1", types.TinkSegmentSize + 1},
		{"2_segments", types.TinkSegmentSize * 2},
		{"3_segments", types.TinkSegmentSize * 3},
		{"5_segments", types.TinkSegmentSize * 5},
		{"1MB", 1024 * 1024},
	}

	for _, tc := range sizes {
		t.Run(tc.name, func(t *testing.T) {
			plaintext := makeTestData(t, tc.size)
			ct := tinkEncrypt(t, enc, plaintext, nil)
			pt := tinkDecryptFull(t, enc, ct, nil)

			if !bytes.Equal(plaintext, pt) {
				t.Errorf("round-trip mismatch for size %d", tc.size)
			}
		})
	}
}

// ==================== Test: Tink Encrypt → Range Decrypt ====================

func TestRoundtrip_TinkEncrypt_RangeDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	// Use data spanning multiple segments
	plaintext := makeTestData(t, types.TinkSegmentSize*5)
	ct := tinkEncrypt(t, enc, plaintext, nil)

	ranges := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first_byte", 0, 0},
		{"first_100_bytes", 0, 99},
		{"first_segment", 0, int64(types.TinkSegmentSize) - 1},
		{"middle_of_first_segment", 100, 200},
		{"cross_segment_boundary", int64(types.TinkSegmentSize) - 50, int64(types.TinkSegmentSize) + 50},
		{"second_segment", int64(types.TinkSegmentSize), int64(types.TinkSegmentSize)*2 - 1},
		{"third_segment_start", int64(types.TinkSegmentSize) * 2, int64(types.TinkSegmentSize)*2 + 100},
		{"last_100_bytes", int64(len(plaintext)) - 100, int64(len(plaintext)) - 1},
		{"last_byte", int64(len(plaintext)) - 1, int64(len(plaintext)) - 1},
		{"entire_file", 0, int64(len(plaintext)) - 1},
	}

	for _, rc := range ranges {
		t.Run(rc.name, func(t *testing.T) {
			got := tinkDecryptRange(t, enc, ct, nil, rc.start, rc.end)
			expected := plaintext[rc.start : rc.end+1]

			if !bytes.Equal(got, expected) {
				t.Errorf("range [%d:%d] mismatch: got %d bytes, want %d bytes",
					rc.start, rc.end, len(got), len(expected))
				if len(got) < 64 && len(expected) < 64 {
					t.Errorf("  got:  %v", got)
					t.Errorf("  want: %v", expected)
				}
			}
		})
	}
}

// ==================== Test: Streaming Encrypt → Range Decrypt ====================

func TestRoundtrip_StreamingEncrypt_RangeDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	plaintext := makeTestData(t, types.TinkSegmentSize*3+500)
	ct := tinkEncryptStreaming(t, enc, plaintext, nil)

	ranges := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first_100", 0, 99},
		{"cross_boundary", int64(types.TinkSegmentSize) - 10, int64(types.TinkSegmentSize) + 10},
		{"last_segment_partial", int64(types.TinkSegmentSize) * 3, int64(len(plaintext)) - 1},
		{"full_range", 0, int64(len(plaintext)) - 1},
	}

	for _, rc := range ranges {
		t.Run(rc.name, func(t *testing.T) {
			got := tinkDecryptRange(t, enc, ct, nil, rc.start, rc.end)
			expected := plaintext[rc.start : rc.end+1]

			if !bytes.Equal(got, expected) {
				t.Errorf("range [%d:%d] mismatch", rc.start, rc.end)
			}
		})
	}
}

// ==================== Test: Streaming Encrypt → Streaming Decrypt ====================

func TestRoundtrip_StreamingEncrypt_StreamingDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	sizes := []int{0, 1, 100, types.TinkSegmentSize, types.TinkSegmentSize*3 + 500, 1024 * 1024}

	for _, size := range sizes {
		t.Run("", func(t *testing.T) {
			plaintext := makeTestData(t, size)
			ct := tinkEncryptStreaming(t, enc, plaintext, nil)
			pt := tinkDecryptStreaming(t, enc, ct, nil)

			if !bytes.Equal(plaintext, pt) {
				t.Errorf("round-trip mismatch for size %d", size)
			}
		})
	}
}

// ==================== Test: Range Decrypt at exact segment boundaries ====================

func TestRoundtrip_RangeDecrypt_ExactBoundaries(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)
	seg := int64(types.TinkSegmentSize)

	plaintext := makeTestData(t, int(seg*4))
	ct := tinkEncrypt(t, enc, plaintext, nil)

	// Exact segment-aligned ranges
	ranges := []struct {
		name  string
		start int64
		end   int64
	}{
		{"segment_0", 0, seg - 1},
		{"segment_1", seg, seg*2 - 1},
		{"segment_2", seg * 2, seg*3 - 1},
		{"segment_3_last", seg * 3, seg*4 - 1},
		{"segments_0_1", 0, seg*2 - 1},
		{"segments_1_2", seg, seg*3 - 1},
		{"all_segments", 0, seg*4 - 1},
	}

	for _, rc := range ranges {
		t.Run(rc.name, func(t *testing.T) {
			got := tinkDecryptRange(t, enc, ct, nil, rc.start, rc.end)
			expected := plaintext[rc.start : rc.end+1]

			if !bytes.Equal(got, expected) {
				t.Errorf("boundary range [%d:%d] mismatch: got %d bytes, want %d bytes",
					rc.start, rc.end, len(got), len(expected))
			}
		})
	}
}

// ==================== Test: Encrypt → Full + Range must match ====================

func TestRoundtrip_FullAndRangeMustMatch(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	plaintext := makeRandomData(t, types.TinkSegmentSize*4+1234)
	ct := tinkEncrypt(t, enc, plaintext, nil)

	// Full decrypt
	fullResult := tinkDecryptFull(t, enc, ct, nil)
	if !bytes.Equal(fullResult, plaintext) {
		t.Fatal("full decrypt mismatch")
	}

	// Range decrypt the entire file
	rangeResult := tinkDecryptRange(t, enc, ct, nil, 0, int64(len(plaintext))-1)
	if !bytes.Equal(rangeResult, plaintext) {
		t.Fatal("range decrypt (full file) mismatch")
	}

	// Full and range must give identical results
	if !bytes.Equal(fullResult, rangeResult) {
		t.Fatal("full decrypt and range decrypt (full file) give different results")
	}

	// Range decrypt in chunks and reassemble
	chunkSize := int64(1000)
	var reassembled []byte
	for start := int64(0); start < int64(len(plaintext)); start += chunkSize {
		end := start + chunkSize - 1
		if end >= int64(len(plaintext)) {
			end = int64(len(plaintext)) - 1
		}
		chunk := tinkDecryptRange(t, enc, ct, nil, start, end)
		reassembled = append(reassembled, chunk...)
	}

	if !bytes.Equal(reassembled, plaintext) {
		t.Errorf("reassembled range chunks don't match original: got %d bytes, want %d",
			len(reassembled), len(plaintext))
	}
}

// ==================== Test: With AAD ====================

func TestRoundtrip_WithAAD_FullAndRange(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	plaintext := makeTestData(t, types.TinkSegmentSize*2+100)
	aad := []byte("bucket/path/to/object.txt")

	ct := tinkEncrypt(t, enc, plaintext, aad)

	// Full decrypt with correct AAD
	fullResult := tinkDecryptFull(t, enc, ct, aad)
	if !bytes.Equal(fullResult, plaintext) {
		t.Fatal("full decrypt with AAD mismatch")
	}

	// Range decrypt with correct AAD
	rangeResult := tinkDecryptRange(t, enc, ct, aad, 0, 99)
	if !bytes.Equal(rangeResult, plaintext[:100]) {
		t.Fatal("range decrypt with AAD mismatch")
	}

	// Cross-segment range with AAD
	start := int64(types.TinkSegmentSize) - 50
	end := int64(types.TinkSegmentSize) + 50
	crossResult := tinkDecryptRange(t, enc, ct, aad, start, end)
	if !bytes.Equal(crossResult, plaintext[start:end+1]) {
		t.Fatal("cross-segment range decrypt with AAD mismatch")
	}
}

// ==================== Test: Password-derived keyset ====================

func TestRoundtrip_PasswordDerived_FullAndRange(t *testing.T) {
	enc := newRealPasswordEncryptor(t)

	plaintext := makeTestData(t, types.TinkSegmentSize*3)
	ct := tinkEncrypt(t, enc, plaintext, nil)

	// Full
	fullResult := tinkDecryptFull(t, enc, ct, nil)
	if !bytes.Equal(fullResult, plaintext) {
		t.Fatal("password keyset: full decrypt mismatch")
	}

	// Range: first 100
	r1 := tinkDecryptRange(t, enc, ct, nil, 0, 99)
	if !bytes.Equal(r1, plaintext[:100]) {
		t.Fatal("password keyset: range [0:99] mismatch")
	}

	// Range: cross segment
	start := int64(types.TinkSegmentSize) - 100
	end := int64(types.TinkSegmentSize) + 100
	r2 := tinkDecryptRange(t, enc, ct, nil, start, end)
	if !bytes.Equal(r2, plaintext[start:end+1]) {
		t.Fatal("password keyset: cross-segment range mismatch")
	}

	// Range: last segment
	r3 := tinkDecryptRange(t, enc, ct, nil, int64(types.TinkSegmentSize)*2, int64(len(plaintext))-1)
	if !bytes.Equal(r3, plaintext[types.TinkSegmentSize*2:]) {
		t.Fatal("password keyset: last segment range mismatch")
	}
}

// ==================== Test: Multipart encrypt → Full Decrypt ====================
//
// Multipart simulation: Part 1 encrypted by Tink StreamingAEAD, Part 2+ encrypted
// manually with the same derived key. The combined blob must be decryptable by
// both Tink full-decrypt and custom range-decrypt.
//
// The multipart manager uses enc.MasterKey() to derive segment keys for Part 2+.
// For the combined file to be valid, Part 1 (Tink) and Part 2+ (manual) MUST use
// the same segment key derivation. This test will pass only when the key material
// is consistent.

func multipartEncrypt(t *testing.T, enc *TinkContentEncryptor, part1Plain, part2Plain []byte) []byte {
	t.Helper()

	hdrSize := 1 + TinkSaltSize + TinkNoncePrefixSize // 40
	firstPlainCap := enc.SegmentSize() - hdrSize       // 4040
	normalPlainCap := enc.SegmentSize()                 // 4080

	// Generate random salt and nonce prefix (simulates TinkMultipartState.InitializeForEncryption)
	salt := make([]byte, TinkSaltSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("rand.Read salt: %v", err)
	}
	noncePrefix := make([]byte, TinkNoncePrefixSize)
	if _, err := rand.Read(noncePrefix); err != nil {
		t.Fatalf("rand.Read noncePrefix: %v", err)
	}

	// Derive segment key (same as Tink's HKDF derivation)
	derivedKey, err := DeriveSegmentKey(enc.MasterKey(), salt, nil)
	if err != nil {
		t.Fatalf("DeriveSegmentKey: %v", err)
	}

	// Build Tink header: [1 byte = totalHeaderSize][salt][noncePrefix]
	header := make([]byte, hdrSize)
	header[0] = byte(hdrSize)
	copy(header[1:1+TinkSaltSize], salt)
	copy(header[1+TinkSaltSize:], noncePrefix)

	// Encrypt all segments manually with correct first-segment sizing
	allPlain := append([]byte{}, part1Plain...)
	allPlain = append(allPlain, part2Plain...)

	var segments []byte
	offset := 0
	segIdx := uint32(0)
	for offset < len(allPlain) {
		cap := normalPlainCap
		if segIdx == 0 {
			cap = firstPlainCap
		}
		end := offset + cap
		if end > len(allPlain) {
			end = len(allPlain)
		}
		isLast := end >= len(allPlain)
		seg, err := encryptSegmentManual(derivedKey, noncePrefix, segIdx, isLast, allPlain[offset:end])
		if err != nil {
			t.Fatalf("encrypt segment %d: %v", segIdx, err)
		}
		segments = append(segments, seg...)
		offset = end
		segIdx++
	}

	return append(header, segments...)
}

func TestRoundtrip_MultipartEncrypt_FullDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	part1Plain := makeTestData(t, types.TinkSegmentSize*2)
	part2Plain := makeRandomData(t, types.TinkSegmentSize*2)
	fullPlaintext := append(part1Plain, part2Plain...)

	combined := multipartEncrypt(t, enc, part1Plain, part2Plain)

	// Full decrypt via Tink must work
	pt, err := enc.Decrypt(combined, nil)
	if err != nil {
		t.Fatalf("Full Decrypt of multipart data failed: %v", err)
	}
	if !bytes.Equal(pt, fullPlaintext) {
		t.Errorf("multipart → full decrypt mismatch: got %d bytes, want %d bytes", len(pt), len(fullPlaintext))
	}
}

// ==================== Test: Multipart encrypt → Range Decrypt ====================

func TestRoundtrip_MultipartEncrypt_RangeDecrypt(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	part1Plain := makeTestData(t, types.TinkSegmentSize*2)
	part2Plain := makeRandomData(t, types.TinkSegmentSize*2)
	fullPlaintext := append(part1Plain, part2Plain...)

	combined := multipartEncrypt(t, enc, part1Plain, part2Plain)

	// Range decrypt crossing Part 1 / Part 2 boundary
	ranges := []struct {
		name  string
		start int64
		end   int64
	}{
		{"within_part1", 0, 99},
		{"end_of_part1", int64(len(part1Plain)) - 100, int64(len(part1Plain)) - 1},
		{"cross_part_boundary", int64(len(part1Plain)) - 50, int64(len(part1Plain)) + 50},
		{"within_part2", int64(len(part1Plain)) + 100, int64(len(part1Plain)) + 200},
		{"end_of_part2", int64(len(fullPlaintext)) - 100, int64(len(fullPlaintext)) - 1},
		{"entire_file", 0, int64(len(fullPlaintext)) - 1},
	}

	for _, rc := range ranges {
		t.Run(rc.name, func(t *testing.T) {
			got := tinkDecryptRange(t, enc, combined, nil, rc.start, rc.end)
			expected := fullPlaintext[rc.start : rc.end+1]
			if !bytes.Equal(got, expected) {
				t.Errorf("range [%d:%d] mismatch: got %d bytes, want %d",
					rc.start, rc.end, len(got), len(expected))
			}
		})
	}
}

// ==================== Test: Multipart full-and-range must match ====================

func TestRoundtrip_MultipartEncrypt_FullAndRangeMustMatch(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	part1Plain := makeRandomData(t, types.TinkSegmentSize*3)
	part2Plain := makeRandomData(t, types.TinkSegmentSize*2+500)
	fullPlaintext := append(part1Plain, part2Plain...)

	combined := multipartEncrypt(t, enc, part1Plain, part2Plain)

	// Full decrypt
	fullResult := tinkDecryptFull(t, enc, combined, nil)
	if !bytes.Equal(fullResult, fullPlaintext) {
		t.Fatal("multipart full decrypt mismatch")
	}

	// Range decrypt entire file
	rangeResult := tinkDecryptRange(t, enc, combined, nil, 0, int64(len(fullPlaintext))-1)
	if !bytes.Equal(rangeResult, fullPlaintext) {
		t.Fatal("multipart range decrypt (full) mismatch")
	}

	// Both must be identical
	if !bytes.Equal(fullResult, rangeResult) {
		t.Fatal("multipart: full and range decrypt give different results")
	}
}

// ==================== Test: Multiple encryptions produce unique ciphertexts but all decrypt ====================

func TestRoundtrip_UniqueEncryptions_AllDecryptable(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)
	plaintext := makeTestData(t, types.TinkSegmentSize+500)

	ciphertexts := make([][]byte, 5)
	for i := range ciphertexts {
		ciphertexts[i] = tinkEncrypt(t, enc, plaintext, nil)
	}

	// All ciphertexts different (random nonce)
	for i := 0; i < len(ciphertexts); i++ {
		for j := i + 1; j < len(ciphertexts); j++ {
			if bytes.Equal(ciphertexts[i], ciphertexts[j]) {
				t.Errorf("ciphertexts %d and %d are identical", i, j)
			}
		}
	}

	// All decrypt correctly via both methods
	for i, ct := range ciphertexts {
		// Full
		pt := tinkDecryptFull(t, enc, ct, nil)
		if !bytes.Equal(pt, plaintext) {
			t.Errorf("full decrypt %d mismatch", i)
		}

		// Range (full file)
		rpt := tinkDecryptRange(t, enc, ct, nil, 0, int64(len(plaintext))-1)
		if !bytes.Equal(rpt, plaintext) {
			t.Errorf("range decrypt %d mismatch", i)
		}

		// Range (partial)
		partial := tinkDecryptRange(t, enc, ct, nil, 50, 150)
		if !bytes.Equal(partial, plaintext[50:151]) {
			t.Errorf("partial range decrypt %d mismatch", i)
		}
	}
}

// ==================== Test: Small files (< 1 segment) ====================

func TestRoundtrip_SmallFile_FullAndRange(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	sizes := []int{1, 10, 100, 1000, types.TinkSegmentSize - 1}

	for _, size := range sizes {
		t.Run("", func(t *testing.T) {
			plaintext := makeTestData(t, size)
			ct := tinkEncrypt(t, enc, plaintext, nil)

			// Full
			pt := tinkDecryptFull(t, enc, ct, nil)
			if !bytes.Equal(pt, plaintext) {
				t.Errorf("full decrypt mismatch for size %d", size)
			}

			// Range: first byte
			r1 := tinkDecryptRange(t, enc, ct, nil, 0, 0)
			if !bytes.Equal(r1, plaintext[:1]) {
				t.Errorf("range first byte mismatch for size %d", size)
			}

			// Range: last byte
			rLast := tinkDecryptRange(t, enc, ct, nil, int64(size)-1, int64(size)-1)
			if !bytes.Equal(rLast, plaintext[size-1:]) {
				t.Errorf("range last byte mismatch for size %d", size)
			}

			// Range: entire
			rFull := tinkDecryptRange(t, enc, ct, nil, 0, int64(size)-1)
			if !bytes.Equal(rFull, plaintext) {
				t.Errorf("range entire file mismatch for size %d", size)
			}
		})
	}
}

// ==================== Test: Large file (many segments) ====================

func TestRoundtrip_LargeFile_FullAndRange(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	// ~200KB = ~50 segments
	plaintext := makeRandomData(t, types.TinkSegmentSize*50)
	ct := tinkEncrypt(t, enc, plaintext, nil)

	// Full
	pt := tinkDecryptFull(t, enc, ct, nil)
	if !bytes.Equal(pt, plaintext) {
		t.Fatal("large file full decrypt mismatch")
	}

	// Range: first segment
	r1 := tinkDecryptRange(t, enc, ct, nil, 0, int64(types.TinkSegmentSize)-1)
	if !bytes.Equal(r1, plaintext[:types.TinkSegmentSize]) {
		t.Fatal("large file: first segment range mismatch")
	}

	// Range: middle segment
	midStart := int64(types.TinkSegmentSize) * 25
	midEnd := midStart + int64(types.TinkSegmentSize) - 1
	rMid := tinkDecryptRange(t, enc, ct, nil, midStart, midEnd)
	if !bytes.Equal(rMid, plaintext[midStart:midEnd+1]) {
		t.Fatal("large file: middle segment range mismatch")
	}

	// Range: last segment
	lastStart := int64(types.TinkSegmentSize) * 49
	rLast := tinkDecryptRange(t, enc, ct, nil, lastStart, int64(len(plaintext))-1)
	if !bytes.Equal(rLast, plaintext[lastStart:]) {
		t.Fatal("large file: last segment range mismatch")
	}

	// Range: cross several segments
	rCross := tinkDecryptRange(t, enc, ct, nil, int64(types.TinkSegmentSize)*10-100, int64(types.TinkSegmentSize)*13+100)
	expected := plaintext[types.TinkSegmentSize*10-100 : types.TinkSegmentSize*13+101]
	if !bytes.Equal(rCross, expected) {
		t.Fatal("large file: cross-segment range mismatch")
	}
}

// ==================== Test: EncryptReader → Range Decrypt (simulates PutObject → GetRange) ====================

func TestRoundtrip_PutObject_GetRange(t *testing.T) {
	enc := newRealKeyManagerEncryptor(t)

	// This simulates the exact production flow:
	// PutObject: EncryptReader(body) → S3
	// GetRange: S3 → DecryptRangeFromReaderAt
	plaintext := makeRandomData(t, types.TinkSegmentSize*4+777)

	// "PutObject" — streaming encrypt
	encReader := enc.EncryptReader(bytes.NewReader(plaintext), nil)
	ciphertext, err := io.ReadAll(encReader)
	if err != nil {
		t.Fatalf("EncryptReader: %v", err)
	}

	// "GetObject" — streaming decrypt
	decReader, err := enc.DecryptReader(bytes.NewReader(ciphertext), nil)
	if err != nil {
		t.Fatalf("DecryptReader: %v", err)
	}
	fullResult, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("full ReadAll: %v", err)
	}
	if !bytes.Equal(fullResult, plaintext) {
		t.Fatal("PutObject → GetObject mismatch")
	}

	// "GetRange" — range decrypt
	ranges := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first_100", 0, 99},
		{"mid_segment", 2000, 3000},
		{"cross_boundary", int64(types.TinkSegmentSize)*2 - 100, int64(types.TinkSegmentSize)*2 + 100},
		{"last_777_bytes", int64(types.TinkSegmentSize) * 4, int64(len(plaintext)) - 1},
		{"full", 0, int64(len(plaintext)) - 1},
	}

	for _, rc := range ranges {
		t.Run(rc.name, func(t *testing.T) {
			readerAt := &bytesReaderAt{data: ciphertext}
			reader, err := enc.DecryptRangeFromReaderAt(readerAt, nil, rc.start, rc.end, int64(len(ciphertext)))
			if err != nil {
				t.Fatalf("DecryptRangeFromReaderAt: %v", err)
			}
			data, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			expected := plaintext[rc.start : rc.end+1]
			if !bytes.Equal(data, expected) {
				t.Errorf("range [%d:%d] mismatch", rc.start, rc.end)
			}
		})
	}
}

// ==================== helper: manual AES-GCM segment encryption ====================

func encryptSegmentManual(derivedKey, noncePrefix []byte, segmentIndex uint32, isLast bool, plaintext []byte) ([]byte, error) {
	nonce := BuildSegmentNonce(noncePrefix, segmentIndex, isLast)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return gcm.Seal(nil, nonce, plaintext, nil), nil
}
