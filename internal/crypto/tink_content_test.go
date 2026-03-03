package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

	"s3lockbox/internal/types"
)

func newTestTinkEncryptor(t *testing.T) *TinkContentEncryptor {
	t.Helper()
	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle failed: %v", err)
	}
	saead, err := streamingaead.New(handle)
	if err != nil {
		t.Fatalf("streamingaead.New failed: %v", err)
	}
	rawKey := extractRawKeyFromHandle(t, handle)
	return NewTinkContentEncryptor(saead, rawKey, types.TinkSegmentSize)
}

// extractRawKeyFromHandle extracts the actual AES key from a Tink keyset handle.
// This ensures the masterKey passed to TinkContentEncryptor matches what Tink uses internally.
func extractRawKeyFromHandle(t *testing.T, handle *keyset.Handle) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := insecurecleartextkeyset.Write(handle, keyset.NewJSONWriter(&buf)); err != nil {
		t.Fatalf("write keyset: %v", err)
	}
	var ks keysetJSON
	if err := json.Unmarshal(buf.Bytes(), &ks); err != nil {
		t.Fatalf("parse keyset: %v", err)
	}
	for _, key := range ks.Key {
		if key.KeyID == ks.PrimaryKeyID {
			protoBytes, err := base64.StdEncoding.DecodeString(key.KeyData.Value)
			if err != nil {
				t.Fatalf("decode key value: %v", err)
			}
			rawKey, err := extractKeyValueFromProto(protoBytes)
			if err != nil {
				t.Fatalf("extract key: %v", err)
			}
			return rawKey
		}
	}
	t.Fatal("primary key not found in keyset")
	return nil
}

// ==================== Basic Encrypt/Decrypt Tests ====================

func TestTinkContentEncryptor_RoundTrip(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	testCases := []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"tiny (1 byte)", 1},
		{"small (100 bytes)", 100},
		{"one segment (4KB)", types.TinkSegmentSize},
		{"one segment minus 1", types.TinkSegmentSize - 1},
		{"one segment plus 1", types.TinkSegmentSize + 1},
		{"two segments", types.TinkSegmentSize * 2},
		{"multiple segments", types.TinkSegmentSize * 5},
		{"large (1MB)", 1024 * 1024},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			plaintext := make([]byte, tc.size)
			if tc.size > 0 {
				rand.Read(plaintext)
			}

			// Encrypt
			ciphertext, err := enc.Encrypt(plaintext, nil)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			// Verify ciphertext is larger (has header + tags)
			if tc.size > 0 && len(ciphertext) <= len(plaintext) {
				t.Errorf("ciphertext should be larger than plaintext")
			}

			// Decrypt
			decrypted, err := enc.Decrypt(ciphertext, nil)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			// Verify round-trip
			if !bytes.Equal(plaintext, decrypted) {
				t.Errorf("decrypted data doesn't match original")
			}
		})
	}
}

func TestTinkContentEncryptor_WithAAD(t *testing.T) {
	enc := newTestTinkEncryptor(t)
	plaintext := []byte("secret message with AAD binding")
	aad := []byte("path/to/object")

	// Encrypt with AAD
	ciphertext, err := enc.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt with AAD failed: %v", err)
	}

	// Decrypt with same AAD should succeed
	decrypted, err := enc.Decrypt(ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt with correct AAD failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Error("decrypted data doesn't match")
	}

	// Decrypt with wrong AAD should fail
	wrongAAD := []byte("different/path")
	_, err = enc.Decrypt(ciphertext, wrongAAD)
	if err == nil {
		t.Error("Decrypt with wrong AAD should fail")
	}

	// Decrypt with no AAD should fail
	_, err = enc.Decrypt(ciphertext, nil)
	if err == nil {
		t.Error("Decrypt with no AAD should fail when encrypted with AAD")
	}
}

func TestTinkContentEncryptor_TamperedCiphertext(t *testing.T) {
	enc := newTestTinkEncryptor(t)
	plaintext := []byte("test data for tamper detection")

	ciphertext, err := enc.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Tamper with ciphertext (flip a bit in the middle)
	tampered := make([]byte, len(ciphertext))
	copy(tampered, ciphertext)
	tampered[len(tampered)/2] ^= 0xFF

	_, err = enc.Decrypt(tampered, nil)
	if err == nil {
		t.Error("Decrypt should fail with tampered ciphertext")
	}
}

// ==================== Streaming Tests ====================

func TestTinkContentEncryptor_StreamingRoundTrip(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	testCases := []struct {
		name string
		size int
	}{
		{"small", 100},
		{"one segment", types.TinkSegmentSize},
		{"multiple segments", types.TinkSegmentSize * 3},
		{"large (500KB)", 500 * 1024},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			plaintext := make([]byte, tc.size)
			rand.Read(plaintext)

			// Encrypt via streaming
			encReader := enc.EncryptReader(bytes.NewReader(plaintext), nil)
			ciphertext, err := io.ReadAll(encReader)
			if err != nil {
				t.Fatalf("streaming encrypt failed: %v", err)
			}

			// Decrypt via streaming
			decReader, err := enc.DecryptReader(bytes.NewReader(ciphertext), nil)
			if err != nil {
				t.Fatalf("DecryptReader failed: %v", err)
			}
			decrypted, err := io.ReadAll(decReader)
			if err != nil {
				t.Fatalf("streaming decrypt failed: %v", err)
			}

			if !bytes.Equal(plaintext, decrypted) {
				t.Errorf("streaming round-trip failed")
			}
		})
	}
}

func TestTinkContentEncryptor_WriterRoundTrip(t *testing.T) {
	enc := newTestTinkEncryptor(t)
	plaintext := make([]byte, types.TinkSegmentSize*2+500)
	rand.Read(plaintext)

	// Encrypt via writer
	var encBuf bytes.Buffer
	w, err := enc.NewEncryptingWriter(&encBuf, nil)
	if err != nil {
		t.Fatalf("NewEncryptingWriter failed: %v", err)
	}

	// Write in chunks to simulate streaming
	chunkSize := 1000
	for i := 0; i < len(plaintext); i += chunkSize {
		end := i + chunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		_, err := w.Write(plaintext[i:end])
		if err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Decrypt
	decrypted, err := enc.Decrypt(encBuf.Bytes(), nil)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("writer round-trip failed")
	}
}

// ==================== Size Calculation Tests ====================

func TestTinkContentEncryptor_SizeCalculations(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	testCases := []int64{
		0,
		1,
		100,
		types.TinkSegmentSize,
		types.TinkSegmentSize - 1,
		types.TinkSegmentSize + 1,
		types.TinkSegmentSize * 10,
		1024 * 1024,
	}

	for _, plaintextSize := range testCases {
		// Calculate expected encrypted size
		encryptedSize := enc.CalcEncryptedSize(plaintextSize)

		// Verify it's larger (header + tags)
		if plaintextSize > 0 && encryptedSize <= plaintextSize {
			t.Errorf("CalcEncryptedSize(%d) = %d, should be larger", plaintextSize, encryptedSize)
		}

		// Actually encrypt and compare
		plaintext := make([]byte, plaintextSize)
		if plaintextSize > 0 {
			rand.Read(plaintext)
		}
		ciphertext, err := enc.Encrypt(plaintext, nil)
		if err != nil {
			t.Fatalf("Encrypt failed for size %d: %v", plaintextSize, err)
		}

		// CalcEncryptedSize should be exact now that first-segment sizing is correct.
		actualSize := int64(len(ciphertext))
		if actualSize != encryptedSize {
			t.Errorf("CalcEncryptedSize(%d) = %d, actual = %d",
				plaintextSize, encryptedSize, actualSize)
		}
	}
}

func TestTinkContentEncryptor_SegmentSize(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	if enc.SegmentSize() != types.TinkSegmentSize {
		t.Errorf("SegmentSize() = %d, want %d", enc.SegmentSize(), types.TinkSegmentSize)
	}

	if enc.EncryptedSegmentSize() != types.TinkEncryptedSegmentSize {
		t.Errorf("EncryptedSegmentSize() = %d, want %d",
			enc.EncryptedSegmentSize(), types.TinkEncryptedSegmentSize)
	}
}

// ==================== Range Request Tests ====================

func TestTinkContentEncryptor_RangeInfo(t *testing.T) {
	enc := newTestTinkEncryptor(t)
	totalSize := int64(types.TinkSegmentSize * 10) // 10 segments

	testCases := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first byte", 0, 0},
		{"first 100 bytes", 0, 99},
		{"first segment", 0, int64(types.TinkSegmentSize) - 1},
		{"middle of first segment", 100, 200},
		{"cross segment boundary", int64(types.TinkSegmentSize) - 50, int64(types.TinkSegmentSize) + 50},
		{"second segment", int64(types.TinkSegmentSize), int64(types.TinkSegmentSize)*2 - 1},
		{"last 100 bytes", totalSize - 100, totalSize - 1},
		{"entire file", 0, totalSize - 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			info := enc.CalculateRangeInfo(tc.start, tc.end, totalSize)

			// Verify segment range is valid
			if info.StartSegment > info.EndSegment {
				t.Errorf("StartSegment %d > EndSegment %d", info.StartSegment, info.EndSegment)
			}

			// Verify offsets are within segment bounds
			if info.StartOffset >= types.TinkSegmentSize {
				t.Errorf("StartOffset %d >= SegmentSize", info.StartOffset)
			}
			if info.EndOffset > types.TinkSegmentSize {
				t.Errorf("EndOffset %d > SegmentSize", info.EndOffset)
			}
		})
	}
}

func TestTinkContentEncryptor_DecryptRange(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	// Create test data spanning multiple segments
	plaintext := make([]byte, types.TinkSegmentSize*5) // 5 segments = 20KB
	for i := range plaintext {
		plaintext[i] = byte(i % 256) // Deterministic pattern for verification
	}

	// Encrypt
	ciphertext, err := enc.Encrypt(plaintext, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Create ReaderAt from ciphertext
	readerAt := &bytesReaderAt{data: ciphertext}

	testCases := []struct {
		name  string
		start int64
		end   int64
	}{
		{"first 100 bytes", 0, 99},
		{"middle of first segment", 1000, 2000},
		{"cross first-second boundary", int64(types.TinkSegmentSize) - 100, int64(types.TinkSegmentSize) + 100},
		{"entire second segment", int64(types.TinkSegmentSize), int64(types.TinkSegmentSize)*2 - 1},
		{"last 500 bytes", int64(len(plaintext)) - 500, int64(len(plaintext)) - 1},
		{"single byte at start", 0, 0},
		{"single byte in middle", 5000, 5000},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reader, err := enc.DecryptRangeFromReaderAt(
				readerAt,
				nil, // no AAD
				tc.start,
				tc.end,
				int64(len(ciphertext)),
			)
			if err != nil {
				t.Fatalf("DecryptRangeFromReaderAt failed: %v", err)
			}

			rangeData, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			expectedLen := tc.end - tc.start + 1
			if int64(len(rangeData)) != expectedLen {
				t.Errorf("got %d bytes, want %d", len(rangeData), expectedLen)
			}

			// Verify content matches
			expected := plaintext[tc.start : tc.end+1]
			if !bytes.Equal(rangeData, expected) {
				t.Errorf("range data mismatch at [%d:%d]", tc.start, tc.end)
				if len(rangeData) < 100 && len(expected) < 100 {
					t.Errorf("got: %v", rangeData)
					t.Errorf("want: %v", expected)
				}
			}
		})
	}
}

// bytesReaderAt implements io.ReaderAt for testing
type bytesReaderAt struct {
	data []byte
}

func (r *bytesReaderAt) ReadAt(p []byte, off int64) (n int, err error) {
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n = copy(p, r.data[off:])
	if n < len(p) {
		err = io.EOF
	}
	return
}

// ==================== Uniqueness Tests ====================

func TestTinkContentEncryptor_UniqueNonces(t *testing.T) {
	enc := newTestTinkEncryptor(t)
	plaintext := []byte("same message encrypted multiple times")

	// Encrypt the same message multiple times
	ciphertexts := make([][]byte, 10)
	for i := range ciphertexts {
		ct, err := enc.Encrypt(plaintext, nil)
		if err != nil {
			t.Fatalf("Encrypt %d failed: %v", i, err)
		}
		ciphertexts[i] = ct
	}

	// All ciphertexts should be different (due to random salt/nonce)
	for i := 0; i < len(ciphertexts); i++ {
		for j := i + 1; j < len(ciphertexts); j++ {
			if bytes.Equal(ciphertexts[i], ciphertexts[j]) {
				t.Errorf("ciphertext %d and %d are identical - nonce reuse!", i, j)
			}
		}
	}

	// But all should decrypt to the same plaintext
	for i, ct := range ciphertexts {
		dec, err := enc.Decrypt(ct, nil)
		if err != nil {
			t.Fatalf("Decrypt %d failed: %v", i, err)
		}
		if !bytes.Equal(dec, plaintext) {
			t.Errorf("Decrypt %d gave wrong result", i)
		}
	}
}

// ==================== Edge Cases ====================

func TestTinkContentEncryptor_EmptyData(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	// Encrypt empty
	ciphertext, err := enc.Encrypt([]byte{}, nil)
	if err != nil {
		t.Fatalf("Encrypt empty failed: %v", err)
	}

	// Should still have header
	if len(ciphertext) < types.TinkHeaderSize {
		t.Errorf("ciphertext too short for header: %d", len(ciphertext))
	}

	// Decrypt empty
	decrypted, err := enc.Decrypt(ciphertext, nil)
	if err != nil {
		t.Fatalf("Decrypt empty failed: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("decrypted should be empty, got %d bytes", len(decrypted))
	}
}

func TestTinkContentEncryptor_ExactSegmentBoundaries(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	// Test data sizes at exact segment boundaries
	sizes := []int{
		types.TinkSegmentSize,
		types.TinkSegmentSize * 2,
		types.TinkSegmentSize * 3,
	}

	for _, size := range sizes {
		t.Run(string(rune('0'+size/types.TinkSegmentSize))+"_segments", func(t *testing.T) {
			plaintext := make([]byte, size)
			rand.Read(plaintext)

			ciphertext, err := enc.Encrypt(plaintext, nil)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			decrypted, err := enc.Decrypt(ciphertext, nil)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			if !bytes.Equal(plaintext, decrypted) {
				t.Error("round-trip failed at exact boundary")
			}
		})
	}
}

func TestTinkContentEncryptor_MasterKey(t *testing.T) {
	enc := newTestTinkEncryptor(t)

	key := enc.MasterKey()
	if len(key) != 32 {
		t.Errorf("MasterKey should be 32 bytes, got %d", len(key))
	}

	// Verify it's not all zeros (should be a real key extracted from keyset)
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("MasterKey should not be all zeros")
	}
}
