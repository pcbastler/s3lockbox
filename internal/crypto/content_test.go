package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"s3lockbox/internal/types"
)

func newTestContentEncryptor(t *testing.T) ContentEncryptor {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}
	return enc
}

func TestContentEncryptionRoundTrip(t *testing.T) {
	enc := newTestContentEncryptor(t)

	tests := []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"tiny", 10},
		{"small", 1000},
		{"almost one chunk", types.ChunkSize - 1},
		{"exactly one chunk", types.ChunkSize},
		{"one chunk plus one", types.ChunkSize + 1},
		{"two chunks", types.ChunkSize * 2},
		{"multiple chunks", types.ChunkSize*3 + 500},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext := make([]byte, tt.size)
			if tt.size > 0 {
				rand.Read(plaintext)
			}

			encrypted, err := enc.Encrypt(plaintext)
			if err != nil {
				t.Fatalf("encrypt error: %v", err)
			}

			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("decrypt error: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("round-trip failed for size %d", tt.size)
			}
		})
	}
}

func TestContentEncryptionDifferentNonces(t *testing.T) {
	enc := newTestContentEncryptor(t)

	plaintext := []byte("same content")

	enc1, _ := enc.Encrypt(plaintext)
	enc2, _ := enc.Encrypt(plaintext)

	// Ciphertext should be different due to random nonces
	if bytes.Equal(enc1, enc2) {
		t.Error("encryption should produce different ciphertext each time")
	}

	// But both should decrypt to same plaintext
	dec1, _ := enc.Decrypt(enc1)
	dec2, _ := enc.Decrypt(enc2)

	if !bytes.Equal(dec1, dec2) {
		t.Error("different ciphertexts should decrypt to same plaintext")
	}
}

func TestContentEncryptionOverhead(t *testing.T) {
	enc := newTestContentEncryptor(t)

	// Test that encrypted size matches expected overhead
	tests := []struct {
		plaintextSize int
		numChunks     int
	}{
		{0, 1},
		{1, 1},
		{types.ChunkSize, 1},
		{types.ChunkSize + 1, 2},
		{types.ChunkSize * 2, 2},
		{types.ChunkSize*2 + 1, 3},
	}

	for _, tt := range tests {
		plaintext := make([]byte, tt.plaintextSize)
		encrypted, _ := enc.Encrypt(plaintext)

		expectedSize := types.HeaderSize + tt.numChunks*types.ChunkOverhead + tt.plaintextSize
		if len(encrypted) != expectedSize {
			t.Errorf("size %d: encrypted size %d, expected %d (chunks=%d)",
				tt.plaintextSize, len(encrypted), expectedSize, tt.numChunks)
		}
	}
}

func TestContentDecryptInvalidData(t *testing.T) {
	enc := newTestContentEncryptor(t)

	tests := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"too short", []byte{0, 0, 0}},
		{"header only", []byte{0, 0, 0x01, 0x00}}, // header but no chunks
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := enc.Decrypt(tt.data)
			if err == nil {
				t.Error("expected error for invalid data")
			}
		})
	}
}

func TestContentDecryptCorrupted(t *testing.T) {
	enc := newTestContentEncryptor(t)

	plaintext := []byte("test content for corruption detection")
	encrypted, _ := enc.Encrypt(plaintext)

	// Corrupt a byte in the middle of ciphertext
	corrupted := make([]byte, len(encrypted))
	copy(corrupted, encrypted)
	corrupted[len(corrupted)/2] ^= 0xFF

	_, err := enc.Decrypt(corrupted)
	if err == nil {
		t.Error("decryption should fail for corrupted ciphertext")
	}
}

func TestContentEncryptingReader(t *testing.T) {
	enc := newTestContentEncryptor(t)

	plaintext := make([]byte, types.ChunkSize*2+500)
	rand.Read(plaintext)

	// Encrypt using reader
	reader := enc.EncryptReader(bytes.NewReader(plaintext))
	encrypted, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reader error: %v", err)
	}

	// Decrypt directly
	decrypted, err := enc.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("decrypt error: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("encrypting reader produced incorrect output")
	}
}

func TestContentDecryptingReader(t *testing.T) {
	enc := newTestContentEncryptor(t)

	plaintext := make([]byte, types.ChunkSize*2+500)
	rand.Read(plaintext)

	// Encrypt directly
	encrypted, _ := enc.Encrypt(plaintext)

	// Decrypt using reader
	reader := enc.DecryptReader(bytes.NewReader(encrypted))
	decrypted, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reader error: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("decrypting reader produced incorrect output")
	}
}

func TestContentReaderRoundTrip(t *testing.T) {
	enc := newTestContentEncryptor(t)

	sizes := []int{0, 100, types.ChunkSize, types.ChunkSize*3 + 123}

	for _, size := range sizes {
		t.Run("", func(t *testing.T) {
			plaintext := make([]byte, size)
			if size > 0 {
				rand.Read(plaintext)
			}

			// Encrypt with reader
			encReader := enc.EncryptReader(bytes.NewReader(plaintext))
			encrypted, _ := io.ReadAll(encReader)

			// Decrypt with reader
			decReader := enc.DecryptReader(bytes.NewReader(encrypted))
			decrypted, _ := io.ReadAll(decReader)

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("reader round-trip failed for size %d", size)
			}
		})
	}
}

func TestNewContentEncryptorInvalidKey(t *testing.T) {
	_, err := NewContentEncryptor([]byte("short"))
	if err == nil {
		t.Error("expected error for short key")
	}
}

func BenchmarkContentEncrypt(b *testing.B) {
	key := make([]byte, 32)
	enc, _ := NewContentEncryptor(key)

	sizes := []int{1024, 64 * 1024, 1024 * 1024}

	for _, size := range sizes {
		plaintext := make([]byte, size)

		b.Run("", func(b *testing.B) {
			b.SetBytes(int64(size))
			for i := 0; i < b.N; i++ {
				enc.Encrypt(plaintext)
			}
		})
	}
}

func BenchmarkContentDecrypt(b *testing.B) {
	key := make([]byte, 32)
	enc, _ := NewContentEncryptor(key)

	sizes := []int{1024, 64 * 1024, 1024 * 1024}

	for _, size := range sizes {
		plaintext := make([]byte, size)
		encrypted, _ := enc.Encrypt(plaintext)

		b.Run("", func(b *testing.B) {
			b.SetBytes(int64(size))
			for i := 0; i < b.N; i++ {
				enc.Decrypt(encrypted)
			}
		})
	}
}

func TestConfigurableChunkSize(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	// Test with different chunk sizes
	chunkSizes := []int{1024, 4096, 32768, 128 * 1024, 512 * 1024}

	for _, chunkSize := range chunkSizes {
		t.Run("", func(t *testing.T) {
			enc, err := NewContentEncryptorWithChunkSize(key, chunkSize)
			if err != nil {
				t.Fatalf("failed to create encryptor with chunk size %d: %v", chunkSize, err)
			}

			// Verify chunk size is set correctly
			if enc.ChunkSize() != chunkSize {
				t.Errorf("ChunkSize() = %d, want %d", enc.ChunkSize(), chunkSize)
			}

			// Test encryption/decryption with data spanning multiple chunks
			dataSize := chunkSize*3 + 500
			plaintext := make([]byte, dataSize)
			rand.Read(plaintext)

			encrypted, err := enc.Encrypt(plaintext)
			if err != nil {
				t.Fatalf("encrypt error: %v", err)
			}

			// Verify encrypted size matches expected
			expectedSize := enc.CalcEncryptedSize(int64(dataSize))
			if int64(len(encrypted)) != expectedSize {
				t.Errorf("encrypted size = %d, want %d", len(encrypted), expectedSize)
			}

			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("decrypt error: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Error("round-trip failed")
			}
		})
	}
}

func TestCrossChunkSizeDecryption(t *testing.T) {
	// Test that files encrypted with one chunk size can be decrypted
	// by an encryptor configured with a different chunk size
	// (because the chunk size is stored in the header)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	// Encrypt with 1KB chunks
	enc1KB, _ := NewContentEncryptorWithChunkSize(key, 1024)
	plaintext := make([]byte, 5000) // Spans 5 chunks at 1KB
	rand.Read(plaintext)

	encrypted, _ := enc1KB.Encrypt(plaintext)

	// Decrypt with default 64KB chunk encryptor
	enc64KB, _ := NewContentEncryptor(key)
	decrypted, err := enc64KB.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("cross-chunk-size decryption failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("cross-chunk-size round-trip failed")
	}
}

func TestConfigurableChunkSizeStreamingRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	chunkSize := 8192 // 8KB chunks
	enc, _ := NewContentEncryptorWithChunkSize(key, chunkSize)

	// Test with data spanning multiple chunks
	plaintext := make([]byte, chunkSize*3+500)
	rand.Read(plaintext)

	// Encrypt via streaming
	encReader := enc.EncryptReader(bytes.NewReader(plaintext))
	encrypted, _ := io.ReadAll(encReader)

	// Decrypt via streaming
	decReader := enc.DecryptReader(bytes.NewReader(encrypted))
	decrypted, _ := io.ReadAll(decReader)

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("streaming round-trip with custom chunk size failed")
	}
}

// TestMultipartUploadDecryption simulates aligned multipart uploads where all
// chunks except the last are full-sized. The proxy layer ensures this alignment.
func TestMultipartUploadDecryption(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	chunkSize := 1024 // Small chunk size for easier testing
	enc, err := NewContentEncryptorWithChunkSize(key, chunkSize)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	// Simulate 3 parts with aligned chunk boundaries (except the last part)
	// This is what the proxy layer produces with chunk alignment buffering
	part1Size := chunkSize * 2       // 2 full chunks (aligned)
	part2Size := chunkSize * 3       // 3 full chunks (aligned)
	part3Size := chunkSize*2 + 100   // 2 full chunks + final partial chunk

	// Create plaintext for each part
	part1Plain := make([]byte, part1Size)
	part2Plain := make([]byte, part2Size)
	part3Plain := make([]byte, part3Size)
	rand.Read(part1Plain)
	rand.Read(part2Plain)
	rand.Read(part3Plain)

	// Encrypt part 1 with header
	encReader1 := enc.EncryptReader(bytes.NewReader(part1Plain))
	part1Enc, _ := io.ReadAll(encReader1)

	// Encrypt parts 2 and 3 without header (like multipart parts 2+)
	encReader2 := enc.EncryptReaderNoHeader(bytes.NewReader(part2Plain))
	part2Enc, _ := io.ReadAll(encReader2)

	encReader3 := enc.EncryptReaderNoHeader(bytes.NewReader(part3Plain))
	part3Enc, _ := io.ReadAll(encReader3)

	// Concatenate all parts (simulating S3 multipart completion)
	concatenated := make([]byte, 0, len(part1Enc)+len(part2Enc)+len(part3Enc))
	concatenated = append(concatenated, part1Enc...)
	concatenated = append(concatenated, part2Enc...)
	concatenated = append(concatenated, part3Enc...)

	// Expected plaintext is all parts concatenated
	expectedPlain := make([]byte, 0, part1Size+part2Size+part3Size)
	expectedPlain = append(expectedPlain, part1Plain...)
	expectedPlain = append(expectedPlain, part2Plain...)
	expectedPlain = append(expectedPlain, part3Plain...)

	// Decrypt the concatenated result
	decReader := enc.DecryptReader(bytes.NewReader(concatenated))
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decryption failed: %v", err)
	}

	if !bytes.Equal(decrypted, expectedPlain) {
		t.Errorf("multipart decryption failed: got %d bytes, want %d bytes", len(decrypted), len(expectedPlain))
		// Find first difference
		for i := 0; i < len(decrypted) && i < len(expectedPlain); i++ {
			if decrypted[i] != expectedPlain[i] {
				t.Errorf("first difference at byte %d: got %02x, want %02x", i, decrypted[i], expectedPlain[i])
				break
			}
		}
	}
}

// TestMultipartUploadSmallReads tests aligned multipart decryption with small read buffers
// to ensure the buffering logic handles partial reads correctly.
func TestMultipartUploadSmallReads(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	chunkSize := 512
	enc, _ := NewContentEncryptorWithChunkSize(key, chunkSize)

	// Two parts with aligned chunks (except last part)
	part1Size := chunkSize * 2      // 2 full chunks (aligned)
	part2Size := chunkSize + 200    // 1 full chunk + final partial

	part1Plain := make([]byte, part1Size)
	part2Plain := make([]byte, part2Size)
	rand.Read(part1Plain)
	rand.Read(part2Plain)

	encReader1 := enc.EncryptReader(bytes.NewReader(part1Plain))
	part1Enc, _ := io.ReadAll(encReader1)

	encReader2 := enc.EncryptReaderNoHeader(bytes.NewReader(part2Plain))
	part2Enc, _ := io.ReadAll(encReader2)

	concatenated := append(part1Enc, part2Enc...)
	expectedPlain := append(part1Plain, part2Plain...)

	// Decrypt with very small read buffer (simulating slow network reads)
	decReader := enc.DecryptReader(bytes.NewReader(concatenated))
	var decrypted []byte
	buf := make([]byte, 37) // Odd size to stress the buffering
	for {
		n, err := decReader.Read(buf)
		if n > 0 {
			decrypted = append(decrypted, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read error: %v", err)
		}
	}

	if !bytes.Equal(decrypted, expectedPlain) {
		t.Errorf("small-read multipart decryption failed: got %d bytes, want %d bytes", len(decrypted), len(expectedPlain))
	}
}
