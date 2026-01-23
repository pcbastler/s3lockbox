package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

	"s3lockbox/internal/types"
)

// Test key for benchmarks (deterministic)
var benchKey = func() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}()

// Create a Tink encryptor for benchmarks
func newBenchTinkEncryptor(b *testing.B) *TinkContentEncryptor {
	b.Helper()
	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		b.Fatalf("keyset.NewHandle failed: %v", err)
	}
	saead, err := streamingaead.New(handle)
	if err != nil {
		b.Fatalf("streamingaead.New failed: %v", err)
	}
	return NewTinkContentEncryptor(saead, benchKey, types.TinkSegmentSize)
}

// ============== Content Encryption Benchmarks ==============

func BenchmarkTinkEncrypt1KB(b *testing.B) {
	benchmarkTinkEncrypt(b, 1024)
}

func BenchmarkTinkEncrypt64KB(b *testing.B) {
	benchmarkTinkEncrypt(b, 64*1024)
}

func BenchmarkTinkEncrypt1MB(b *testing.B) {
	benchmarkTinkEncrypt(b, 1024*1024)
}

func BenchmarkTinkEncrypt10MB(b *testing.B) {
	benchmarkTinkEncrypt(b, 10*1024*1024)
}

func BenchmarkTinkEncrypt100MB(b *testing.B) {
	benchmarkTinkEncrypt(b, 100*1024*1024)
}

func benchmarkTinkEncrypt(b *testing.B, size int) {
	enc := newBenchTinkEncryptor(b)

	data := make([]byte, size)
	rand.Read(data)

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Encrypt(data, nil)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTinkDecrypt1KB(b *testing.B) {
	benchmarkTinkDecrypt(b, 1024)
}

func BenchmarkTinkDecrypt64KB(b *testing.B) {
	benchmarkTinkDecrypt(b, 64*1024)
}

func BenchmarkTinkDecrypt1MB(b *testing.B) {
	benchmarkTinkDecrypt(b, 1024*1024)
}

func BenchmarkTinkDecrypt10MB(b *testing.B) {
	benchmarkTinkDecrypt(b, 10*1024*1024)
}

func benchmarkTinkDecrypt(b *testing.B, size int) {
	enc := newBenchTinkEncryptor(b)

	data := make([]byte, size)
	rand.Read(data)

	encrypted, err := enc.Encrypt(data, nil)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Decrypt(encrypted, nil)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ============== Streaming Encryption Benchmarks ==============

func BenchmarkTinkEncryptStream1MB(b *testing.B) {
	benchmarkTinkEncryptStream(b, 1024*1024)
}

func BenchmarkTinkEncryptStream10MB(b *testing.B) {
	benchmarkTinkEncryptStream(b, 10*1024*1024)
}

func benchmarkTinkEncryptStream(b *testing.B, size int) {
	enc := newBenchTinkEncryptor(b)

	data := make([]byte, size)
	rand.Read(data)

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		reader := enc.EncryptReader(bytes.NewReader(data), nil)
		_, err := io.Copy(io.Discard, reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTinkDecryptStream1MB(b *testing.B) {
	benchmarkTinkDecryptStream(b, 1024*1024)
}

func BenchmarkTinkDecryptStream10MB(b *testing.B) {
	benchmarkTinkDecryptStream(b, 10*1024*1024)
}

func benchmarkTinkDecryptStream(b *testing.B, size int) {
	enc := newBenchTinkEncryptor(b)

	data := make([]byte, size)
	rand.Read(data)

	encrypted, err := enc.Encrypt(data, nil)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		reader, err := enc.DecryptReader(bytes.NewReader(encrypted), nil)
		if err != nil {
			b.Fatal(err)
		}
		_, err = io.Copy(io.Discard, reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ============== Path Encryption Benchmarks ==============

func BenchmarkPathEncryptShort(b *testing.B) {
	benchmarkPathEncrypt(b, "file.txt")
}

func BenchmarkPathEncryptMedium(b *testing.B) {
	benchmarkPathEncrypt(b, "folder/subfolder/file.txt")
}

func BenchmarkPathEncryptDeep(b *testing.B) {
	benchmarkPathEncrypt(b, "a/b/c/d/e/f/g/h/i/j/file.txt")
}

func BenchmarkPathEncryptLong(b *testing.B) {
	// Long path with 10 segments of 50 chars each
	path := ""
	for i := 0; i < 10; i++ {
		if i > 0 {
			path += "/"
		}
		for j := 0; j < 50; j++ {
			path += "a"
		}
	}
	benchmarkPathEncrypt(b, path)
}

func benchmarkPathEncrypt(b *testing.B, path string) {
	enc, err := NewPathEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Encrypt(path)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPathDecryptShort(b *testing.B) {
	benchmarkPathDecrypt(b, "file.txt")
}

func BenchmarkPathDecryptMedium(b *testing.B) {
	benchmarkPathDecrypt(b, "folder/subfolder/file.txt")
}

func BenchmarkPathDecryptDeep(b *testing.B) {
	benchmarkPathDecrypt(b, "a/b/c/d/e/f/g/h/i/j/file.txt")
}

func benchmarkPathDecrypt(b *testing.B, path string) {
	enc, err := NewPathEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	encrypted, err := enc.Encrypt(path)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Decrypt(encrypted)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ============== Metadata Encryption Benchmarks ==============

func BenchmarkMetadataEncryptSmall(b *testing.B) {
	benchmarkMetadataEncrypt(b, map[string]string{
		"ct": "text/plain",
	})
}

func BenchmarkMetadataEncryptMedium(b *testing.B) {
	benchmarkMetadataEncrypt(b, map[string]string{
		"ct": "application/json",
		"sz": "1234567890",
		"k1": "value1",
		"k2": "value2",
	})
}

func BenchmarkMetadataEncryptLarge(b *testing.B) {
	meta := make(map[string]string)
	for i := 0; i < 20; i++ {
		key := string(rune('a' + i))
		meta[key] = "some-reasonably-long-value-for-testing"
	}
	benchmarkMetadataEncrypt(b, meta)
}

func benchmarkMetadataEncrypt(b *testing.B, metadata map[string]string) {
	enc, err := NewMetadataEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Encrypt(metadata)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMetadataDecryptSmall(b *testing.B) {
	benchmarkMetadataDecrypt(b, map[string]string{
		"ct": "text/plain",
	})
}

func benchmarkMetadataDecrypt(b *testing.B, metadata map[string]string) {
	enc, err := NewMetadataEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	encrypted, err := enc.Encrypt(metadata)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Decrypt(encrypted)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ============== Size Calculation Benchmarks ==============

func BenchmarkTinkCalcEncryptedSize(b *testing.B) {
	enc := newBenchTinkEncryptor(b)

	sizes := []int64{1024, 64 * 1024, 1024 * 1024, 100 * 1024 * 1024}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		for _, size := range sizes {
			enc.CalcEncryptedSize(size)
		}
	}
}

func BenchmarkTinkCalcPlaintextSize(b *testing.B) {
	enc := newBenchTinkEncryptor(b)

	// Pre-calculate some encrypted sizes
	encSizes := make([]int64, 4)
	plainSizes := []int64{1024, 64 * 1024, 1024 * 1024, 100 * 1024 * 1024}
	for i, ps := range plainSizes {
		encSizes[i] = enc.CalcEncryptedSize(ps)
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		for _, size := range encSizes {
			enc.CalcPlaintextSize(size)
		}
	}
}

// ============== Range Calculation Benchmarks ==============

func BenchmarkTinkRangeCalculation(b *testing.B) {
	enc := newBenchTinkEncryptor(b)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		// Simulate various range requests
		enc.CalculateRangeInfo(0, 1023, 1024*1024)
		enc.CalculateRangeInfo(0, 65535, 1024*1024)
		enc.CalculateRangeInfo(1000, 100000, 1024*1024)
		enc.CalculateRangeInfo(1000000, 2000000, 10*1024*1024)
	}
}
