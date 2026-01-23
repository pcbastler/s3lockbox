package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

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

// ============== Content Encryption Benchmarks ==============

func BenchmarkContentEncrypt1KB(b *testing.B) {
	benchmarkContentEncrypt(b, 1024)
}

func BenchmarkContentEncrypt64KB(b *testing.B) {
	benchmarkContentEncrypt(b, 64*1024)
}

func BenchmarkContentEncrypt1MB(b *testing.B) {
	benchmarkContentEncrypt(b, 1024*1024)
}

func BenchmarkContentEncrypt10MB(b *testing.B) {
	benchmarkContentEncrypt(b, 10*1024*1024)
}

func BenchmarkContentEncrypt100MB(b *testing.B) {
	benchmarkContentEncrypt(b, 100*1024*1024)
}

func benchmarkContentEncrypt(b *testing.B, size int) {
	enc, err := NewContentEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, size)
	rand.Read(data)

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Encrypt(data)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContentDecrypt1KB(b *testing.B) {
	benchmarkContentDecrypt(b, 1024)
}

func BenchmarkContentDecrypt64KB(b *testing.B) {
	benchmarkContentDecrypt(b, 64*1024)
}

func BenchmarkContentDecrypt1MB(b *testing.B) {
	benchmarkContentDecrypt(b, 1024*1024)
}

func BenchmarkContentDecrypt10MB(b *testing.B) {
	benchmarkContentDecrypt(b, 10*1024*1024)
}

func benchmarkContentDecrypt(b *testing.B, size int) {
	enc, err := NewContentEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, size)
	rand.Read(data)

	encrypted, err := enc.Encrypt(data)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := enc.Decrypt(encrypted)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ============== Streaming Encryption Benchmarks ==============

func BenchmarkContentEncryptStream1MB(b *testing.B) {
	benchmarkContentEncryptStream(b, 1024*1024)
}

func BenchmarkContentEncryptStream10MB(b *testing.B) {
	benchmarkContentEncryptStream(b, 10*1024*1024)
}

func benchmarkContentEncryptStream(b *testing.B, size int) {
	enc, err := NewContentEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, size)
	rand.Read(data)

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		reader := enc.EncryptReader(bytes.NewReader(data))
		_, err := io.Copy(io.Discard, reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContentDecryptStream1MB(b *testing.B) {
	benchmarkContentDecryptStream(b, 1024*1024)
}

func BenchmarkContentDecryptStream10MB(b *testing.B) {
	benchmarkContentDecryptStream(b, 10*1024*1024)
}

func benchmarkContentDecryptStream(b *testing.B, size int) {
	enc, err := NewContentEncryptor(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, size)
	rand.Read(data)

	encrypted, err := enc.Encrypt(data)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(size))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		reader := enc.DecryptReader(bytes.NewReader(encrypted))
		_, err := io.Copy(io.Discard, reader)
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

func BenchmarkCalcEncryptedSize(b *testing.B) {
	enc, _ := NewContentEncryptor(benchKey)

	sizes := []int64{1024, 64 * 1024, 1024 * 1024, 100 * 1024 * 1024}

	for i := 0; i < b.N; i++ {
		for _, size := range sizes {
			enc.CalcEncryptedSize(size)
		}
	}
}

func BenchmarkCalcPlaintextSize(b *testing.B) {
	enc, _ := NewContentEncryptor(benchKey)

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

func BenchmarkRangeCalculation(b *testing.B) {
	rc := NewRangeCalculator(types.ChunkSize)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		// Simulate various range requests
		rc.CalculateChunks(0, 1023)
		rc.CalculateChunks(0, 65535)
		rc.CalculateChunks(1000, 100000)
		rc.CalculateChunks(1000000, 2000000)
	}
}
