//go:build go1.18

package crypto

import (
	"bytes"
	"io"
	"testing"
)

// FuzzContentDecrypt tests the Decrypt function with arbitrary input.
// It should never panic, even with malformed input.
func FuzzContentDecrypt(f *testing.F) {
	// Seed corpus with edge cases
	f.Add([]byte{})                                    // empty
	f.Add([]byte{0, 0, 0, 1})                          // header only (chunk size = 1)
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 0})              // header + truncated chunk
	f.Add([]byte{0, 0, 16, 0})                         // header with large chunk size
	f.Add(make([]byte, 100))                           // zeros
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})              // max uint32 chunk size
	f.Add([]byte{0, 0, 0, 0})                          // zero chunk size (invalid)
	f.Add([]byte{0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8})  // short ciphertext

	// Add a valid encrypted blob as seed
	key := make([]byte, 32)
	enc, err := NewContentEncryptor(key)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := enc.Encrypt([]byte("test data for fuzzing"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)

	// Add encrypted empty content
	empty, err := enc.Encrypt([]byte{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(empty)

	f.Fuzz(func(t *testing.T, data []byte) {
		key := make([]byte, 32)
		enc, err := NewContentEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		// Should not panic - errors are acceptable
		_, _ = enc.Decrypt(data)
	})
}

// FuzzContentDecryptReader tests the DecryptReader with arbitrary input.
func FuzzContentDecryptReader(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 1})
	f.Add(make([]byte, 100))
	f.Add([]byte{0, 0, 0, 64}) // valid header

	// Add valid encrypted content
	key := make([]byte, 32)
	enc, err := NewContentEncryptor(key)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := enc.Encrypt([]byte("test data"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)

	f.Fuzz(func(t *testing.T, data []byte) {
		key := make([]byte, 32)
		enc, err := NewContentEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		reader := enc.DecryptReader(bytes.NewReader(data))
		// Should not panic
		_, _ = io.ReadAll(reader)
	})
}

// FuzzContentRangeDecryptReader tests the DecryptRangeReader with arbitrary input.
func FuzzContentRangeDecryptReader(f *testing.F) {
	f.Add([]byte{}, 0, int64(100))
	f.Add([]byte{0, 0, 0, 1}, 10, int64(50))
	f.Add(make([]byte, 100), 0, int64(-1))
	f.Add([]byte{0, 0, 0, 64, 1, 2, 3, 4}, 0, int64(10))

	f.Fuzz(func(t *testing.T, data []byte, offset int, length int64) {
		key := make([]byte, 32)
		enc, err := NewContentEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		// Sanitize offset to avoid excessive memory allocation
		if offset < 0 {
			offset = 0
		}
		if offset > 1024*1024 {
			offset = 1024 * 1024
		}

		reader := enc.DecryptRangeReader(bytes.NewReader(data), offset, length)
		// Should not panic
		_, _ = io.ReadAll(reader)
	})
}
