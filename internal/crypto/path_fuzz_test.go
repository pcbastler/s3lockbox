//go:build go1.18

package crypto

import "testing"

// FuzzPathDecrypt tests path decryption with arbitrary input.
// It should never panic, even with malformed input.
func FuzzPathDecrypt(f *testing.F) {
	// Seed corpus with edge cases
	f.Add("")
	f.Add("a")
	f.Add("foo/bar/baz")
	f.Add("///")
	f.Add("/")
	f.Add("a/b/c/d/e/f/g/h/i/j")
	f.Add(string(make([]byte, 100)))
	f.Add("!@#$%^&*()")
	f.Add("abc123XYZ")

	// Add a valid encrypted path
	key := make([]byte, 32)
	enc, err := NewPathEncryptor(key)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := enc.Encrypt("test/path/file.txt")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)

	// Add encrypted single segment
	single, err := enc.Encrypt("filename.txt")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(single)

	f.Fuzz(func(t *testing.T, data string) {
		key := make([]byte, 32)
		enc, err := NewPathEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		// Should not panic
		_, _ = enc.Decrypt(data)
	})
}

// FuzzBase62Decode tests Base62 decoding with arbitrary input.
// It should never panic, even with invalid characters.
func FuzzBase62Decode(f *testing.F) {
	f.Add("")
	f.Add("abc123")
	f.Add("ABC")
	f.Add("xyz")
	f.Add("0000")
	f.Add("!@#$%")
	f.Add(string(make([]byte, 100)))
	f.Add("00abc00")
	f.Add("\x00\x01\x02")
	f.Add("ZZZZZZZZZZ")

	f.Fuzz(func(t *testing.T, data string) {
		// Should not panic
		_, _ = Base62Decode(data)
	})
}

// FuzzBase62RoundTrip tests that encoding then decoding returns the original data.
func FuzzBase62RoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{1, 2, 3, 4, 5})
	f.Add([]byte{255, 255, 255})
	f.Add(make([]byte, 100))

	f.Fuzz(func(t *testing.T, data []byte) {
		encoded := Base62Encode(data)
		decoded, err := Base62Decode(encoded)
		if err != nil {
			t.Fatalf("failed to decode valid base62: %v", err)
		}

		// Empty input produces empty output
		if len(data) == 0 && len(decoded) == 0 {
			return
		}

		if !bytesEqual(data, decoded) {
			t.Errorf("round-trip failed: got %v, want %v", decoded, data)
		}
	})
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
