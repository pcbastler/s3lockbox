//go:build go1.18

package crypto

import "testing"

// FuzzMetadataDecrypt tests metadata decryption with arbitrary base64 input.
// It should never panic, even with malformed input.
func FuzzMetadataDecrypt(f *testing.F) {
	// Seed corpus with edge cases
	f.Add("")
	f.Add("invalid-base64!!!")
	f.Add("YWJjMTIz")                   // valid base64 "abc123" but not encrypted
	f.Add("AAAAAAAAAAAAAAAAAAAAAA==")   // short ciphertext (all zeros)
	f.Add("////")                       // base64 special chars
	f.Add("===")                        // invalid padding
	f.Add(string(make([]byte, 100)))    // random bytes (not valid base64)
	f.Add("dGVzdA==")                   // valid base64 "test"
	f.Add("eyJrZXkiOiJ2YWx1ZSJ9")       // valid base64 JSON but not encrypted

	// Add valid encrypted metadata
	key := make([]byte, 32)
	enc, err := NewMetadataEncryptor(key)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := enc.Encrypt(map[string]string{"key": "value"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)

	// Add encrypted empty-ish metadata
	minimal, err := enc.Encrypt(map[string]string{"a": "b"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(minimal)

	f.Fuzz(func(t *testing.T, data string) {
		key := make([]byte, 32)
		enc, err := NewMetadataEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		// Should not panic
		_, _ = enc.Decrypt(data)
	})
}

// FuzzMetadataRoundTrip tests that encrypting then decrypting returns the original metadata.
func FuzzMetadataRoundTrip(f *testing.F) {
	f.Add("key", "value")
	f.Add("", "")
	f.Add("ct", "application/json")
	f.Add("sz", "12345")
	f.Add("unicode", "\u4e2d\u6587")
	f.Add("special", "!@#$%^&*()")

	f.Fuzz(func(t *testing.T, k, v string) {
		// Skip empty keys (not valid for metadata)
		if k == "" {
			return
		}

		key := make([]byte, 32)
		enc, err := NewMetadataEncryptor(key)
		if err != nil {
			t.Fatal(err)
		}

		original := map[string]string{k: v}
		encrypted, err := enc.Encrypt(original)
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		decrypted, err := enc.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}

		if decrypted[k] != v {
			t.Errorf("round-trip failed: got %q, want %q", decrypted[k], v)
		}
	})
}
