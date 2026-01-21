package crypto

import (
	"testing"
)

func TestMetadataEncryptor(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	enc, err := NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("NewMetadataEncryptor failed: %v", err)
	}

	tests := []struct {
		name     string
		metadata map[string]string
	}{
		{
			name:     "single field - content type",
			metadata: map[string]string{"ct": "image/jpeg"},
		},
		{
			name: "multiple fields",
			metadata: map[string]string{
				"ct":           "application/pdf",
				"filename":    "report.pdf",
				"author":      "John Doe",
				"created":     "2024-01-15T10:30:00Z",
				"custom-field": "custom-value",
			},
		},
		{
			name: "unicode values",
			metadata: map[string]string{
				"ct":       "text/plain; charset=utf-8",
				"filename": "日本語ファイル.txt",
				"author":   "Müller, François",
			},
		},
		{
			name: "special characters",
			metadata: map[string]string{
				"ct":      "text/html",
				"title":   "Hello \"World\" & <Friends>",
				"escaped": "line1\nline2\ttab",
			},
		},
		{
			name:     "empty map",
			metadata: map[string]string{},
		},
		{
			name:     "nil map",
			metadata: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encrypted, err := enc.Encrypt(tt.metadata)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}

			// Empty/nil maps should return empty string
			if len(tt.metadata) == 0 {
				if encrypted != "" {
					t.Errorf("expected empty string for empty/nil map, got %q", encrypted)
				}
				return
			}

			// Should be base64 encoded
			if encrypted == "" {
				t.Error("encrypted should not be empty for non-empty metadata")
			}

			// Decrypt and verify
			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}

			// Verify all fields match
			if len(decrypted) != len(tt.metadata) {
				t.Errorf("field count mismatch: got %d, want %d", len(decrypted), len(tt.metadata))
			}

			for k, v := range tt.metadata {
				if decrypted[k] != v {
					t.Errorf("field %q: got %q, want %q", k, decrypted[k], v)
				}
			}
		})
	}
}

func TestMetadataEncryptorDifferentCiphertext(t *testing.T) {
	key := make([]byte, 32)
	enc, err := NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("NewMetadataEncryptor failed: %v", err)
	}

	metadata := map[string]string{"ct": "text/plain"}

	// Encrypt the same metadata twice
	enc1, _ := enc.Encrypt(metadata)
	enc2, _ := enc.Encrypt(metadata)

	// Due to random nonce, ciphertexts should be different
	if enc1 == enc2 {
		t.Error("encrypting same metadata should produce different ciphertext (random nonce)")
	}

	// But both should decrypt to the same value
	dec1, _ := enc.Decrypt(enc1)
	dec2, _ := enc.Decrypt(enc2)

	if dec1["ct"] != dec2["ct"] {
		t.Error("decrypted values should match")
	}
}

func TestMetadataEncryptorInvalidKey(t *testing.T) {
	// Too short
	_, err := NewMetadataEncryptor(make([]byte, 16))
	if err == nil {
		t.Error("should reject 16-byte key")
	}

	// Too long
	_, err = NewMetadataEncryptor(make([]byte, 64))
	if err == nil {
		t.Error("should reject 64-byte key")
	}
}

func TestMetadataEncryptorDecryptInvalid(t *testing.T) {
	key := make([]byte, 32)
	enc, _ := NewMetadataEncryptor(key)

	// Invalid base64
	_, err := enc.Decrypt("not-valid-base64!!!")
	if err == nil {
		t.Error("should fail on invalid base64")
	}

	// Too short ciphertext
	_, err = enc.Decrypt("YWJj") // "abc" in base64
	if err == nil {
		t.Error("should fail on too short ciphertext")
	}

	// Wrong key
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(i + 100)
	}
	otherEnc, _ := NewMetadataEncryptor(otherKey)

	encrypted, _ := enc.Encrypt(map[string]string{"ct": "test"})
	_, err = otherEnc.Decrypt(encrypted)
	if err == nil {
		t.Error("should fail decrypting with wrong key")
	}
}

func TestMetadataEncryptorDecryptEmpty(t *testing.T) {
	key := make([]byte, 32)
	enc, _ := NewMetadataEncryptor(key)

	// Empty string should return nil, nil
	result, err := enc.Decrypt("")
	if err != nil {
		t.Errorf("Decrypt empty string should not error: %v", err)
	}
	if result != nil {
		t.Errorf("Decrypt empty string should return nil, got %v", result)
	}
}
