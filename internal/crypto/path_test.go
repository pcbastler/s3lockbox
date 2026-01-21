package crypto

import (
	"strings"
	"testing"
)

func newTestPathEncryptor(t *testing.T) PathEncryptor {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}
	return enc
}

func TestPathEncryptionRoundTrip(t *testing.T) {
	enc := newTestPathEncryptor(t)

	// S3 keys should not have leading slashes - they get stripped
	tests := []struct {
		input    string
		expected string
	}{
		{"", ""},
		{"test.txt", "test.txt"},
		{"backup/2024/januar/gehalt.pdf", "backup/2024/januar/gehalt.pdf"},
		{"a/b/c/d/e/f/g.txt", "a/b/c/d/e/f/g.txt"},
		{"simple", "simple"},
		{"with spaces/file name.txt", "with spaces/file name.txt"},
		// Leading slashes get stripped (splitPath removes empty segments)
		{"/", ""},
		{"/test.txt", "test.txt"},
		{"/backup/2024/file.pdf", "backup/2024/file.pdf"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			encrypted, err := enc.Encrypt(tt.input)
			if err != nil {
				t.Fatalf("encrypt error: %v", err)
			}

			// Encrypted output should never have leading slash
			if encrypted != "" && strings.HasPrefix(encrypted, "/") {
				t.Errorf("encrypted has leading slash: %q", encrypted)
			}

			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("decrypt error: %v", err)
			}

			if decrypted != tt.expected {
				t.Errorf("round-trip failed:\n  input:     %q\n  encrypted: %q\n  decrypted: %q\n  expected:  %q",
					tt.input, encrypted, decrypted, tt.expected)
			}
		})
	}
}

func TestPathEncryptionDeterministic(t *testing.T) {
	enc := newTestPathEncryptor(t)

	path := "backup/2024/file.txt"

	enc1, _ := enc.Encrypt(path)
	enc2, _ := enc.Encrypt(path)

	if enc1 != enc2 {
		t.Errorf("encryption should be deterministic: %q != %q", enc1, enc2)
	}
}

func TestPathEncryptionContextIsolation(t *testing.T) {
	enc := newTestPathEncryptor(t)

	// Same segment at different depths should produce different ciphertext
	path1 := "a/2024"
	path2 := "b/2024"

	enc1, err := enc.Encrypt(path1)
	if err != nil {
		t.Fatalf("encrypt path1: %v", err)
	}

	enc2, err := enc.Encrypt(path2)
	if err != nil {
		t.Fatalf("encrypt path2: %v", err)
	}

	// Extract the "2024" segments (second segment in each path)
	seg1 := strings.Split(enc1, "/")[1]
	seg2 := strings.Split(enc2, "/")[1]

	if seg1 == seg2 {
		t.Errorf("same segment should encrypt differently under different parents: both are %q", seg1)
	}
}

func TestPathEncryptionSameDepthDifferentParent(t *testing.T) {
	enc := newTestPathEncryptor(t)

	// "file.txt" at same depth but different parents
	path1 := "dir1/file.txt"
	path2 := "dir2/file.txt"

	enc1, _ := enc.Encrypt(path1)
	enc2, _ := enc.Encrypt(path2)

	// The "file.txt" parts should be different
	parts1 := strings.Split(enc1, "/")
	parts2 := strings.Split(enc2, "/")

	if parts1[1] == parts2[1] {
		t.Error("file.txt should encrypt differently under different parents")
	}
}

func TestPathEncryptionBase62Output(t *testing.T) {
	enc := newTestPathEncryptor(t)

	path := "test/path/file.txt"
	encrypted, err := enc.Encrypt(path)
	if err != nil {
		t.Fatalf("encrypt error: %v", err)
	}

	// Check that output contains only valid Base62 characters and slashes
	for _, c := range encrypted {
		if c == '/' {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			t.Errorf("encrypted path contains invalid character: %q in %q", c, encrypted)
		}
	}
}

func TestPathEncryptPrefix(t *testing.T) {
	enc := newTestPathEncryptor(t)

	tests := []struct {
		prefix              string
		expectTrailingSlash bool
	}{
		{"backup/", true},
		{"backup", false},
		{"folder/sub/", true},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			encrypted, err := enc.EncryptPrefix(tt.prefix)
			if err != nil {
				t.Fatalf("encrypt prefix error: %v", err)
			}

			// Should never have leading slash
			if encrypted != "" && strings.HasPrefix(encrypted, "/") {
				t.Errorf("encrypted prefix has leading slash: %q", encrypted)
			}

			hasTrailing := strings.HasSuffix(encrypted, "/")
			if tt.expectTrailingSlash && !hasTrailing {
				t.Errorf("expected trailing slash in %q", encrypted)
			}
			if !tt.expectTrailingSlash && tt.prefix != "" && hasTrailing {
				t.Errorf("unexpected trailing slash in %q", encrypted)
			}
		})
	}
}

func TestPathEncryptionUnicode(t *testing.T) {
	enc := newTestPathEncryptor(t)

	paths := []string{
		"Bäckerei/Brötchen.pdf",
		"日本語/ファイル.txt",
		"emoji/📁/file.txt",
		"Ümläuts/Öffnen.doc",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			encrypted, err := enc.Encrypt(path)
			if err != nil {
				t.Fatalf("encrypt error: %v", err)
			}

			decrypted, err := enc.Decrypt(encrypted)
			if err != nil {
				t.Fatalf("decrypt error: %v", err)
			}

			if decrypted != path {
				t.Errorf("unicode round-trip failed: got %q, want %q", decrypted, path)
			}
		})
	}
}

func TestNewPathEncryptorInvalidKey(t *testing.T) {
	_, err := NewPathEncryptor([]byte("too short"))
	if err == nil {
		t.Error("expected error for short key")
	}

	_, err = NewPathEncryptor(make([]byte, 64))
	if err == nil {
		t.Error("expected error for long key")
	}
}

func TestSplitPath(t *testing.T) {
	tests := []struct {
		path     string
		expected []string
	}{
		{"", []string{}},
		{"/", []string{}},
		{"/a", []string{"a"}},
		{"/a/b/c", []string{"a", "b", "c"}},
		{"a/b/c", []string{"a", "b", "c"}},
		{"/a//b", []string{"a", "b"}},
		{"///", []string{}},
	}

	for _, tt := range tests {
		result := splitPath(tt.path)
		if len(result) != len(tt.expected) {
			t.Errorf("splitPath(%q) = %v, want %v", tt.path, result, tt.expected)
			continue
		}
		for i := range result {
			if result[i] != tt.expected[i] {
				t.Errorf("splitPath(%q)[%d] = %q, want %q", tt.path, i, result[i], tt.expected[i])
			}
		}
	}
}

func BenchmarkPathEncrypt(b *testing.B) {
	key := make([]byte, 32)
	enc, _ := NewPathEncryptor(key)
	path := "backup/2024/01/document.pdf"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enc.Encrypt(path)
	}
}

func BenchmarkPathDecrypt(b *testing.B) {
	key := make([]byte, 32)
	enc, _ := NewPathEncryptor(key)
	path := "backup/2024/01/document.pdf"
	encrypted, _ := enc.Encrypt(path)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enc.Decrypt(encrypted)
	}
}
