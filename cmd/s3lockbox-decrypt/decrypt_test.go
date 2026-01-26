package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"s3lockbox/internal/crypto"
)

// createTestKeyset generates a test keyset and returns the path and KeyManager
func createTestKeyset(t *testing.T, tmpDir string) (*crypto.KeyManager, string) {
	t.Helper()
	keysetPath := filepath.Join(tmpDir, "keyset.json")

	if err := crypto.GenerateKeyset(keysetPath); err != nil {
		t.Fatalf("failed to generate keyset: %v", err)
	}

	km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{
		KeysetPath: keysetPath,
	})
	if err != nil {
		t.Fatalf("failed to create key manager: %v", err)
	}

	return km, keysetPath
}

// encryptTestData encrypts data and writes to a file
func encryptTestData(t *testing.T, contentCrypto *crypto.TinkContentEncryptor, plaintext []byte, path string) {
	t.Helper()
	encFile, err := os.Create(path)
	if err != nil {
		t.Fatalf("failed to create encrypted file: %v", err)
	}
	defer encFile.Close()

	encWriter, err := contentCrypto.NewEncryptingWriter(encFile, nil)
	if err != nil {
		t.Fatalf("failed to create encrypt writer: %v", err)
	}
	if _, err := encWriter.Write(plaintext); err != nil {
		t.Fatalf("failed to write encrypted data: %v", err)
	}
	if err := encWriter.Close(); err != nil {
		t.Fatalf("failed to close encrypt writer: %v", err)
	}
}

func TestDecryptFile(t *testing.T) {
	tmpDir := t.TempDir()
	km, _ := createTestKeyset(t, tmpDir)

	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Test data
	plaintext := []byte("Hello, this is test data for decryption!")
	encryptedPath := filepath.Join(tmpDir, "encrypted.bin")
	decryptedPath := filepath.Join(tmpDir, "decrypted.txt")

	// Encrypt test data
	encryptTestData(t, contentCrypto, plaintext, encryptedPath)

	// Decrypt using decryptFile function
	if err := decryptFile(contentCrypto, encryptedPath, decryptedPath); err != nil {
		t.Fatalf("decryptFile failed: %v", err)
	}

	// Verify decrypted content
	decrypted, err := os.ReadFile(decryptedPath)
	if err != nil {
		t.Fatalf("failed to read decrypted file: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("decrypted content mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptFileStdout(t *testing.T) {
	tmpDir := t.TempDir()
	km, _ := createTestKeyset(t, tmpDir)

	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Test data
	plaintext := []byte("Test data for stdout output")
	encryptedPath := filepath.Join(tmpDir, "encrypted.bin")

	// Encrypt test data
	encryptTestData(t, contentCrypto, plaintext, encryptedPath)

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	// Decrypt to stdout (using "-" as output)
	err := decryptFile(contentCrypto, encryptedPath, "-")

	// Restore stdout and read output
	w.Close()
	os.Stdout = oldStdout

	if err != nil {
		t.Fatalf("decryptFile to stdout failed: %v", err)
	}

	var buf bytes.Buffer
	buf.ReadFrom(r)
	r.Close()

	if !bytes.Equal(plaintext, buf.Bytes()) {
		t.Errorf("stdout content mismatch: got %q, want %q", buf.Bytes(), plaintext)
	}
}

func TestDecryptRecursive(t *testing.T) {
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "encrypted")
	dstDir := filepath.Join(tmpDir, "decrypted")

	if err := os.MkdirAll(filepath.Join(srcDir, "subdir"), 0755); err != nil {
		t.Fatalf("failed to create source dir: %v", err)
	}

	km, _ := createTestKeyset(t, tmpDir)
	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Test files
	files := map[string][]byte{
		"file1.txt.enc":        []byte("Content of file 1"),
		"subdir/file2.txt.enc": []byte("Content of file 2 in subdir"),
	}

	// Encrypt all files
	for name, content := range files {
		encPath := filepath.Join(srcDir, name)
		if err := os.MkdirAll(filepath.Dir(encPath), 0755); err != nil {
			t.Fatalf("failed to create dir for %s: %v", name, err)
		}
		encryptTestData(t, contentCrypto, content, encPath)
	}

	// Decrypt recursively
	if err := decryptRecursive(contentCrypto, srcDir, dstDir); err != nil {
		t.Fatalf("decryptRecursive failed: %v", err)
	}

	// Verify all files (note: .enc extension is removed)
	expectedFiles := map[string][]byte{
		"file1.txt":        []byte("Content of file 1"),
		"subdir/file2.txt": []byte("Content of file 2 in subdir"),
	}

	for name, expected := range expectedFiles {
		decPath := filepath.Join(dstDir, name)
		decrypted, err := os.ReadFile(decPath)
		if err != nil {
			t.Errorf("failed to read decrypted file %s: %v", name, err)
			continue
		}

		if !bytes.Equal(expected, decrypted) {
			t.Errorf("content mismatch for %s: got %q, want %q", name, decrypted, expected)
		}
	}
}

func TestDecryptLargeFile(t *testing.T) {
	tmpDir := t.TempDir()
	km, _ := createTestKeyset(t, tmpDir)

	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Create large test data (multiple segments - segment size is 4080 bytes)
	plaintext := make([]byte, 50000) // ~12 segments
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	encryptedPath := filepath.Join(tmpDir, "large.enc")
	decryptedPath := filepath.Join(tmpDir, "large.dec")

	// Encrypt
	encryptTestData(t, contentCrypto, plaintext, encryptedPath)

	// Decrypt
	if err := decryptFile(contentCrypto, encryptedPath, decryptedPath); err != nil {
		t.Fatalf("decryptFile failed: %v", err)
	}

	// Verify
	decrypted, err := os.ReadFile(decryptedPath)
	if err != nil {
		t.Fatalf("failed to read decrypted file: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("large file content mismatch: got %d bytes, want %d bytes", len(decrypted), len(plaintext))
	}
}

func TestDecryptEmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	km, _ := createTestKeyset(t, tmpDir)

	contentCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	// Test empty data
	plaintext := []byte{}
	encryptedPath := filepath.Join(tmpDir, "empty.enc")
	decryptedPath := filepath.Join(tmpDir, "empty.dec")

	// Encrypt
	encryptTestData(t, contentCrypto, plaintext, encryptedPath)

	// Decrypt
	if err := decryptFile(contentCrypto, encryptedPath, decryptedPath); err != nil {
		t.Fatalf("decryptFile failed: %v", err)
	}

	// Verify
	decrypted, err := os.ReadFile(decryptedPath)
	if err != nil {
		t.Fatalf("failed to read decrypted file: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("empty file content mismatch: got %d bytes, want %d bytes", len(decrypted), len(plaintext))
	}
}
