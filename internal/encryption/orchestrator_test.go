package encryption

import (
	"bytes"
	"io"
	"testing"

	"s3lockbox/internal/crypto"
)

func TestOrchestrator_PathEncryption(t *testing.T) {
	orch := newTestOrchestrator(t)

	path := "folder/subfolder/file.txt"

	encrypted, err := orch.EncryptPath(path)
	if err != nil {
		t.Fatalf("EncryptPath failed: %v", err)
	}

	if encrypted == path {
		t.Error("encrypted path should differ from plaintext")
	}

	decrypted, err := orch.DecryptPath(encrypted)
	if err != nil {
		t.Fatalf("DecryptPath failed: %v", err)
	}

	if decrypted != path {
		t.Errorf("DecryptPath = %q, want %q", decrypted, path)
	}
}

func TestOrchestrator_PrefixEncryption(t *testing.T) {
	orch := newTestOrchestrator(t)

	prefix := "folder/"

	encrypted, err := orch.EncryptPrefix(prefix)
	if err != nil {
		t.Fatalf("EncryptPrefix failed: %v", err)
	}

	if encrypted[len(encrypted)-1] != '/' {
		t.Error("encrypted prefix should preserve trailing slash")
	}
}

func TestOrchestrator_ContentEncryption(t *testing.T) {
	orch := newTestOrchestrator(t)

	plaintext := []byte("Hello, World! This is a test message for encryption.")

	// Encrypt
	encReader := orch.EncryptReader(bytes.NewReader(plaintext))
	encrypted, err := io.ReadAll(encReader)
	if err != nil {
		t.Fatalf("EncryptReader failed: %v", err)
	}

	if len(encrypted) <= len(plaintext) {
		t.Error("encrypted content should be larger due to overhead")
	}

	// Decrypt
	decReader := orch.DecryptReader(bytes.NewReader(encrypted))
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted content mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestOrchestrator_MetadataEncryption(t *testing.T) {
	orch := newTestOrchestrator(t)

	metadata := map[string]string{
		"ct": "text/plain",
		"sz": "1234",
	}

	encrypted, err := orch.EncryptMetadata(metadata)
	if err != nil {
		t.Fatalf("EncryptMetadata failed: %v", err)
	}

	if encrypted == "" {
		t.Error("encrypted metadata should not be empty")
	}

	decrypted, err := orch.DecryptMetadata(encrypted)
	if err != nil {
		t.Fatalf("DecryptMetadata failed: %v", err)
	}

	if decrypted["ct"] != metadata["ct"] {
		t.Errorf("ct mismatch: got %q, want %q", decrypted["ct"], metadata["ct"])
	}
	if decrypted["sz"] != metadata["sz"] {
		t.Errorf("sz mismatch: got %q, want %q", decrypted["sz"], metadata["sz"])
	}
}

func TestOrchestrator_SizeCalculations(t *testing.T) {
	orch := newTestOrchestrator(t)

	plaintextSize := int64(1000)
	encryptedSize := orch.CalcEncryptedSize(plaintextSize)

	if encryptedSize <= plaintextSize {
		t.Error("encrypted size should be larger than plaintext")
	}

	calculatedPlaintext := orch.CalcPlaintextSize(encryptedSize)
	if calculatedPlaintext != plaintextSize {
		t.Errorf("CalcPlaintextSize = %d, want %d", calculatedPlaintext, plaintextSize)
	}
}

func TestOrchestrator_ChunkSize(t *testing.T) {
	orch := newTestOrchestrator(t)

	chunkSize := orch.ChunkSize()
	if chunkSize <= 0 {
		t.Errorf("ChunkSize should be positive, got %d", chunkSize)
	}
}

func TestOrchestrator_RangeCalculations(t *testing.T) {
	orch := newTestOrchestrator(t)

	cr := orch.CalculateChunks(0, 100)
	if cr.StartChunk != 0 {
		t.Errorf("StartChunk = %d, want 0", cr.StartChunk)
	}

	start, end := orch.EncryptedByteRange(cr)
	if start < 0 || end <= start {
		t.Errorf("invalid encrypted byte range: start=%d, end=%d", start, end)
	}
}

func newTestOrchestrator(t *testing.T) *Orchestrator {
	t.Helper()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("NewPathEncryptor failed: %v", err)
	}

	contentCrypto, err := crypto.NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("NewContentEncryptor failed: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("NewMetadataEncryptor failed: %v", err)
	}

	return NewOrchestrator(pathCrypto, contentCrypto, metaCrypto)
}
