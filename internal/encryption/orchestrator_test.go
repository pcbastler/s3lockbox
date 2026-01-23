package encryption

import (
	"bytes"
	"io"
	"testing"

	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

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
	decReader, err := orch.DecryptReader(bytes.NewReader(encrypted))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("read decrypted failed: %v", err)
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

	// CalcPlaintextSize is an approximation for Tink.
	// For accurate size, we need to actually decrypt and measure.
	// Just verify it returns a reasonable positive value.
	calculatedPlaintext := orch.CalcPlaintextSize(encryptedSize)
	if calculatedPlaintext <= 0 {
		t.Errorf("CalcPlaintextSize should be positive, got %d", calculatedPlaintext)
	}
}

func TestOrchestrator_SegmentSize(t *testing.T) {
	orch := newTestOrchestrator(t)

	segmentSize := orch.SegmentSize()
	if segmentSize != 4096 {
		t.Errorf("SegmentSize should be 4096, got %d", segmentSize)
	}

	// ChunkSize is an alias for SegmentSize
	chunkSize := orch.ChunkSize()
	if chunkSize != segmentSize {
		t.Errorf("ChunkSize should equal SegmentSize, got %d vs %d", chunkSize, segmentSize)
	}
}

func TestOrchestrator_RangeInfo(t *testing.T) {
	orch := newTestOrchestrator(t)

	rangeInfo := orch.CalculateRangeInfo(0, 100, 10000)
	if rangeInfo.StartSegment != 0 {
		t.Errorf("StartSegment = %d, want 0", rangeInfo.StartSegment)
	}
	if rangeInfo.StartOffset != 0 {
		t.Errorf("StartOffset = %d, want 0", rangeInfo.StartOffset)
	}
}

func TestOrchestrator_EncryptDecrypt(t *testing.T) {
	orch := newTestOrchestrator(t)

	plaintext := []byte("Test data for encrypt/decrypt")

	encrypted, err := orch.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := orch.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("Decrypt mismatch: got %q, want %q", decrypted, plaintext)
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

	// Create Tink keyset handle for Streaming AEAD
	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		t.Fatalf("NewHandle failed: %v", err)
	}

	saead, err := streamingaead.New(handle)
	if err != nil {
		t.Fatalf("streamingaead.New failed: %v", err)
	}

	tinkCrypto := crypto.NewTinkContentEncryptor(saead, key, 4096)

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("NewMetadataEncryptor failed: %v", err)
	}

	return NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)
}
