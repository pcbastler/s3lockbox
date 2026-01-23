package multipart

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/types"
)

const testBucket = "test-bucket"

func TestManager_SimpleMultipartUpload(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024) // Small min part size for testing
	ctx := context.Background()

	// Create upload
	uploadID, err := manager.Create(ctx, testBucket, "test/file.txt", "text/plain")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if uploadID == "" {
		t.Fatal("uploadID should not be empty")
	}

	// Upload parts
	part1Data := bytes.Repeat([]byte("A"), 2048) // 2KB
	part2Data := bytes.Repeat([]byte("B"), 2048) // 2KB

	etag1, err := manager.UploadPart(ctx, testBucket, "test/file.txt", uploadID, 1, bytes.NewReader(part1Data))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}
	if etag1 == "" {
		t.Error("etag1 should not be empty")
	}

	etag2, err := manager.UploadPart(ctx, testBucket, "test/file.txt", uploadID, 2, bytes.NewReader(part2Data))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}
	if etag2 == "" {
		t.Error("etag2 should not be empty")
	}

	// Complete upload
	err = manager.Complete(ctx, testBucket, "test/file.txt", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify object exists in backend
	encKey, _ := manager.encryptor.EncryptPath("test/file.txt")
	_, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Error("object not found in backend after complete")
	}
}

func TestManager_AbortUpload(t *testing.T) {
	manager, _ := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, err := manager.Create(ctx, testBucket, "abort/file.txt", "text/plain")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Upload a part
	_, err = manager.UploadPart(ctx, testBucket, "abort/file.txt", uploadID, 1, bytes.NewReader([]byte("test")))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	// Abort
	err = manager.Abort(ctx, testBucket, "abort/file.txt", uploadID)
	if err != nil {
		t.Fatalf("Abort failed: %v", err)
	}

	// Verify pending count is 0
	if manager.PendingCount() != 0 {
		t.Errorf("PendingCount = %d, want 0", manager.PendingCount())
	}
}

func TestManager_PendingCount(t *testing.T) {
	manager, _ := newTestManager(t, 1024)
	ctx := context.Background()

	if manager.PendingCount() != 0 {
		t.Errorf("initial PendingCount = %d, want 0", manager.PendingCount())
	}

	uploadID1, _ := manager.Create(ctx, testBucket, "count/file1.txt", "")
	if manager.PendingCount() != 1 {
		t.Errorf("PendingCount after 1 create = %d, want 1", manager.PendingCount())
	}

	uploadID2, _ := manager.Create(ctx, testBucket, "count/file2.txt", "")
	if manager.PendingCount() != 2 {
		t.Errorf("PendingCount after 2 creates = %d, want 2", manager.PendingCount())
	}

	manager.Abort(ctx, testBucket, "count/file1.txt", uploadID1)
	if manager.PendingCount() != 1 {
		t.Errorf("PendingCount after 1 abort = %d, want 1", manager.PendingCount())
	}

	manager.Abort(ctx, testBucket, "count/file2.txt", uploadID2)
	if manager.PendingCount() != 0 {
		t.Errorf("PendingCount after 2 aborts = %d, want 0", manager.PendingCount())
	}
}

func TestManager_OutOfOrderParts(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, _ := manager.Create(ctx, testBucket, "outoforder/file.txt", "text/plain")

	// Upload parts out of order: 3, 1, 2
	part1 := []byte("AAAA")
	part2 := []byte("BBBB")
	part3 := []byte("CCCC")

	// Part 3 first (will be buffered)
	_, err := manager.UploadPart(ctx, testBucket, "outoforder/file.txt", uploadID, 3, bytes.NewReader(part3))
	if err != nil {
		t.Fatalf("UploadPart 3 failed: %v", err)
	}

	// Part 1 (can process)
	_, err = manager.UploadPart(ctx, testBucket, "outoforder/file.txt", uploadID, 1, bytes.NewReader(part1))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}

	// Part 2 (triggers processing of buffered part 3)
	_, err = manager.UploadPart(ctx, testBucket, "outoforder/file.txt", uploadID, 2, bytes.NewReader(part2))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}

	// Complete
	err = manager.Complete(ctx, testBucket, "outoforder/file.txt", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: ""},
		{PartNumber: 2, ETag: ""},
		{PartNumber: 3, ETag: ""},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify object exists
	encKey, _ := manager.encryptor.EncryptPath("outoforder/file.txt")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found in backend")
	}

	// Verify we can decrypt the content
	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	expected := append(append(part1, part2...), part3...)
	if !bytes.Equal(decrypted, expected) {
		t.Errorf("decrypted content mismatch: got %q, want %q", decrypted, expected)
	}
}

func TestManager_StopWithCleanup(t *testing.T) {
	manager, _ := newTestManager(t, 1024)
	ctx := context.Background()

	// Create some uploads
	manager.Create(ctx, testBucket, "cleanup/file1.txt", "")
	manager.Create(ctx, testBucket, "cleanup/file2.txt", "")

	if manager.PendingCount() != 2 {
		t.Fatalf("PendingCount = %d, want 2", manager.PendingCount())
	}

	// Stop with cleanup
	manager.StopWithCleanup(ctx)

	if manager.PendingCount() != 0 {
		t.Errorf("PendingCount after cleanup = %d, want 0", manager.PendingCount())
	}
}

func newTestManager(t *testing.T, minPartSize int) (*Manager, *backend.MockS3Backend) {
	t.Helper()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, _ := crypto.NewPathEncryptor(key)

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

	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	manager := NewManager(mockBackend, encryptor, Config{
		MinPartSize: minPartSize,
	})

	return manager, mockBackend
}
