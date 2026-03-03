package multipart

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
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

	// Verify object exists and can be decrypted
	encKey, _ := manager.encryptor.EncryptPath("test/file.txt")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found in backend after complete")
	}

	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	expected := append(part1Data, part2Data...)
	if !bytes.Equal(decrypted, expected) {
		t.Errorf("decrypted content mismatch: got %d bytes, want %d bytes", len(decrypted), len(expected))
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

// TestManager_LargeMultipartUpload tests uploading data spanning many Tink segments
func TestManager_LargeMultipartUpload(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, err := manager.Create(ctx, testBucket, "large/file.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Create data spanning multiple segments (> 4KB each, 3 parts)
	partSize := 20000
	part1Data := bytes.Repeat([]byte("A"), partSize)
	part2Data := bytes.Repeat([]byte("B"), partSize)
	part3Data := bytes.Repeat([]byte("C"), partSize)

	// Upload parts in order
	etag1, err := manager.UploadPart(ctx, testBucket, "large/file.bin", uploadID, 1, bytes.NewReader(part1Data))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}

	etag2, err := manager.UploadPart(ctx, testBucket, "large/file.bin", uploadID, 2, bytes.NewReader(part2Data))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}

	etag3, err := manager.UploadPart(ctx, testBucket, "large/file.bin", uploadID, 3, bytes.NewReader(part3Data))
	if err != nil {
		t.Fatalf("UploadPart 3 failed: %v", err)
	}

	// Complete
	err = manager.Complete(ctx, testBucket, "large/file.bin", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
		{PartNumber: 3, ETag: etag3},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify and decrypt
	encKey, _ := manager.encryptor.EncryptPath("large/file.bin")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found in backend")
	}

	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	expected := append(append(part1Data, part2Data...), part3Data...)
	if !bytes.Equal(decrypted, expected) {
		t.Errorf("decrypted content mismatch: got %d bytes, want %d bytes", len(decrypted), len(expected))
	}
}

// TestManager_SingleSmallPart tests uploading a single part smaller than a segment
func TestManager_SingleSmallPart(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, err := manager.Create(ctx, testBucket, "small/file.txt", "text/plain")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Single small part (less than 4KB segment)
	partData := []byte("Hello, World!")

	etag, err := manager.UploadPart(ctx, testBucket, "small/file.txt", uploadID, 1, bytes.NewReader(partData))
	if err != nil {
		t.Fatalf("UploadPart failed: %v", err)
	}

	err = manager.Complete(ctx, testBucket, "small/file.txt", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify and decrypt
	encKey, _ := manager.encryptor.EncryptPath("small/file.txt")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found")
	}

	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, partData) {
		t.Errorf("decrypted = %q, want %q", decrypted, partData)
	}
}

// TestManager_PartAtSegmentBoundary tests parts that align with segment boundaries
func TestManager_PartAtSegmentBoundary(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, err := manager.Create(ctx, testBucket, "boundary/file.bin", "")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Parts near segment boundaries (using real segment size 4080)
	part1 := bytes.Repeat([]byte("X"), types.TinkSegmentSize)
	part2 := bytes.Repeat([]byte("Y"), types.TinkSegmentSize)

	etag1, err := manager.UploadPart(ctx, testBucket, "boundary/file.bin", uploadID, 1, bytes.NewReader(part1))
	if err != nil {
		t.Fatalf("UploadPart 1 failed: %v", err)
	}

	etag2, err := manager.UploadPart(ctx, testBucket, "boundary/file.bin", uploadID, 2, bytes.NewReader(part2))
	if err != nil {
		t.Fatalf("UploadPart 2 failed: %v", err)
	}

	err = manager.Complete(ctx, testBucket, "boundary/file.bin", uploadID, []types.CompletedPart{
		{PartNumber: 1, ETag: etag1},
		{PartNumber: 2, ETag: etag2},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify
	encKey, _ := manager.encryptor.EncryptPath("boundary/file.bin")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found")
	}

	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	expected := append(part1, part2...)
	if !bytes.Equal(decrypted, expected) {
		t.Error("decrypted content mismatch at segment boundaries")
	}
}

// TestManager_ManySmallParts tests uploading many small parts that combine into segments
func TestManager_ManySmallParts(t *testing.T) {
	manager, mockBackend := newTestManager(t, 1024)
	ctx := context.Background()

	uploadID, err := manager.Create(ctx, testBucket, "manyparts/file.txt", "")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// 10 small parts of 500 bytes each = 5000 bytes (> 1 segment)
	numParts := 10
	partSize := 500
	parts := make([][]byte, numParts)
	etags := make([]string, numParts)

	for i := 0; i < numParts; i++ {
		parts[i] = bytes.Repeat([]byte{byte('0' + i)}, partSize)
		var err error
		etags[i], err = manager.UploadPart(ctx, testBucket, "manyparts/file.txt", uploadID, i+1, bytes.NewReader(parts[i]))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", i+1, err)
		}
	}

	completedParts := make([]types.CompletedPart, numParts)
	for i := 0; i < numParts; i++ {
		completedParts[i] = types.CompletedPart{PartNumber: i + 1, ETag: etags[i]}
	}

	err = manager.Complete(ctx, testBucket, "manyparts/file.txt", uploadID, completedParts)
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Verify
	encKey, _ := manager.encryptor.EncryptPath("manyparts/file.txt")
	data, ok := mockBackend.GetRawObject(testBucket, encKey)
	if !ok {
		t.Fatal("object not found")
	}

	decReader, err := manager.encryptor.DecryptReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptReader failed: %v", err)
	}
	decrypted, err := io.ReadAll(decReader)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	// Build expected data
	var expected []byte
	for _, p := range parts {
		expected = append(expected, p...)
	}

	if !bytes.Equal(decrypted, expected) {
		t.Errorf("decrypted = %d bytes, want %d bytes", len(decrypted), len(expected))
	}
}

// TestTinkMultipartState tests the TinkMultipartState directly
func TestTinkMultipartState(t *testing.T) {
	state := NewTinkMultipartState()

	if state.HeaderWritten {
		t.Error("new state should have HeaderWritten = false")
	}
	if state.SegmentIndex != 0 {
		t.Errorf("new state SegmentIndex = %d, want 0", state.SegmentIndex)
	}
}

// ============================================================================
// Manager with OrphanCleaner Tests
// ============================================================================

func TestManager_NewManagerWithMetrics(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	handle, _ := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	saead, _ := streamingaead.New(handle)
	tinkCrypto := crypto.NewTinkContentEncryptor(saead, key, 4096)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	// Create manager with orphan cleanup enabled
	manager := NewManagerWithMetrics(mockBackend, encryptor, Config{
		MinPartSize: 1024,
		OrphanCleanup: OrphanCleanerConfig{
			Enabled:      true,
			AgeThreshold: 0,
			Buckets:      []string{testBucket},
		},
	}, nil)

	if manager.orphanCleaner == nil {
		t.Error("expected orphanCleaner to be created when enabled")
	}

	manager.Stop()
}

func TestManager_NewManagerWithMetrics_Disabled(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	key := make([]byte, 32)
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	handle, _ := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	saead, _ := streamingaead.New(handle)
	tinkCrypto := crypto.NewTinkContentEncryptor(saead, key, 4096)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	// Create manager with orphan cleanup disabled
	manager := NewManagerWithMetrics(mockBackend, encryptor, Config{
		MinPartSize: 1024,
		OrphanCleanup: OrphanCleanerConfig{
			Enabled: false,
		},
	}, nil)

	if manager.orphanCleaner != nil {
		t.Error("expected orphanCleaner to be nil when disabled")
	}

	manager.Stop()
}

func TestManager_RunStartupCleanup(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	// Create an orphaned upload directly on backend
	_, _ = mockBackend.CreateMultipartUpload(context.Background(), testBucket, "orphan.txt", "", nil)

	key := make([]byte, 32)
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	handle, _ := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	saead, _ := streamingaead.New(handle)
	tinkCrypto := crypto.NewTinkContentEncryptor(saead, key, 4096)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	manager := NewManagerWithMetrics(mockBackend, encryptor, Config{
		MinPartSize: 1024,
		OrphanCleanup: OrphanCleanerConfig{
			Enabled:      true,
			AgeThreshold: 0, // Clean everything
			Buckets:      []string{testBucket},
		},
	}, nil)

	// Run startup cleanup
	err := manager.RunStartupCleanup(context.Background())
	if err != nil {
		t.Fatalf("RunStartupCleanup failed: %v", err)
	}

	// Verify orphaned upload was cleaned
	uploads, _, _, _ := mockBackend.ListMultipartUploads(context.Background(), testBucket, "", "", 100)
	if len(uploads) != 0 {
		t.Errorf("expected 0 orphaned uploads after cleanup, got %d", len(uploads))
	}

	manager.Stop()
}

func TestManager_RunStartupCleanup_NoOrphanCleaner(t *testing.T) {
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	key := make([]byte, 32)
	pathCrypto, _ := crypto.NewPathEncryptor(key)
	handle, _ := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	saead, _ := streamingaead.New(handle)
	tinkCrypto := crypto.NewTinkContentEncryptor(saead, key, 4096)
	metaCrypto, _ := crypto.NewMetadataEncryptor(key)
	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	// Create manager without metrics (orphan cleaner will be nil)
	manager := NewManager(mockBackend, encryptor, Config{
		MinPartSize: 1024,
	})

	// Should return nil without error
	err := manager.RunStartupCleanup(context.Background())
	if err != nil {
		t.Errorf("RunStartupCleanup should return nil when orphanCleaner is nil, got: %v", err)
	}

	manager.Stop()
}

// newTestManager creates a manager with properly matched keys for encrypt/decrypt.
// Uses KeyManager to extract the real Tink key, ensuring manual segment encryption
// is compatible with Tink streaming decryption.
func newTestManager(t *testing.T, minPartSize int) (*Manager, *backend.MockS3Backend) {
	t.Helper()

	// Create a Tink keyset and write to temp file
	tmpDir := t.TempDir()
	keysetPath := filepath.Join(tmpDir, "keyset.json")

	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF4KBKeyTemplate())
	if err != nil {
		t.Fatalf("NewHandle failed: %v", err)
	}

	f, err := os.Create(keysetPath)
	if err != nil {
		t.Fatalf("create keyset file: %v", err)
	}
	err = insecurecleartextkeyset.Write(handle, keyset.NewJSONWriter(f))
	f.Close()
	if err != nil {
		t.Fatalf("write keyset: %v", err)
	}

	// Load via KeyManager to get properly extracted raw key
	km, err := crypto.NewKeyManager(crypto.KeyManagerConfig{KeysetPath: keysetPath})
	if err != nil {
		t.Fatalf("NewKeyManager failed: %v", err)
	}

	pathCrypto, err := crypto.NewPathEncryptor(km.PathKey())
	if err != nil {
		t.Fatalf("NewPathEncryptor failed: %v", err)
	}

	tinkCrypto := crypto.NewTinkContentEncryptor(km.StreamingAEAD(), km.ContentKey(), km.SegmentSize())

	metaCrypto, err := crypto.NewMetadataEncryptor(km.MetadataKey())
	if err != nil {
		t.Fatalf("NewMetadataEncryptor failed: %v", err)
	}

	encryptor := encryption.NewOrchestrator(pathCrypto, tinkCrypto, metaCrypto, nil)

	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket(testBucket)

	manager := NewManager(mockBackend, encryptor, Config{
		MinPartSize: minPartSize,
	})

	return manager, mockBackend
}
