package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	mrand "math/rand"
	"testing"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// newWorkflowTestOps creates test operations with a fresh mock backend.
func newWorkflowTestOps(t *testing.T) (*Operations, *backend.MockS3Backend) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	pathCrypto, err := crypto.NewPathEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create path encryptor: %v", err)
	}

	contentCrypto, err := crypto.NewContentEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create content encryptor: %v", err)
	}

	metaCrypto, err := crypto.NewMetadataEncryptor(key)
	if err != nil {
		t.Fatalf("failed to create metadata encryptor: %v", err)
	}

	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")

	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)
	return ops, mockBackend
}

// hashData computes SHA256 of data.
func hashData(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

// generateRandomData creates cryptographically random data.
func generateRandomData(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("failed to generate random data: %v", err)
	}
	return data
}

// TestWorkflow_SimplePutGet tests basic PUT then GET with SHA256 verification.
// Covers various file sizes from empty to multi-chunk.
func TestWorkflow_SimplePutGet(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	tests := []struct {
		name string
		size int
	}{
		{"empty file", 0},
		{"tiny file (11 bytes)", 11},
		{"small file (1KB)", 1024},
		{"medium file (10KB)", 10 * 1024},
		{"exactly one chunk (64KB)", types.ChunkSize},
		{"one chunk + 1 byte", types.ChunkSize + 1},
		{"two chunks", types.ChunkSize * 2},
		{"two chunks + partial", types.ChunkSize*2 + 12345},
		{"five chunks", types.ChunkSize * 5},
		{"five chunks + partial", types.ChunkSize*5 + 54321},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Generate random content
			original := generateRandomData(t, tt.size)
			originalHash := hashData(original)
			key := fmt.Sprintf("workflow-simple-%d.bin", tt.size)

			// PUT
			err := ops.PutObject(ctx, "test", key, bytes.NewReader(original), int64(len(original)), "application/octet-stream")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// GET
			reader, meta, err := ops.GetObject(ctx, "test", key)
			if err != nil {
				t.Fatalf("GetObject failed: %v", err)
			}
			defer reader.Close()

			retrieved, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			// Verify size
			if len(retrieved) != len(original) {
				t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
			}

			if meta.Size != int64(len(original)) {
				t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(original))
			}

			// Verify SHA256
			retrievedHash := hashData(retrieved)
			if retrievedHash != originalHash {
				t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
			}
		})
	}
}

// TestWorkflow_PutGetRange_Aligned tests range requests on exact chunk boundaries.
func TestWorkflow_PutGetRange_Aligned(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	// Create a 5-chunk file
	fileSize := types.ChunkSize * 5
	original := generateRandomData(t, fileSize)

	err := ops.PutObject(ctx, "test", "range-aligned.bin", bytes.NewReader(original), int64(len(original)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		{"full chunk 0", 0, int64(types.ChunkSize - 1)},
		{"full chunk 1", int64(types.ChunkSize), int64(types.ChunkSize*2 - 1)},
		{"full chunk 2", int64(types.ChunkSize * 2), int64(types.ChunkSize*3 - 1)},
		{"chunks 0-1", 0, int64(types.ChunkSize*2 - 1)},
		{"chunks 1-2", int64(types.ChunkSize), int64(types.ChunkSize*3 - 1)},
		{"chunks 1-3", int64(types.ChunkSize), int64(types.ChunkSize*4 - 1)},
		{"all chunks", 0, int64(fileSize - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expectedData := original[tt.start : tt.end+1]
			expectedHash := hashData(expectedData)

			reader, length, err := ops.GetObjectRange(ctx, "test", "range-aligned.bin", tt.start, tt.end)
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}
			defer reader.Close()

			retrieved, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			// Verify length
			expectedLen := tt.end - tt.start + 1
			if length != expectedLen {
				t.Errorf("length mismatch: got %d, want %d", length, expectedLen)
			}

			if int64(len(retrieved)) != expectedLen {
				t.Errorf("retrieved size mismatch: got %d, want %d", len(retrieved), expectedLen)
			}

			// Verify SHA256
			retrievedHash := hashData(retrieved)
			if retrievedHash != expectedHash {
				t.Errorf("SHA256 mismatch for range %d-%d", tt.start, tt.end)
			}
		})
	}
}

// TestWorkflow_PutGetRange_Unaligned tests range requests that cross chunk boundaries.
func TestWorkflow_PutGetRange_Unaligned(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	// Create a 5-chunk + partial file
	fileSize := types.ChunkSize*5 + 12345
	original := generateRandomData(t, fileSize)

	err := ops.PutObject(ctx, "test", "range-unaligned.bin", bytes.NewReader(original), int64(len(original)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Within single chunk
		{"first 100 bytes of chunk 0", 0, 99},
		{"middle of chunk 0", 30000, 50000},
		{"last 100 bytes of chunk 0", int64(types.ChunkSize - 100), int64(types.ChunkSize - 1)},

		// Crossing one boundary
		{"cross chunk 0-1 boundary", int64(types.ChunkSize - 50), int64(types.ChunkSize + 50)},
		{"cross chunk 1-2 boundary", int64(types.ChunkSize*2 - 1000), int64(types.ChunkSize*2 + 1000)},

		// Crossing multiple boundaries
		{"from middle of chunk 0 to middle of chunk 2", 30000, int64(types.ChunkSize*2 + 30000)},
		{"from middle of chunk 1 to middle of chunk 4", int64(types.ChunkSize + 10000), int64(types.ChunkSize*4 + 10000)},

		// Edge cases
		{"single byte from chunk 0", 12345, 12345},
		{"single byte from chunk boundary", int64(types.ChunkSize), int64(types.ChunkSize)},
		{"last partial chunk", int64(types.ChunkSize * 5), int64(fileSize - 1)},
		{"span into last partial chunk", int64(types.ChunkSize*4 + 30000), int64(fileSize - 1)},

		// Full file as range
		{"full file", 0, int64(fileSize - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expectedData := original[tt.start : tt.end+1]
			expectedHash := hashData(expectedData)

			reader, length, err := ops.GetObjectRange(ctx, "test", "range-unaligned.bin", tt.start, tt.end)
			if err != nil {
				t.Fatalf("GetObjectRange failed: %v", err)
			}
			defer reader.Close()

			retrieved, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}

			// Verify length
			expectedLen := tt.end - tt.start + 1
			if length != expectedLen {
				t.Errorf("length mismatch: got %d, want %d", length, expectedLen)
			}

			if int64(len(retrieved)) != expectedLen {
				t.Errorf("retrieved size mismatch: got %d, want %d", len(retrieved), expectedLen)
			}

			// Verify SHA256
			retrievedHash := hashData(retrieved)
			if retrievedHash != expectedHash {
				t.Errorf("SHA256 mismatch for range %d-%d", tt.start, tt.end)
				// Find first mismatch for debugging
				for i := 0; i < len(expectedData) && i < len(retrieved); i++ {
					if expectedData[i] != retrieved[i] {
						t.Errorf("first mismatch at offset %d (absolute %d): got 0x%02x, want 0x%02x",
							i, tt.start+int64(i), retrieved[i], expectedData[i])
						break
					}
				}
			}
		})
	}
}

// TestWorkflow_Multipart_32KB_Sorted tests multipart upload with 32KB parts in order.
// 32KB = 0.5 chunks, so every 2 parts form 1 complete chunk.
func TestWorkflow_Multipart_32KB_Sorted(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	partSize := 32 * 1024 // 32KB
	numParts := 10        // 320KB total = 5 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-32kb.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := ops.UploadPart(ctx, "test", "multipart-32kb.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset += partSize
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-32kb.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := ops.GetObject(ctx, "test", "multipart-32kb.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if meta.Size != int64(len(original)) {
		t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}

	// Also verify via range request
	t.Run("range_verification", func(t *testing.T) {
		rangeStart := int64(partSize * 3) // Start of 4th part
		rangeEnd := int64(partSize*7 - 1) // End of 7th part
		expectedRange := original[rangeStart : rangeEnd+1]
		expectedRangeHash := hashData(expectedRange)

		rangeReader, _, err := ops.GetObjectRange(ctx, "test", "multipart-32kb.bin", rangeStart, rangeEnd)
		if err != nil {
			t.Fatalf("GetObjectRange failed: %v", err)
		}
		defer rangeReader.Close()

		rangeData, _ := io.ReadAll(rangeReader)
		rangeHash := hashData(rangeData)
		if rangeHash != expectedRangeHash {
			t.Errorf("range SHA256 mismatch")
		}
	})
}

// TestWorkflow_Multipart_48KB_Sorted tests multipart upload with 48KB parts.
// 48KB = 0.75 chunks. Pattern: 4 parts = 3 chunks (192KB).
func TestWorkflow_Multipart_48KB_Sorted(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	partSize := 48 * 1024 // 48KB
	numParts := 12        // 576KB total = 9 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-48kb.bin", "video/mp4")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := ops.UploadPart(ctx, "test", "multipart-48kb.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset += partSize
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-48kb.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := ops.GetObject(ctx, "test", "multipart-48kb.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if meta.Size != int64(len(original)) {
		t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(original))
	}

	if meta.ContentType != "video/mp4" {
		t.Errorf("ContentType mismatch: got %q, want %q", meta.ContentType, "video/mp4")
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_Variable_Sorted tests multipart upload with variable size parts (i*8KB).
// Part sizes: 8KB, 16KB, 24KB, ..., 320KB (40 parts)
// Total: 8KB * (1+2+...+40) = 8KB * 820 = 6,560KB
func TestWorkflow_Multipart_Variable_Sorted(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	baseSize := 8 * 1024 // 8KB
	numParts := 40

	// Build original content with variable part sizes
	var original []byte
	var partOffsets []int // Track where each part starts
	for i := 1; i <= numParts; i++ {
		partOffsets = append(partOffsets, len(original))
		partSize := baseSize * i
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes (%d chunks)", len(original), (len(original)+types.ChunkSize-1)/types.ChunkSize)

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-variable.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	for partNum := 1; partNum <= numParts; partNum++ {
		partSize := baseSize * partNum
		start := partOffsets[partNum-1]
		partData := original[start : start+partSize]

		etag, err := ops.UploadPart(ctx, "test", "multipart-variable.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d (size=%d) failed: %v", partNum, partSize, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-variable.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := ops.GetObject(ctx, "test", "multipart-variable.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if meta.Size != int64(len(original)) {
		t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}

	// Verify via multiple range requests
	t.Run("range_verifications", func(t *testing.T) {
		ranges := []struct {
			name  string
			start int64
			end   int64
		}{
			{"first 1MB", 0, 1024*1024 - 1},
			{"middle 500KB", int64(len(original)/2 - 250*1024), int64(len(original)/2 + 250*1024 - 1)},
			{"last 1MB", int64(len(original) - 1024*1024), int64(len(original) - 1)},
		}

		for _, r := range ranges {
			t.Run(r.name, func(t *testing.T) {
				if r.end >= int64(len(original)) {
					r.end = int64(len(original) - 1)
				}
				if r.start < 0 {
					r.start = 0
				}

				expectedRange := original[r.start : r.end+1]
				expectedRangeHash := hashData(expectedRange)

				rangeReader, _, err := ops.GetObjectRange(ctx, "test", "multipart-variable.bin", r.start, r.end)
				if err != nil {
					t.Fatalf("GetObjectRange failed: %v", err)
				}
				defer rangeReader.Close()

				rangeData, _ := io.ReadAll(rangeReader)
				rangeHash := hashData(rangeData)
				if rangeHash != expectedRangeHash {
					t.Errorf("range SHA256 mismatch for %s", r.name)
				}
			})
		}
	})
}

// TestWorkflow_Multipart_Variable_OutOfOrder tests multipart upload with parts arriving out of order.
// Uses same variable part sizes as TestWorkflow_Multipart_Variable_Sorted but shuffled.
func TestWorkflow_Multipart_Variable_OutOfOrder(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	baseSize := 8 * 1024 // 8KB
	numParts := 40

	// Build original content with variable part sizes
	var original []byte
	partData := make(map[int][]byte) // partNum -> data
	for i := 1; i <= numParts; i++ {
		partSize := baseSize * i
		data := generateRandomData(t, partSize)
		partData[i] = data
		original = append(original, data...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes", len(original))

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-ooo.bin", "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Create shuffled order (deterministic for reproducibility)
	rng := mrand.New(mrand.NewSource(12345))
	order := make([]int, numParts)
	for i := range order {
		order[i] = i + 1
	}
	rng.Shuffle(len(order), func(i, j int) {
		order[i], order[j] = order[j], order[i]
	})

	t.Logf("Upload order: %v", order)

	// Upload parts in shuffled order
	var completedParts []types.CompletedPart
	for _, partNum := range order {
		data := partData[partNum]
		etag, err := ops.UploadPart(ctx, "test", "multipart-ooo.bin", uploadID, partNum, bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload (parts list doesn't need to be sorted - we sort internally)
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-ooo.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := ops.GetObject(ctx, "test", "multipart-ooo.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if meta.Size != int64(len(original)) {
		t.Errorf("meta.Size mismatch: got %d, want %d", meta.Size, len(original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_TinyParts tests multipart upload with very small parts (1KB each).
// All data fits in pendingPlain until CompleteMultipartUpload.
func TestWorkflow_Multipart_TinyParts(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	partSize := 1024 // 1KB - way smaller than 64KB chunk
	numParts := 100  // 100KB total = 1.5 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-tiny.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := ops.UploadPart(ctx, "test", "multipart-tiny.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset += partSize
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-tiny.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, _, err := ops.GetObject(ctx, "test", "multipart-tiny.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_LargeParts tests multipart upload with large parts (5 chunks each).
func TestWorkflow_Multipart_LargeParts(t *testing.T) {
	ops, _ := newWorkflowTestOps(t)
	ctx := context.Background()

	partSize := types.ChunkSize * 5 // 320KB per part
	numParts := 4                   // 1.28MB total

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	// Add a partial last part
	lastPartSize := types.ChunkSize + 12345
	lastPart := generateRandomData(t, lastPartSize)
	original = append(original, lastPart...)
	numParts++

	originalHash := hashData(original)

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", "multipart-large.bin", "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		var size int
		if partNum < numParts {
			size = partSize
		} else {
			size = lastPartSize
		}
		partData := original[offset : offset+size]
		etag, err := ops.UploadPart(ctx, "test", "multipart-large.bin", uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset += size
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", "multipart-large.bin", uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, _, err := ops.GetObject(ctx, "test", "multipart-large.bin")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}

	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != originalHash {
		t.Errorf("SHA256 mismatch!\n  original:  %s\n  retrieved: %s", originalHash, retrievedHash)
		findFirstMismatch(t, original, retrieved)
	}
}

// findFirstMismatch locates and reports the first byte difference for debugging.
func findFirstMismatch(t *testing.T, expected, actual []byte) {
	t.Helper()
	minLen := len(expected)
	if len(actual) < minLen {
		minLen = len(actual)
	}

	for i := 0; i < minLen; i++ {
		if expected[i] != actual[i] {
			chunk := i / types.ChunkSize
			offset := i % types.ChunkSize
			t.Errorf("first mismatch at byte %d (chunk %d, offset %d): got 0x%02x, want 0x%02x",
				i, chunk, offset, actual[i], expected[i])

			// Show context
			start := i - 5
			if start < 0 {
				start = 0
			}
			end := i + 5
			if end > minLen {
				end = minLen
			}
			t.Errorf("  context expected: %x", expected[start:end])
			t.Errorf("  context actual:   %x", actual[start:end])
			return
		}
	}

	if len(expected) != len(actual) {
		t.Errorf("lengths differ: expected %d, actual %d", len(expected), len(actual))
	}
}
