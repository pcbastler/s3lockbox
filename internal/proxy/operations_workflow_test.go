package proxy

import (
	"bytes"
	"fmt"
	"io"
	mrand "math/rand"
	"testing"

	"s3lockbox/internal/types"
)

// TestWorkflow_SimplePutGet tests basic PUT then GET with SHA256 verification.
// Covers various file sizes from empty to multi-chunk.
func TestWorkflow_SimplePutGet(t *testing.T) {
	setup := newTestOps(t)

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
			key := setup.UniqueKey(fmt.Sprintf("workflow-simple-%d.bin", tt.size))
			setup.TrackKey(key)

			// PUT
			err := setup.Ops.PutObject(setup.Ctx, setup.Bucket, key, bytes.NewReader(original), int64(len(original)), "application/octet-stream")
			if err != nil {
				t.Fatalf("PutObject failed: %v", err)
			}

			// GET
			reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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
	setup := newTestOps(t)

	// Create a 5-chunk file
	fileSize := types.ChunkSize * 5
	original := generateRandomData(t, fileSize)
	key := setup.UniqueKey("range-aligned.bin")
	setup.TrackKey(key)

	err := setup.Ops.PutObject(setup.Ctx, setup.Bucket, key, bytes.NewReader(original), int64(len(original)), "")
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

			reader, length, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, tt.start, tt.end)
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
	setup := newTestOps(t)

	// Create a 5-chunk + partial file
	fileSize := types.ChunkSize*5 + 12345
	original := generateRandomData(t, fileSize)
	key := setup.UniqueKey("range-unaligned.bin")
	setup.TrackKey(key)

	err := setup.Ops.PutObject(setup.Ctx, setup.Bucket, key, bytes.NewReader(original), int64(len(original)), "")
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

			reader, length, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, tt.start, tt.end)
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
	setup := newTestOps(t)

	partSize := 32 * 1024 // 32KB
	numParts := 10        // 320KB total = 5 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-32kb.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

		rangeReader, _, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, rangeStart, rangeEnd)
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
	setup := newTestOps(t)

	partSize := 48 * 1024 // 48KB
	numParts := 12        // 576KB total = 9 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-48kb.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "video/mp4")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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
	setup := newTestOps(t)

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

	key := setup.UniqueKey("multipart-variable.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	for partNum := 1; partNum <= numParts; partNum++ {
		partSize := baseSize * partNum
		start := partOffsets[partNum-1]
		partData := original[start : start+partSize]

		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d (size=%d) failed: %v", partNum, partSize, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

				rangeReader, _, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, r.start, r.end)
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
	setup := newTestOps(t)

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

	key := setup.UniqueKey("multipart-ooo.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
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
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload (parts list doesn't need to be sorted - we sort internally)
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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
// NOTE: This test uses parts smaller than 5MB and will fail on real S3.
// Use TestWorkflow_Multipart_S3Compliant_* tests for real S3 testing.
func TestWorkflow_Multipart_TinyParts(t *testing.T) {
	setup := newTestOps(t)

	partSize := 1024 // 1KB - way smaller than 64KB chunk
	numParts := 100  // 100KB total = 1.5 chunks

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-tiny.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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
// NOTE: This test uses parts smaller than 5MB and will fail on real S3.
// Use TestWorkflow_Multipart_S3Compliant_* tests for real S3 testing.
func TestWorkflow_Multipart_LargeParts(t *testing.T) {
	setup := newTestOps(t)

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

	key := setup.UniqueKey("multipart-large.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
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
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

// TestWorkflow_Multipart_S3Compliant_WithBuffering tests multipart upload with S3-compliant
// part sizes (≥5MB) that are NOT exact multiples of the chunk size, to test buffering logic.
// Part size: 5MB + 1KB = 5,243,904 bytes = 80 chunks + 1024 bytes pending per part.
// This exercises the pendingPlain buffering across parts while working with real S3.
func TestWorkflow_Multipart_S3Compliant_WithBuffering(t *testing.T) {
	setup := newTestOps(t)

	// 5MB + 1KB = 5,243,904 bytes
	// 5,243,904 / 65,536 = 80.015625 -> 80 full chunks + 1024 bytes pending
	partSize := 5*1024*1024 + 1024 // 5MB + 1KB
	numParts := 3                  // ~15MB total, keeps test reasonably fast

	t.Logf("Part size: %d bytes (%d full chunks + %d bytes pending per part)",
		partSize, partSize/types.ChunkSize, partSize%types.ChunkSize)

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-s3compliant-buffered.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

	// Verify via range request spanning part boundaries
	t.Run("range_across_parts", func(t *testing.T) {
		// Request range that spans from end of part 1 into part 2
		rangeStart := int64(partSize - 10000)
		rangeEnd := int64(partSize + 10000)
		expectedRange := original[rangeStart : rangeEnd+1]
		expectedRangeHash := hashData(expectedRange)

		rangeReader, _, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, rangeStart, rangeEnd)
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

// TestWorkflow_Multipart_S3Compliant_VariableWithPending tests multipart upload with
// S3-compliant variable-sized parts that each leave pending data.
// Uses parts of 5MB+1KB, 5MB+2KB, 5MB+3KB, etc. to test different pending buffer sizes.
func TestWorkflow_Multipart_S3Compliant_VariableWithPending(t *testing.T) {
	setup := newTestOps(t)

	baseSize := 5 * 1024 * 1024 // 5MB base
	numParts := 4

	// Build original content with variable part sizes
	var original []byte
	var partSizes []int
	for i := 1; i <= numParts; i++ {
		// 5MB + i*1KB, each leaves different pending size
		partSize := baseSize + i*1024
		partSizes = append(partSizes, partSize)
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-s3compliant-variable.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		size := partSizes[partNum-1]
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d (size=%d) failed: %v", partNum, size, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		offset += size
	}

	// Complete upload
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

// TestWorkflow_Multipart_S3Compliant_LargeChunk tests multipart upload with parts smaller
// than the chunk size, using an 8MB chunk size so 5MB parts are smaller than one chunk.
// This is the S3-compliant equivalent of TestWorkflow_Multipart_TinyParts.
//
// With 8MB chunk size and 5MB parts:
// - Part 1: 5MB → pending buffer has 5MB (no complete chunk yet)
// - Part 2: 5MB → pending buffer has 10MB → 1 chunk (8MB) encrypted, 2MB pending
// - Part 3: 5MB → pending buffer has 7MB (no complete chunk yet)
// - CompleteMultipartUpload: flush remaining 7MB as final chunk
func TestWorkflow_Multipart_S3Compliant_LargeChunk(t *testing.T) {
	// 8MB chunk size
	chunkSize := 8 * 1024 * 1024
	setup := newTestOpsWithChunkSize(t, chunkSize)

	partSize := 5 * 1024 * 1024 // 5MB - smaller than 8MB chunk
	numParts := 4               // 20MB total

	t.Logf("Chunk size: %d bytes, Part size: %d bytes", chunkSize, partSize)
	t.Logf("Each part is %.2f%% of a chunk", float64(partSize)/float64(chunkSize)*100)

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-largechunk.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum := 1; partNum <= numParts; partNum++ {
		partData := original[offset : offset+partSize]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum, bytes.NewReader(partData), int64(len(partData)))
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
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// GET and verify
	reader, meta, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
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

	// Also test range request
	t.Run("range_verification", func(t *testing.T) {
		// Request range spanning multiple parts
		rangeStart := int64(partSize - 1000)
		rangeEnd := int64(partSize*2 + 1000)
		expectedRange := original[rangeStart : rangeEnd+1]
		expectedRangeHash := hashData(expectedRange)

		rangeReader, _, err := setup.Ops.GetObjectRange(setup.Ctx, setup.Bucket, key, rangeStart, rangeEnd)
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
