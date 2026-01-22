package proxy

import (
	"bytes"
	"fmt"
	"io"
	mrand "math/rand"
	"strings"
	"testing"

	"s3lockbox/internal/types"
)

// TestWorkflow_SimplePutGet tests basic PUT then GET with SHA256 verification.
// Covers various file sizes from empty to multi-chunk.
func TestWorkflow_SimplePutGet(t *testing.T) {
	defer recoverTest(t)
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
	defer recoverTest(t)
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
	defer recoverTest(t)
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

// TestWorkflow_Multipart_S3SmallParts_Sorted tests multipart upload with S3-compliant 5MB parts
// using an 8MB chunk size, so each part is ~62.5% of a chunk (similar ratio to 32KB/64KB).
// This tests the "parts smaller than chunk" scenario with S3-compliant sizes.
func TestWorkflow_Multipart_S3SmallParts_Sorted(t *testing.T) {
	defer recoverTest(t)
	// Use 8MB chunk size so 5MB parts are smaller than one chunk
	chunkSize := 8 * 1024 * 1024
	setup := newTestOpsWithChunkSize(t, chunkSize)

	partSize := 5 * 1024 * 1024 // 5MB parts (62.5% of 8MB chunk)
	numParts := 4               // 20MB total

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	t.Logf("Chunk size: %d bytes, Part size: %d bytes (%.1f%% of chunk)",
		chunkSize, partSize, float64(partSize)/float64(chunkSize)*100)

	key := setup.UniqueKey("multipart-s3smallparts.bin")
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

	// Also verify via range request spanning part boundaries
	t.Run("range_verification", func(t *testing.T) {
		rangeStart := int64(partSize - 1000) // End of 1st part
		rangeEnd := int64(partSize*2 + 1000) // Into 3rd part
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

// TestWorkflow_Multipart_S3Misaligned_Sorted tests multipart upload with S3-compliant 5MB parts
// using a 7MB chunk size, so each part is ~71% of a chunk (similar ratio to 48KB/64KB = 75%).
// This tests misaligned part boundaries with S3-compliant sizes.
func TestWorkflow_Multipart_S3Misaligned_Sorted(t *testing.T) {
	defer recoverTest(t)
	// Use 7MB chunk size so 5MB parts are ~71% of a chunk
	chunkSize := 7 * 1024 * 1024
	setup := newTestOpsWithChunkSize(t, chunkSize)

	partSize := 5 * 1024 * 1024 // 5MB parts (71% of 7MB chunk)
	numParts := 4               // 20MB total

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	t.Logf("Chunk size: %d bytes, Part size: %d bytes (%.1f%% of chunk)",
		chunkSize, partSize, float64(partSize)/float64(chunkSize)*100)

	key := setup.UniqueKey("multipart-s3misaligned.bin")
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

// TestWorkflow_Multipart_S3Variable_Sorted tests multipart upload with S3-compliant variable size parts.
// Part sizes: 5MB+1KB, 5MB+2KB, 5MB+3KB, 5MB+4KB (4 parts with varying sizes)
// Total: ~20MB with slight variations in size.
func TestWorkflow_Multipart_S3Variable_Sorted(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	baseSize := 5 * 1024 * 1024 // 5MB base
	numParts := 4

	// Build original content with variable part sizes (5MB + i*1KB)
	var original []byte
	var partOffsets []int // Track where each part starts
	var partSizes []int
	for i := 1; i <= numParts; i++ {
		partOffsets = append(partOffsets, len(original))
		partSize := baseSize + i*1024 // 5MB + i*1KB
		partSizes = append(partSizes, partSize)
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-s3variable.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "application/octet-stream")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts in order
	var completedParts []types.CompletedPart
	for partNum := 1; partNum <= numParts; partNum++ {
		partSize := partSizes[partNum-1]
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

// TestWorkflow_Multipart_S3Variable_OutOfOrder tests multipart upload with S3-compliant parts arriving out of order.
// Uses same variable part sizes as TestWorkflow_Multipart_S3Variable_Sorted but shuffled.
func TestWorkflow_Multipart_S3Variable_OutOfOrder(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	baseSize := 5 * 1024 * 1024 // 5MB base
	numParts := 4

	// Build original content with variable part sizes (5MB + i*1KB)
	var original []byte
	partData := make(map[int][]byte) // partNum -> data
	var partSizes []int
	for i := 1; i <= numParts; i++ {
		partSize := baseSize + i*1024 // 5MB + i*1KB
		partSizes = append(partSizes, partSize)
		data := generateRandomData(t, partSize)
		partData[i] = data
		original = append(original, data...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-s3ooo.bin")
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

// TestWorkflow_Multipart_S3ManySmallParts tests multipart upload with many S3-compliant 5MB parts
// using an 8MB chunk size, so each part is smaller than one chunk.
// This tests the "many parts, all smaller than chunk" scenario with S3-compliant sizes.
// With 8MB chunk and 5MB parts, data accumulates in pendingPlain across parts.
func TestWorkflow_Multipart_S3ManySmallParts(t *testing.T) {
	defer recoverTest(t)
	// Use 8MB chunk size so 5MB parts are smaller than one chunk
	chunkSize := 8 * 1024 * 1024
	setup := newTestOpsWithChunkSize(t, chunkSize)

	partSize := 5 * 1024 * 1024 // 5MB parts (62.5% of 8MB chunk)
	numParts := 6               // 30MB total - exercises multiple chunk boundaries

	t.Logf("Chunk size: %d bytes, Part size: %d bytes (%.1f%% of chunk)",
		chunkSize, partSize, float64(partSize)/float64(chunkSize)*100)

	// Build original content
	var original []byte
	for i := 1; i <= numParts; i++ {
		partData := generateRandomData(t, partSize)
		original = append(original, partData...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("multipart-s3manysmall.bin")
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

// TestWorkflow_Multipart_S3LargeParts tests multipart upload with S3-compliant large parts
// plus a small final part. S3 allows the last part to be any size (< 5MB), so this tests
// that the proxy properly buffers encrypted data until CompleteMultipartUpload.
// Part sizes: 5MB+100KB, 5MB+200KB, 5MB+300KB, 1MB (small last part).
func TestWorkflow_Multipart_S3LargeParts(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	// Part sizes: 3 large parts (≥5MB) + 1 small last part (1MB)
	// S3 allows final part to be any size
	partSizes := []int{
		5*1024*1024 + 100*1024, // Part 1: 5.1MB
		5*1024*1024 + 200*1024, // Part 2: 5.2MB
		5*1024*1024 + 300*1024, // Part 3: 5.3MB
		1 * 1024 * 1024,        // Part 4: 1MB (small last part - S3 allows this)
	}

	// Build original content
	var original []byte
	for _, size := range partSizes {
		partData := generateRandomData(t, size)
		original = append(original, partData...)
	}

	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-s3large.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum + 1,
			ETag:       etag,
		})
		offset += size
	}

	// Complete upload - this should NOT fail with EntityTooSmall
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
	defer recoverTest(t)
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
	defer recoverTest(t)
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
	defer recoverTest(t)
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

// TestWorkflow_Multipart_SmallLastPart tests that a small final part (< 5MB) works correctly.
// This verifies the proxy properly buffers data to ensure S3 compliance.
// S3 allows the final part to be any size, but non-final parts must be ≥5MB.
func TestWorkflow_Multipart_SmallLastPart(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	// 3 large parts (5MB each) + 1 small last part (1MB)
	partSizes := []int{
		5 * 1024 * 1024, // Part 1: 5MB
		5 * 1024 * 1024, // Part 2: 5MB
		5 * 1024 * 1024, // Part 3: 5MB
		1 * 1024 * 1024, // Part 4: 1MB (small last part - S3 allows this)
	}

	// Build original content
	var original []byte
	for _, size := range partSizes {
		original = append(original, generateRandomData(t, size)...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-small-last.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(size))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{PartNumber: partNum + 1, ETag: etag})
		offset += size
	}

	// Complete upload - this should NOT fail with EntityTooSmall
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify data integrity
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, _ := io.ReadAll(reader)
	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if hashData(retrieved) != originalHash {
		t.Errorf("SHA256 mismatch after small last part upload")
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_SmallMiddlePart tests that a small middle part (< 5MB) works correctly.
// This verifies the proxy properly buffers data when a small part is NOT the final part.
// S3 requires non-final parts to be ≥5MB, so the proxy must accumulate until reaching that threshold.
func TestWorkflow_Multipart_SmallMiddlePart(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	// 1 large part, 1 small middle part, 2 large parts
	// The small part (1MB) is NOT the final part - this tests buffering for non-final small parts
	partSizes := []int{
		5 * 1024 * 1024, // Part 1: 5MB
		1 * 1024 * 1024, // Part 2: 1MB (small MIDDLE part - must be buffered)
		5 * 1024 * 1024, // Part 3: 5MB
		5 * 1024 * 1024, // Part 4: 5MB
	}

	// Build original content
	var original []byte
	for _, size := range partSizes {
		original = append(original, generateRandomData(t, size)...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-small-middle.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(size))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{PartNumber: partNum + 1, ETag: etag})
		offset += size
	}

	// Complete upload - this should NOT fail with EntityTooSmall
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify data integrity
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, _ := io.ReadAll(reader)
	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if hashData(retrieved) != originalHash {
		t.Errorf("SHA256 mismatch after small middle part upload")
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_VerySmallLastPart tests with an even smaller final part (100KB).
// This ensures the buffering logic handles very small final parts.
func TestWorkflow_Multipart_VerySmallLastPart(t *testing.T) {
	defer recoverTest(t)
	setup := newTestOps(t)

	// 2 large parts (5MB each) + 1 very small last part (100KB)
	partSizes := []int{
		5 * 1024 * 1024, // Part 1: 5MB
		5 * 1024 * 1024, // Part 2: 5MB
		100 * 1024,      // Part 3: 100KB (very small last part)
	}

	// Build original content
	var original []byte
	for _, size := range partSizes {
		original = append(original, generateRandomData(t, size)...)
	}
	originalHash := hashData(original)

	t.Logf("Total size: %d bytes, part sizes: %v", len(original), partSizes)

	key := setup.UniqueKey("multipart-verysmall-last.bin")
	setup.TrackKey(key)

	// Create multipart upload
	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(size))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{PartNumber: partNum + 1, ETag: etag})
		offset += size
	}

	// Complete upload
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify data integrity
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, _ := io.ReadAll(reader)
	if len(retrieved) != len(original) {
		t.Errorf("size mismatch: got %d, want %d", len(retrieved), len(original))
	}

	if hashData(retrieved) != originalHash {
		t.Errorf("SHA256 mismatch after very small last part upload")
		findFirstMismatch(t, original, retrieved)
	}
}

// TestWorkflow_Multipart_StrictMock_RejectsSmallParts tests that the strict mock backend
// correctly rejects small non-final parts with EntityTooSmall error when buffering is disabled.
func TestWorkflow_Multipart_StrictMock_RejectsSmallParts(t *testing.T) {
	defer recoverTest(t)

	// Create strict mock with 5MB minimum and NO Operations-level buffering
	setup := newTestOpsWithStrictMockNoBuffering(t, 5*1024*1024)

	// Part sizes: 5MB, 1MB (small middle part), 5MB
	// Without buffering, the 1MB part should cause EntityTooSmall
	partSizes := []int{
		5 * 1024 * 1024, // Part 1: 5MB
		1 * 1024 * 1024, // Part 2: 1MB (should fail)
		5 * 1024 * 1024, // Part 3: 5MB
	}

	var original []byte
	for _, size := range partSizes {
		original = append(original, generateRandomData(t, size)...)
	}

	key := setup.UniqueKey("strict-mock-reject.bin")
	setup.TrackKey(key)

	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(size))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{PartNumber: partNum + 1, ETag: etag})
		offset += size
	}

	// Complete upload should FAIL with EntityTooSmall
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err == nil {
		t.Fatal("CompleteMultipartUpload should have failed with EntityTooSmall")
	}

	// Verify the error is EntityTooSmall
	if !strings.Contains(err.Error(), "EntityTooSmall") && !strings.Contains(err.Error(), "too small") {
		t.Errorf("Expected EntityTooSmall error, got: %v", err)
	}

	t.Logf("Correctly rejected with error: %v", err)
}

// TestWorkflow_Multipart_StrictMock_PassesWithBuffering tests that small parts work
// with a strict mock when Operations-level buffering is enabled (default behavior).
// The buffering accumulates data until it reaches minPartSize before uploading.
func TestWorkflow_Multipart_StrictMock_PassesWithBuffering(t *testing.T) {
	defer recoverTest(t)

	// Create strict mock with 5MB minimum, but WITH Operations-level buffering (default)
	setup := newTestOpsWithStrictMock(t, 5*1024*1024)

	// Same part sizes as the rejection test
	partSizes := []int{
		5 * 1024 * 1024, // Part 1: 5MB
		1 * 1024 * 1024, // Part 2: 1MB (will be buffered)
		5 * 1024 * 1024, // Part 3: 5MB
	}

	var original []byte
	for _, size := range partSizes {
		original = append(original, generateRandomData(t, size)...)
	}
	originalHash := hashData(original)

	key := setup.UniqueKey("strict-mock-pass.bin")
	setup.TrackKey(key)

	uploadID, err := setup.Ops.CreateMultipartUpload(setup.Ctx, setup.Bucket, key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := setup.Ops.UploadPart(setup.Ctx, setup.Bucket, key, uploadID, partNum+1, bytes.NewReader(partData), int64(size))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{PartNumber: partNum + 1, ETag: etag})
		offset += size
	}

	// Complete upload should SUCCEED because buffering prevents small parts
	err = setup.Ops.CompleteMultipartUpload(setup.Ctx, setup.Bucket, key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	// Verify data integrity
	reader, _, err := setup.Ops.GetObject(setup.Ctx, setup.Bucket, key)
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer reader.Close()

	retrieved, _ := io.ReadAll(reader)
	if hashData(retrieved) != originalHash {
		t.Errorf("SHA256 mismatch")
		findFirstMismatch(t, original, retrieved)
	}

	t.Log("Passed with buffering enabled - small parts were accumulated before upload")
}
