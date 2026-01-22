package proxy

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand"
	"testing"

	"s3lockbox/internal/types"
)

// rangeTestSetup holds common test infrastructure for range tests
type rangeTestSetup struct {
	*testOpsSetup
	original []byte
	key      string
}

// setupRangeTest creates a test file and returns setup for range testing
func setupRangeTest(t *testing.T, key string, size int) *rangeTestSetup {
	t.Helper()

	base := newTestOps(t)
	uniqueKey := base.UniqueKey(key)
	base.TrackKey(uniqueKey)

	// Generate random content
	original := make([]byte, size)
	rand.Read(original)

	// Upload the file
	err := base.Ops.PutObject(base.Ctx, base.Bucket, uniqueKey, bytes.NewReader(original), int64(len(original)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	return &rangeTestSetup{
		testOpsSetup: base,
		original:     original,
		key:          uniqueKey,
	}
}

// setupMultipartRangeTest creates a multipart uploaded file for range testing
func setupMultipartRangeTest(t *testing.T, key string, partSizes []int) *rangeTestSetup {
	return setupMultipartRangeTestWithChunkSize(t, key, partSizes, 0)
}

// setupMultipartRangeTestWithChunkSize creates a multipart uploaded file with custom chunk size.
// Use chunkSize=0 for default chunk size, or a larger value (e.g., 8MB) to test parts < chunk.
func setupMultipartRangeTestWithChunkSize(t *testing.T, key string, partSizes []int, chunkSize int) *rangeTestSetup {
	t.Helper()

	var base *testOpsSetup
	if chunkSize > 0 {
		base = newTestOpsWithChunkSize(t, chunkSize)
	} else {
		base = newTestOps(t)
	}
	uniqueKey := base.UniqueKey(key)
	base.TrackKey(uniqueKey)

	// Build original content
	var original []byte
	for _, size := range partSizes {
		partData := make([]byte, size)
		rand.Read(partData)
		original = append(original, partData...)
	}

	// Create multipart upload
	uploadID, err := base.Ops.CreateMultipartUpload(base.Ctx, base.Bucket, uniqueKey, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := base.Ops.UploadPart(base.Ctx, base.Bucket, uniqueKey, uploadID, partNum+1, bytes.NewReader(partData), int64(len(partData)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum+1, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum + 1,
			ETag:       etag,
		})
		offset += size
	}

	// Complete upload
	err = base.Ops.CompleteMultipartUpload(base.Ctx, base.Bucket, uniqueKey, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	return &rangeTestSetup{
		testOpsSetup: base,
		original:     original,
		key:          uniqueKey,
	}
}

// setupMultipartOutOfOrderTest creates a multipart upload with shuffled part order
func setupMultipartOutOfOrderTest(t *testing.T, key string, partSizes []int, seed int64) *rangeTestSetup {
	return setupMultipartOutOfOrderTestWithChunkSize(t, key, partSizes, seed, 0)
}

// setupMultipartOutOfOrderTestWithChunkSize creates a multipart upload with shuffled order and custom chunk size
func setupMultipartOutOfOrderTestWithChunkSize(t *testing.T, key string, partSizes []int, seed int64, chunkSize int) *rangeTestSetup {
	t.Helper()

	var base *testOpsSetup
	if chunkSize > 0 {
		base = newTestOpsWithChunkSize(t, chunkSize)
	} else {
		base = newTestOps(t)
	}
	uniqueKey := base.UniqueKey(key)
	base.TrackKey(uniqueKey)

	// Build original content and part data
	var original []byte
	partData := make(map[int][]byte)
	for i, size := range partSizes {
		data := make([]byte, size)
		rand.Read(data)
		partData[i+1] = data
		original = append(original, data...)
	}

	// Create multipart upload
	uploadID, err := base.Ops.CreateMultipartUpload(base.Ctx, base.Bucket, uniqueKey, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Create shuffled order
	rng := mrand.New(mrand.NewSource(seed))
	order := make([]int, len(partSizes))
	for i := range order {
		order[i] = i + 1
	}
	rng.Shuffle(len(order), func(i, j int) {
		order[i], order[j] = order[j], order[i]
	})

	// Upload parts in shuffled order
	var completedParts []types.CompletedPart
	for _, partNum := range order {
		data := partData[partNum]
		etag, err := base.Ops.UploadPart(base.Ctx, base.Bucket, uniqueKey, uploadID, partNum, bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = base.Ops.CompleteMultipartUpload(base.Ctx, base.Bucket, uniqueKey, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	return &rangeTestSetup{
		testOpsSetup: base,
		original:     original,
		key:          uniqueKey,
	}
}

// verifyRange fetches a range and verifies it matches expected data
func (s *rangeTestSetup) verifyRange(t *testing.T, start, end int64, testName string) {
	t.Helper()

	// Clamp to file boundaries for expected data
	fileSize := int64(len(s.original))
	expectedStart := start
	expectedEnd := end
	if expectedStart < 0 {
		expectedStart = 0
	}
	if expectedEnd >= fileSize {
		expectedEnd = fileSize - 1
	}
	if expectedStart > expectedEnd {
		t.Logf("%s: range %d-%d is entirely outside file (size %d)", testName, start, end, fileSize)
		return
	}

	expectedData := s.original[expectedStart : expectedEnd+1]
	expectedHash := hashData(expectedData)

	reader, length, err := s.Ops.GetObjectRange(s.Ctx, s.Bucket, s.key, start, end)
	if err != nil {
		t.Fatalf("%s: GetObjectRange(%d, %d) failed: %v", testName, start, end, err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("%s: ReadAll failed: %v", testName, err)
	}

	// Note: GetObjectRange returns the *requested* length, not the actual clamped length.
	// The backend clamps the range to the file size, so actual data may be shorter.
	// We verify that returned length matches what we requested.
	requestedLen := end - start + 1
	if length != requestedLen {
		t.Errorf("%s: returned length mismatch: got %d, want %d (requested)", testName, length, requestedLen)
	}

	// The actual data should match the expected (clamped) data
	expectedLen := expectedEnd - expectedStart + 1
	if int64(len(retrieved)) != expectedLen {
		t.Errorf("%s: retrieved size mismatch: got %d, want %d", testName, len(retrieved), expectedLen)
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != expectedHash {
		t.Errorf("%s: SHA256 mismatch for range %d-%d", testName, start, end)
		// Find first mismatch
		for i := 0; i < len(expectedData) && i < len(retrieved); i++ {
			if expectedData[i] != retrieved[i] {
				t.Errorf("%s: first mismatch at offset %d (absolute %d): got 0x%02x, want 0x%02x",
					testName, i, expectedStart+int64(i), retrieved[i], expectedData[i])
				break
			}
		}
	}
}

// verifyFullGet fetches the complete file and verifies it
func (s *rangeTestSetup) verifyFullGet(t *testing.T, testName string) {
	t.Helper()

	expectedHash := hashData(s.original)

	reader, meta, err := s.Ops.GetObject(s.Ctx, s.Bucket, s.key)
	if err != nil {
		t.Fatalf("%s: GetObject failed: %v", testName, err)
	}
	defer reader.Close()

	retrieved, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("%s: ReadAll failed: %v", testName, err)
	}

	if len(retrieved) != len(s.original) {
		t.Errorf("%s: size mismatch: got %d, want %d", testName, len(retrieved), len(s.original))
	}

	if meta.Size != int64(len(s.original)) {
		t.Errorf("%s: meta.Size mismatch: got %d, want %d", testName, meta.Size, len(s.original))
	}

	retrievedHash := hashData(retrieved)
	if retrievedHash != expectedHash {
		t.Errorf("%s: SHA256 mismatch", testName)
		findFirstMismatch(t, s.original, retrieved)
	}
}

// =============================================================================
// Simple PUT Range Tests
// =============================================================================

func TestRange_SimplePut_GetComplete(t *testing.T) {
	defer recoverTest(t)
	sizes := []int{
		0,                          // empty
		100,                        // tiny
		types.ChunkSize - 1,        // just under one chunk
		types.ChunkSize,            // exactly one chunk
		types.ChunkSize + 1,        // just over one chunk
		types.ChunkSize * 3,        // multiple chunks
		types.ChunkSize*3 + 12345,  // multiple chunks + partial
		types.ChunkSize * 10,       // 10 chunks
		types.ChunkSize*10 + 54321, // 10 chunks + partial
	}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			s := setupRangeTest(t, fmt.Sprintf("simple-%d.bin", size), size)
			s.verifyFullGet(t, "full_get")
		})
	}
}

func TestRange_SimplePut_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	sizes := []int{
		100,
		types.ChunkSize,
		types.ChunkSize * 2,
		types.ChunkSize*3 + 12345,
		types.ChunkSize * 10,
	}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			s := setupRangeTest(t, fmt.Sprintf("split-%d.bin", size), size)

			half := int64(size / 2)

			// First half
			s.verifyRange(t, 0, half-1, "first_half")

			// Second half
			s.verifyRange(t, half, int64(size-1), "second_half")
		})
	}
}

func TestRange_SimplePut_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	// Create a 5-chunk file for testing
	size := types.ChunkSize*5 + 12345
	s := setupRangeTest(t, "chunk-boundaries.bin", size)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Within single chunk
		{"first_byte", 0, 0},
		{"last_byte_chunk0", int64(types.ChunkSize - 1), int64(types.ChunkSize - 1)},
		{"first_100_bytes", 0, 99},
		{"last_100_bytes_chunk0", int64(types.ChunkSize - 100), int64(types.ChunkSize - 1)},
		{"middle_of_chunk0", 1000, 50000},

		// Exact chunk boundaries
		{"exact_chunk0", 0, int64(types.ChunkSize - 1)},
		{"exact_chunk1", int64(types.ChunkSize), int64(types.ChunkSize*2 - 1)},
		{"exact_chunks_0_1", 0, int64(types.ChunkSize*2 - 1)},
		{"exact_chunks_1_2_3", int64(types.ChunkSize), int64(types.ChunkSize*4 - 1)},

		// Cross chunk boundary by 1 byte
		{"cross_0_1_by_1", int64(types.ChunkSize - 1), int64(types.ChunkSize)},
		{"cross_1_2_by_1", int64(types.ChunkSize*2 - 1), int64(types.ChunkSize * 2)},

		// Cross chunk boundary - small range
		{"cross_0_1_small", int64(types.ChunkSize - 10), int64(types.ChunkSize + 10)},
		{"cross_1_2_small", int64(types.ChunkSize*2 - 50), int64(types.ChunkSize*2 + 50)},

		// Cross chunk boundary - bigger than a chunk
		{"bigger_than_chunk_from_middle", int64(types.ChunkSize / 2), int64(types.ChunkSize + types.ChunkSize/2)},
		{"bigger_than_2_chunks", int64(types.ChunkSize / 2), int64(types.ChunkSize*2 + types.ChunkSize/2)},

		// Smaller than a chunk
		{"smaller_than_chunk_in_middle", int64(types.ChunkSize + 1000), int64(types.ChunkSize + 50000)},
		{"smaller_than_chunk_crossing", int64(types.ChunkSize - 100), int64(types.ChunkSize + 100)},

		// Various odd sizes
		{"prime_size_within_chunk", 12345, 12345 + 7919}, // 7919 is prime
		{"prime_size_crossing", int64(types.ChunkSize - 3571), int64(types.ChunkSize + 3571)},

		// Last partial chunk
		{"into_last_partial", int64(types.ChunkSize * 5), int64(size - 1)},
		{"spanning_into_last_partial", int64(types.ChunkSize*4 + 30000), int64(size - 1)},

		// Full file as range
		{"full_file_as_range", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

func TestRange_SimplePut_OutOfBounds(t *testing.T) {
	defer recoverTest(t)
	size := types.ChunkSize*3 + 5000
	s := setupRangeTest(t, "out-of-bounds.bin", size)

	// Test range that extends beyond file end
	// The proxy should return data up to the end of file
	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// End beyond file
		{"end_beyond_file", int64(size - 100), int64(size + 1000)},
		{"far_end_beyond_file", int64(size - 100), int64(size * 2)},

		// Start near end, end way beyond
		{"start_near_end", int64(size - 10), int64(size + 10000)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// For out of bounds, we expect to get data up to EOF
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart Small Parts Range Tests (5MB parts with 8MB chunks)
// These tests use parts smaller than chunk size to test buffering behavior.
// Using 8MB chunk size so 5MB parts are ~62.5% of a chunk (similar ratio as 32KB/64KB).
// =============================================================================

func TestRange_MultipartSmallParts_GetComplete(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts (smaller than chunk)
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-small-complete.bin", partSizes, chunkSize)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartSmallParts_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-small-split.bin", partSizes, chunkSize)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartSmallParts_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-small-boundaries.bin", partSizes, chunkSize)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (5MB)
		{"first_part", 0, int64(partSize - 1)},
		{"second_part", int64(partSize), int64(partSize*2 - 1)},
		{"cross_part_boundary", int64(partSize - 1000), int64(partSize + 1000)},

		// Chunk boundaries (8MB > part size)
		{"first_chunk", 0, int64(chunkSize - 1)},
		{"cross_chunk_boundary", int64(chunkSize - 1000), int64(chunkSize + 1000)},

		// Bigger than chunk
		{"bigger_than_chunk", int64(partSize), int64(partSize + chunkSize + 1000)},

		// Smaller than chunk but crossing
		{"smaller_crossing", int64(chunkSize - 10000), int64(chunkSize + 10000)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart Misaligned Parts Range Tests (5MB parts with 7MB chunks)
// These tests use parts that don't align with chunk boundaries.
// Using 7MB chunk size so 5MB parts create interesting misalignment (5/7 ≈ 71.4%).
// =============================================================================

func TestRange_MultipartMisaligned_GetComplete(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 7 * 1024 * 1024 // 7MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts (misaligned with chunks)
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-misaligned-complete.bin", partSizes, chunkSize)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartMisaligned_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 7 * 1024 * 1024 // 7MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-misaligned-split.bin", partSizes, chunkSize)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartMisaligned_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 7 * 1024 * 1024 // 7MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-misaligned-boundaries.bin", partSizes, chunkSize)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (5MB)
		{"first_part", 0, int64(partSize - 1)},
		{"cross_part_1_2", int64(partSize - 1000), int64(partSize + 1000)},

		// Chunk boundaries (7MB) don't align with 5MB parts
		{"chunk_0", 0, int64(chunkSize - 1)},
		{"cross_chunk_0_1", int64(chunkSize - 5000), int64(chunkSize + 5000)},

		// Multiple parts spanning chunk boundaries
		{"three_parts", 0, int64(partSize*3 - 1)}, // 15MB ≈ 2.14 chunks

		// Arbitrary ranges
		{"arbitrary_large", int64(partSize), int64(partSize*3 + 50000)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart Variable Size Range Tests (5MB + i*1KB)
// Tests multipart with S3-compliant variable-sized parts.
// =============================================================================

func TestRange_MultipartS3Variable_GetComplete(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024 // 5MB base
	increment := 1024           // 1KB increment
	numParts := 4               // Keep reasonable for testing
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartRangeTest(t, "mp-s3var-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartS3Variable_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartRangeTest(t, "mp-s3var-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartS3Variable_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartRangeTest(t, "mp-s3var-boundaries.bin", partSizes)
	size := len(s.original)

	// Calculate some part offsets for interesting tests
	partOffsets := make([]int, numParts+1)
	offset := 0
	for i, ps := range partSizes {
		partOffsets[i] = offset
		offset += ps
	}
	partOffsets[numParts] = offset

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// First part
		{"first_part", 0, int64(partOffsets[1] - 1)},
		{"first_two_parts", 0, int64(partOffsets[2] - 1)},

		// Middle part
		{"middle_part", int64(partOffsets[1]), int64(partOffsets[2] - 1)},

		// Last part
		{"last_part", int64(partOffsets[numParts-1]), int64(partOffsets[numParts] - 1)},

		// Chunk boundaries (64KB default)
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"chunk_1", int64(types.ChunkSize), int64(types.ChunkSize*2 - 1)},
		{"cross_chunk_0_1", int64(types.ChunkSize - 1000), int64(types.ChunkSize + 1000)},

		// Cross part boundaries
		{"cross_part_1_2", int64(partOffsets[1] - 10000), int64(partOffsets[1] + 10000)},

		// Arbitrary ranges
		{"arbitrary_1MB", int64(size / 4), int64(size/4 + 1024*1024)},

		// Near end
		{"last_1MB", int64(size - 1024*1024), int64(size - 1)},
		{"last_100_bytes", int64(size - 100), int64(size - 1)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clamp end to file size
			end := tt.end
			if end >= int64(size) {
				end = int64(size - 1)
			}
			s.verifyRange(t, tt.start, end, tt.name)
		})
	}
}

func TestRange_MultipartS3Variable_OutOfBounds(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartRangeTest(t, "mp-s3var-oob.bin", partSizes)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		{"end_beyond_1KB", int64(size - 100), int64(size + 1000)},
		{"end_beyond_1MB", int64(size - 100), int64(size + 1024*1024)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart Out-of-Order Upload Range Tests (S3-compliant 5MB+ parts)
// =============================================================================

func TestRange_MultipartS3OutOfOrder_GetComplete(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024 // 5MB base
	increment := 1024           // 1KB increment
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	// Setup with shuffled upload order
	s := setupMultipartOutOfOrderTest(t, "mp-s3ooo-complete.bin", partSizes, 12345)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartS3OutOfOrder_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartOutOfOrderTest(t, "mp-s3ooo-split.bin", partSizes, 54321)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartS3OutOfOrder_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartOutOfOrderTest(t, "mp-s3ooo-boundaries.bin", partSizes, 99999)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Various chunk boundaries
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"cross_chunk_0_1", int64(types.ChunkSize - 500), int64(types.ChunkSize + 500)},
		{"cross_multiple_chunks", int64(types.ChunkSize * 3), int64(types.ChunkSize*7 + 5000)},

		// Bigger than chunk
		{"bigger_than_2_chunks", 1000, int64(types.ChunkSize*2 + 1000)},

		// Smaller than chunk crossing boundary
		{"smaller_crossing", int64(types.ChunkSize - 100), int64(types.ChunkSize + 100)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart Many Small Parts Range Tests (5MB each with 8MB chunks)
// Tests many parts that are each smaller than the chunk size.
// =============================================================================

func TestRange_MultipartManySmall_GetComplete(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts (smaller than chunk)
	numParts := 6                // 30MB total
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-many-small-complete.bin", partSizes, chunkSize)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartManySmall_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 6
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-many-small-split.bin", partSizes, chunkSize)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartManySmall_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	chunkSize := 8 * 1024 * 1024 // 8MB chunks
	partSize := 5 * 1024 * 1024  // 5MB parts
	numParts := 6
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTestWithChunkSize(t, "mp-many-small-boundaries.bin", partSizes, chunkSize)
	size := len(s.original) // 30MB

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (5MB)
		{"first_part", 0, int64(partSize - 1)},
		{"cross_parts", int64(partSize - 10000), int64(partSize + 10000)},

		// Chunk boundary (8MB)
		{"chunk_0", 0, int64(chunkSize - 1)},
		{"cross_chunk", int64(chunkSize - 5000), int64(chunkSize + 5000)},

		// Parts don't align with chunks - interesting boundaries
		{"second_chunk", int64(chunkSize), int64(chunkSize*2 - 1)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Multipart S3-Compliant Large Parts Range Tests (5MB+ parts)
// =============================================================================

func TestRange_MultipartS3Large_GetComplete(t *testing.T) {
	defer recoverTest(t)
	partSize := 5*1024*1024 + 12345 // 5MB + some extra for misalignment
	partSizes := []int{partSize, partSize, partSize, partSize}

	s := setupMultipartRangeTest(t, "mp-s3large-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartS3Large_SplitHalf(t *testing.T) {
	defer recoverTest(t)
	partSize := 5*1024*1024 + 12345
	partSizes := []int{partSize, partSize, partSize, partSize}

	s := setupMultipartRangeTest(t, "mp-s3large-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartS3Large_ChunkBoundaries(t *testing.T) {
	defer recoverTest(t)
	partSize := 5*1024*1024 + 12345
	partSizes := []int{partSize, partSize, partSize, partSize}

	s := setupMultipartRangeTest(t, "mp-s3large-boundaries.bin", partSizes)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Within first part
		{"first_chunk", 0, int64(types.ChunkSize - 1)},
		{"cross_chunks_in_part1", int64(types.ChunkSize * 2), int64(types.ChunkSize*4 - 1)},

		// Cross part boundary (5MB+)
		{"cross_part_1_2", int64(partSize - 10000), int64(partSize + 10000)},

		// Large range spanning multiple parts
		{"span_parts_2_3", int64(partSize), int64(partSize * 3)},

		// Into last part
		{"last_part", int64(partSize * 3), int64(size - 1)},

		// Full file
		{"full_file", 0, int64(size - 1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.verifyRange(t, tt.start, tt.end, tt.name)
		})
	}
}

// =============================================================================
// Stress Tests - Many Random Ranges
// =============================================================================

func TestRange_StressTest_RandomRanges(t *testing.T) {
	defer recoverTest(t)
	if testing.Short() {
		t.Skip("skipping stress test in short mode")
	}

	// Create a reasonably large file
	size := types.ChunkSize*10 + 54321
	s := setupRangeTest(t, "stress-random.bin", size)

	rng := mrand.New(mrand.NewSource(42))

	// Test 100 random ranges
	for i := 0; i < 100; i++ {
		start := rng.Int63n(int64(size))
		maxLen := int64(size) - start
		if maxLen > int64(types.ChunkSize*3) {
			maxLen = int64(types.ChunkSize * 3)
		}
		length := rng.Int63n(maxLen) + 1
		end := start + length - 1

		name := fmt.Sprintf("random_%d_%d_%d", i, start, end)
		t.Run(name, func(t *testing.T) {
			s.verifyRange(t, start, end, name)
		})
	}
}

func TestRange_StressTest_MultipartS3RandomRanges(t *testing.T) {
	defer recoverTest(t)
	if testing.Short() {
		t.Skip("skipping stress test in short mode")
	}

	// S3-compliant variable size parts (5MB + i*1KB)
	baseSize := 5 * 1024 * 1024
	increment := 1024
	numParts := 4 // Keep reasonable size
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize + increment*(i+1)
	}

	s := setupMultipartRangeTest(t, "stress-mp-s3random.bin", partSizes)
	size := len(s.original)

	rng := mrand.New(mrand.NewSource(42))

	// Test 20 random ranges (reduced from 50 since file is larger)
	for i := 0; i < 20; i++ {
		start := rng.Int63n(int64(size))
		maxLen := int64(size) - start
		if maxLen > int64(types.ChunkSize*3) {
			maxLen = int64(types.ChunkSize * 3)
		}
		length := rng.Int63n(maxLen) + 1
		end := start + length - 1

		name := fmt.Sprintf("random_%d", i)
		t.Run(name, func(t *testing.T) {
			s.verifyRange(t, start, end, name)
		})
	}
}
