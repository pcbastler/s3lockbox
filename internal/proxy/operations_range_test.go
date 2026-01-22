package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand"
	"testing"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// rangeTestSetup holds common test infrastructure
type rangeTestSetup struct {
	ops      *Operations
	backend  *backend.MockS3Backend
	ctx      context.Context
	original []byte
	key      string
}

// setupRangeTest creates a test file and returns setup for range testing
func setupRangeTest(t *testing.T, key string, size int) *rangeTestSetup {
	t.Helper()

	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}

	pathCrypto, _ := crypto.NewPathEncryptor(k)
	contentCrypto, _ := crypto.NewContentEncryptor(k)
	metaCrypto, _ := crypto.NewMetadataEncryptor(k)
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)

	// Generate random content
	original := make([]byte, size)
	rand.Read(original)

	ctx := context.Background()

	// Upload the file
	err := ops.PutObject(ctx, "test", key, bytes.NewReader(original), int64(len(original)), "")
	if err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	return &rangeTestSetup{
		ops:      ops,
		backend:  mockBackend,
		ctx:      ctx,
		original: original,
		key:      key,
	}
}

// setupMultipartRangeTest creates a multipart uploaded file for range testing
func setupMultipartRangeTest(t *testing.T, key string, partSizes []int) *rangeTestSetup {
	t.Helper()

	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}

	pathCrypto, _ := crypto.NewPathEncryptor(k)
	contentCrypto, _ := crypto.NewContentEncryptor(k)
	metaCrypto, _ := crypto.NewMetadataEncryptor(k)
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)

	ctx := context.Background()

	// Build original content
	var original []byte
	for _, size := range partSizes {
		partData := make([]byte, size)
		rand.Read(partData)
		original = append(original, partData...)
	}

	// Create multipart upload
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", key, "")
	if err != nil {
		t.Fatalf("CreateMultipartUpload failed: %v", err)
	}

	// Upload parts
	var completedParts []types.CompletedPart
	offset := 0
	for partNum, size := range partSizes {
		partData := original[offset : offset+size]
		etag, err := ops.UploadPart(ctx, "test", key, uploadID, partNum+1, bytes.NewReader(partData), int64(len(partData)))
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
	err = ops.CompleteMultipartUpload(ctx, "test", key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	return &rangeTestSetup{
		ops:      ops,
		backend:  mockBackend,
		ctx:      ctx,
		original: original,
		key:      key,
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

	reader, length, err := s.ops.GetObjectRange(s.ctx, "test", s.key, start, end)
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

	reader, meta, err := s.ops.GetObject(s.ctx, "test", s.key)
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
// Multipart 32KB Range Tests
// =============================================================================

func TestRange_Multipart32KB_GetComplete(t *testing.T) {
	partSize := 32 * 1024
	numParts := 10
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp32kb-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_Multipart32KB_SplitHalf(t *testing.T) {
	partSize := 32 * 1024
	numParts := 10
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp32kb-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_Multipart32KB_ChunkBoundaries(t *testing.T) {
	partSize := 32 * 1024
	numParts := 10
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp32kb-boundaries.bin", partSizes)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (32KB)
		{"first_part", 0, int64(partSize - 1)},
		{"second_part", int64(partSize), int64(partSize*2 - 1)},
		{"cross_part_boundary", int64(partSize - 100), int64(partSize + 100)},

		// Chunk boundaries (64KB = 2 parts)
		{"first_chunk", 0, int64(types.ChunkSize - 1)},
		{"cross_chunk_boundary", int64(types.ChunkSize - 50), int64(types.ChunkSize + 50)},

		// Bigger than chunk
		{"bigger_than_chunk", int64(partSize), int64(partSize + types.ChunkSize + 1000)},

		// Smaller than chunk but crossing
		{"smaller_crossing", int64(types.ChunkSize - 1000), int64(types.ChunkSize + 1000)},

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
// Multipart 48KB Range Tests
// =============================================================================

func TestRange_Multipart48KB_GetComplete(t *testing.T) {
	partSize := 48 * 1024
	numParts := 12
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp48kb-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_Multipart48KB_SplitHalf(t *testing.T) {
	partSize := 48 * 1024
	numParts := 12
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp48kb-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_Multipart48KB_ChunkBoundaries(t *testing.T) {
	partSize := 48 * 1024
	numParts := 12
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp48kb-boundaries.bin", partSizes)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (48KB)
		{"first_part", 0, int64(partSize - 1)},
		{"cross_part_1_2", int64(partSize - 100), int64(partSize + 100)},

		// Chunk boundaries don't align with 48KB parts
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"cross_chunk_0_1", int64(types.ChunkSize - 500), int64(types.ChunkSize + 500)},

		// 48KB is 0.75 chunks - interesting boundary cases
		{"three_parts_two_chunks", 0, int64(partSize*3 - 1)}, // 144KB = 2.25 chunks

		// Arbitrary ranges
		{"arbitrary_large", int64(partSize * 2), int64(partSize*8 + 5000)},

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
// Multipart Variable Size Range Tests (i * 8KB)
// =============================================================================

func TestRange_MultipartVariable_GetComplete(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartRangeTest(t, "mp-var-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartVariable_SplitHalf(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartRangeTest(t, "mp-var-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartVariable_ChunkBoundaries(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartRangeTest(t, "mp-var-boundaries.bin", partSizes)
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
		// First few parts (small)
		{"first_part_8KB", 0, int64(partOffsets[1] - 1)},
		{"parts_1_2_3", 0, int64(partOffsets[3] - 1)}, // 8+16+24 = 48KB

		// Middle parts (medium)
		{"part_20_160KB", int64(partOffsets[19]), int64(partOffsets[20] - 1)},

		// Last parts (large)
		{"last_part_320KB", int64(partOffsets[39]), int64(partOffsets[40] - 1)},

		// Chunk boundaries
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"chunk_1", int64(types.ChunkSize), int64(types.ChunkSize*2 - 1)},
		{"cross_chunk_0_1", int64(types.ChunkSize - 1000), int64(types.ChunkSize + 1000)},

		// Large ranges spanning many chunks
		{"span_10_chunks", int64(types.ChunkSize * 5), int64(types.ChunkSize*15 - 1)},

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

func TestRange_MultipartVariable_OutOfBounds(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartRangeTest(t, "mp-var-oob.bin", partSizes)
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
// Multipart Out-of-Order Upload Range Tests
// =============================================================================

func TestRange_MultipartOutOfOrder_GetComplete(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	// Setup with shuffled upload order
	s := setupMultipartOutOfOrderTest(t, "mp-ooo-complete.bin", partSizes, 12345)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartOutOfOrder_SplitHalf(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartOutOfOrderTest(t, "mp-ooo-split.bin", partSizes, 54321)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartOutOfOrder_ChunkBoundaries(t *testing.T) {
	baseSize := 8 * 1024
	numParts := 40
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartOutOfOrderTest(t, "mp-ooo-boundaries.bin", partSizes, 99999)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Various chunk boundaries
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"cross_chunk_0_1", int64(types.ChunkSize - 500), int64(types.ChunkSize + 500)},
		{"cross_multiple", int64(types.ChunkSize * 3), int64(types.ChunkSize*7 + 5000)},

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

// setupMultipartOutOfOrderTest creates a multipart upload with shuffled part order
func setupMultipartOutOfOrderTest(t *testing.T, key string, partSizes []int, seed int64) *rangeTestSetup {
	t.Helper()

	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}

	pathCrypto, _ := crypto.NewPathEncryptor(k)
	contentCrypto, _ := crypto.NewContentEncryptor(k)
	metaCrypto, _ := crypto.NewMetadataEncryptor(k)
	mockBackend := backend.NewMockS3Backend()
	mockBackend.CreateBucket("test")
	ops := NewOperations(mockBackend, pathCrypto, contentCrypto, metaCrypto)

	ctx := context.Background()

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
	uploadID, err := ops.CreateMultipartUpload(ctx, "test", key, "")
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
		etag, err := ops.UploadPart(ctx, "test", key, uploadID, partNum, bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("UploadPart %d failed: %v", partNum, err)
		}
		completedParts = append(completedParts, types.CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
	}

	// Complete upload
	err = ops.CompleteMultipartUpload(ctx, "test", key, uploadID, completedParts)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload failed: %v", err)
	}

	return &rangeTestSetup{
		ops:      ops,
		backend:  mockBackend,
		ctx:      ctx,
		original: original,
		key:      key,
	}
}

// =============================================================================
// Multipart Tiny Parts Range Tests (1KB each)
// =============================================================================

func TestRange_MultipartTiny_GetComplete(t *testing.T) {
	partSize := 1024
	numParts := 100
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp-tiny-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartTiny_SplitHalf(t *testing.T) {
	partSize := 1024
	numParts := 100
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp-tiny-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartTiny_ChunkBoundaries(t *testing.T) {
	partSize := 1024
	numParts := 100
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = partSize
	}

	s := setupMultipartRangeTest(t, "mp-tiny-boundaries.bin", partSizes)
	size := len(s.original) // 100KB

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Part boundaries (1KB)
		{"first_part", 0, int64(partSize - 1)},
		{"cross_parts", int64(partSize - 100), int64(partSize + 100)},

		// Chunk boundary (64KB = 64 parts)
		{"chunk_0", 0, int64(types.ChunkSize - 1)},
		{"cross_chunk", int64(types.ChunkSize - 500), int64(types.ChunkSize + 500)},

		// Into second chunk (partial)
		{"second_chunk_partial", int64(types.ChunkSize), int64(size - 1)},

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
// Multipart Large Parts Range Tests (5 chunks each)
// =============================================================================

func TestRange_MultipartLarge_GetComplete(t *testing.T) {
	partSize := types.ChunkSize * 5
	partSizes := []int{partSize, partSize, partSize, partSize, types.ChunkSize + 12345}

	s := setupMultipartRangeTest(t, "mp-large-complete.bin", partSizes)
	s.verifyFullGet(t, "full_get")
}

func TestRange_MultipartLarge_SplitHalf(t *testing.T) {
	partSize := types.ChunkSize * 5
	partSizes := []int{partSize, partSize, partSize, partSize, types.ChunkSize + 12345}

	s := setupMultipartRangeTest(t, "mp-large-split.bin", partSizes)
	size := len(s.original)
	half := int64(size / 2)

	t.Run("first_half", func(t *testing.T) {
		s.verifyRange(t, 0, half-1, "first_half")
	})

	t.Run("second_half", func(t *testing.T) {
		s.verifyRange(t, half, int64(size-1), "second_half")
	})
}

func TestRange_MultipartLarge_ChunkBoundaries(t *testing.T) {
	partSize := types.ChunkSize * 5
	partSizes := []int{partSize, partSize, partSize, partSize, types.ChunkSize + 12345}

	s := setupMultipartRangeTest(t, "mp-large-boundaries.bin", partSizes)
	size := len(s.original)

	tests := []struct {
		name  string
		start int64
		end   int64
	}{
		// Within first part
		{"first_chunk_of_part1", 0, int64(types.ChunkSize - 1)},
		{"cross_chunks_in_part1", int64(types.ChunkSize * 2), int64(types.ChunkSize*4 - 1)},

		// Cross part boundary (320KB)
		{"cross_part_1_2", int64(partSize - 1000), int64(partSize + 1000)},

		// Large range spanning multiple parts
		{"span_parts_2_3", int64(partSize), int64(partSize * 3)},

		// Into last partial part
		{"last_part", int64(partSize * 4), int64(size - 1)},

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

func TestRange_StressTest_MultipartRandomRanges(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping stress test in short mode")
	}

	// Variable size parts
	baseSize := 8 * 1024
	numParts := 20
	partSizes := make([]int, numParts)
	for i := range partSizes {
		partSizes[i] = baseSize * (i + 1)
	}

	s := setupMultipartRangeTest(t, "stress-mp-random.bin", partSizes)
	size := len(s.original)

	rng := mrand.New(mrand.NewSource(42))

	// Test 50 random ranges
	for i := 0; i < 50; i++ {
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
